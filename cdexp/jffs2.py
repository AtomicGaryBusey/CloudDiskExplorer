"""JFFS2 (the Journalling Flash File System, version 2: NOR flash in routers, cameras and other embedded Linux), read
by cdexp's own reader: its files, folders, symbolic links and device nodes, their mode, owner, group and times,
their contents, and the deleted files whose nodes are still on the flash.

JFFS2 has no tree on the flash: it is a log of nodes, each with a version. Read as the Linux kernel's
``include/uapi/linux/jffs2.h`` and ``fs/jffs2`` (scan.c, readinode.c, dir.c) describe it, and checked on images
mtd-utils' ``mkfs.jffs2`` made, in both byte orders (tests/fixtures/make-flashfs.sh):

- Every node starts on a 4-byte boundary with a header (magic 0x1985, node type, total length, and a CRC of those
  8 bytes) in the byte order of the device. A node the kernel made obsolete has bit 0x2000 of its type cleared;
  its CRCs stay as they were made, with the bit set. Linux skips such a node, and so does the live tree here; it is
  read for what has no other (NOR flash only: NAND has no such bit).
- A directory entry node names a child: its parent's inode number, a version, the child's inode number (0: the
  name was deleted), its type and its name. For each name in a folder the entry with the highest version is the
  one in effect.
- An inode node holds the inode's mode, owner, group, size and times, and a piece of its data (offset, compressed
  and uncompressed lengths, the compression). The highest version gives the metadata; the data is the nodes
  applied in version order, each overwriting its range and the file then cut to that node's size, which is how
  the kernel's fragment tree gives truncations and rewrites. Data compressed with zlib, LZO or "rtime", stored as
  it is, or all zeros is read; rubin and dynrubin are not (a file using them says so).
- A folder's times: making or removing a name in it writes a directory entry with the time, and no inode node; the two
  share the folder's version numbers. Where its newest entry is newer than its newest inode node, that entry's time
  is the folder's modification and change time, as Linux gives it.
- CRCs (CRC-32 from 0, without the final inversion) are checked: a node whose header, node or data CRC is wrong
  is not used, and is counted. Linux passes it by too, and gives the file as it was before. `lost_of` says so of a file
  where it can be told: bytes that no node covers (Linux writes a node for a hole too), and a node whose head holds and whose
  data does not. A node lost whole does not say whose it was: the places that hold neither a node nor erased flash are
  counted for the volume. None of the volumes in tests/fixtures has any of the three.
- Deleted files: unlinking writes a directory entry with inode 0 (the deletion), or on NOR flash marks the name's entry
  as no longer used, which leaves no time of the deletion; the inode's nodes are obsolete (marked too on NOR) and stay on the flash
  until garbage collection erases their block. Each name keeps the inodes its
  older entries named, so a deleted name is listed with the inode it named last, read from those nodes; a name now
  given to another file lists the earlier file too; a deleted folder's names are listed the same way. A deleted
  name with no node of its inode left is the name only, and an inode with nodes left that no entry names any more is
  listed at the root as "(inode N)". Its data is the nodes the flash still holds, so where garbage collection erased
  some, part of it is older or missing: the note gives the byte ranges no node left covers, which read as zeros
  (checked on a file Linux deleted and then partly erased, tests/fixtures/make-jffs2-gc.sh: every page a node left
  holds as the kernel gave it).

- Extended attributes (CONFIG_JFFS2_FS_XATTR; fs/jffs2/xattr.c): an attribute node (0xE008) holds an attribute ID,
  a version, the name's prefix (user, security, trusted, the two POSIX ACLs), the name, a NUL and the value, with
  a CRC over them; the newest version of each ID is the one in effect. The kernel shares one attribute node between
  every file that has the same name and value. A reference node (0xE009) ties an inode to an attribute ID, with a
  sequence number; an odd one marks the reference deleted. For each name of an inode, the reference with the
  highest sequence number decides: a removed attribute's is odd, and a changed value's earlier reference is only
  outranked by the newer one, so both earlier values stay on the flash. They are listed beside the entry
  ("attribute_history"), the attributes in effect as its streams. A deleted file's references are left as they
  were (the kernel drops them only in memory), so its attributes are read too. Checked on extended attributes
  Linux 6.6 set (tests/fixtures/make-jffs2-xattr.sh): every attribute as getfattr gave it.

- NAND: a dump with each page's out-of-band bytes after it (nanddump --oob, a chip-off read) is read without them,
  when its size is a whole number of one of NAND_LAYOUTS's pages and that layout's data holds more nodes whose
  CRCs hold than the dump as it is (a node across pages is cut by them). Checked on a JFFS2 Linux wrote on nandsim
  as a 128 MiB chip of 2 KiB pages and 64 bytes out of band (tests/fixtures/make-jffs2-nand.sh). The out-of-band
  bytes themselves (cleanmarkers, ECC, bad block marks) are not read.

Not read: summary nodes (only an index of the others). An ACL's value is JFFS2's own form of it, given as it is.
"""

from __future__ import annotations

import io
import stat
import struct
import zlib
from dataclasses import dataclass, field

from . import bounded, lzodata
from .names import entry_name
from .unread import IN_PART

MAGIC, MAGIC_OLD = 0x1985, 0x1984
ACCURATE = 0x2000
DIRENT, INODE = 0xE001, 0xE002
XATTR, XREF = 0xE008, 0xE009
XATTR_HEAD, XREF_SIZE = 32, 28
XPREFIXES = {1: "user.", 2: "security.", 3: "system.posix_acl_access", 4: "system.posix_acl_default", 5: "trusted."}
XREF_DELETED = 0x1
MAX_ATTRS = 1 << 16                 # attribute references kept for one inode
COMPR_NONE, COMPR_ZERO, COMPR_RTIME, COMPR_RUBINMIPS, COMPR_COPY, COMPR_DYNRUBIN, COMPR_ZLIB, COMPR_LZO = (
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07)
DIRENT_HEAD, INODE_HEAD = 40, 68
MAX_IMAGE = 1 << 30                 # bytes of flash read into memory
MAX_NODES = 1 << 23
MAX_FILE = 1 << 30                  # bytes a file may be rebuilt to
MAX_LINK = 4096                     # bytes of a symbolic link's target (Linux's PATH_MAX, which its kernel keeps to)
MAX_NODE = 1 << 16                  # bytes a compressed node gives: it holds at most one page (64 KiB on the largest)
MAX_WORK = 4 << 30                  # bytes one file's nodes may give in all, rewrites counted: four times MAX_FILE
MAX_ATTRIBUTE_BYTES = 256 << 20     # of extended attributes listed, counted at each name of an inode: 3 million labels
MAX_ENTRIES = 1_000_000
MAX_DEPTH = 256
DT_TYPES = {4: "dir", 8: "file", 10: "symlink"}
DELETED_REF = 1 << 40               # deleted names' refs start here: an inode number is 32 bits


NO_NODE = "no node of its inode is left on the flash, or none that is whole: its size, times and contents are not known"


class Jffs2Error(Exception):
    pass


def crc(data: bytes) -> int:
    """JFFS2's CRC-32: the register starts at 0, and the result is not inverted."""
    return zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF


CRC_BYTES = 4 << 30                  # bytes of data of damaged nodes put through a CRC, some seconds' worth
INSIDE = ("known only from a node that lies in what another node says is its own, which Linux does not read: that other one is "
          "damaged, or this is part of what a file holds")
FIND_IN = 1 << 20                   # how far past a volume's erased (0xFF) start a first node is looked for
# NAND page sizes and their out-of-band areas, as a dump with them (nanddump --oob, a chip-off read) interleaves them
NAND_LAYOUTS = ((2048, 64), (4096, 128), (4096, 224), (512, 16), (8192, 448), (8192, 640), (16384, 1280))
NAND_SAMPLE = 4096                  # nodes looked at to choose a layout (and 4 times as many magic numbers at most)
NAND_SAMPLE_PAGES = 4096            # pages of a layout read to choose it: 8 MiB of 2 KiB pages


def _as_made(image, at: int, size: int, order: str) -> bytes:
    """The first `size` bytes of a node as they were when its CRCs were made: with ACCURATE set in its type. On NOR
    flash the kernel clears that bit in place when the node is no longer used, and leaves the CRCs."""
    head = bytearray(image[at:at + size])
    if len(head) > 3:
        head[3 if order == "<" else 2] |= ACCURATE >> 8
    return bytes(head)


def byte_order(fh) -> str | None:
    """"<" or ">" when the volume holds a JFFS2 node whose header CRC checks at its start, or, when it starts erased
    (0xFF), within FIND_IN bytes of the end of that erased run (up to MAX_IMAGE long); None otherwise. Linux's first
    mount of an erased flash starts writing at a pseudo-random erase block (jffs2_rotate_lists), and erases the rest
    as it needs them, so its first node may be anywhere: on a 4 MiB flash it wrote, the first 2.4 MiB were erased."""
    try:
        fh.seek(0)
        head = fh.read(12)
    except (OSError, ValueError):
        return None
    if len(head) < 12:
        return None
    found = _order_at(head)
    if found or head[:4] != b"\xff\xff\xff\xff":
        return found
    at = 0
    try:
        while at < MAX_IMAGE:
            fh.seek(at)
            chunk = fh.read(FIND_IN)
            if not chunk:
                return None
            lead = len(chunk) - len(chunk.lstrip(b"\xff"))
            if lead == len(chunk):
                at += len(chunk)
                continue
            first = at + lead                        # the first byte that is not erased
            fh.seek(at + (lead & ~3))
            window = fh.read(FIND_IN)
            break
        else:
            return None
    except (OSError, ValueError):
        return None
    found = _order_in(window)
    if found is None:
        found = _nand_probe(fh, first)
    return found


def after_damage(fh) -> tuple[str, int] | None:
    """(byte order, where) of the first sound directory entry or inode in the first FIND_IN bytes of a volume that does
    not start with a node, as where its start was overwritten, or on from there while most of what is read is erased.
    Only for a volume that nothing else is recognised on, and no larger than what is read of one: a file can hold a flash
    image."""
    fh.seek(0, io.SEEK_END)
    if fh.tell() > MAX_IMAGE:
        return None
    for start in range(0, MAX_IMAGE, FIND_IN):
        fh.seek(start)
        window = fh.read(FIND_IN + INODE_HEAD)              # a head that starts in it can go on into the next
        found = {order: sound_nodes(window, order) for order in "<>"}
        order = max(found, key=lambda order: found[order][1])
        if found[order][1]:
            return order, start + found[order][0]
        if len(window) < FIND_IN or window.count(b"\xff") < len(window) // 2:
            return None
    return None


def sound_nodes(image, order: str) -> tuple[int, int]:
    """(where the first is, how many) of the directory entries and inodes of a byte order whose header and node CRCs hold.
    Their data's CRC is not asked for, nor is the size they say they have gone by: each costs the same, so that no nodes
    made for it can end the count before the others, or have it step over them."""
    magic, first, count = struct.pack(order + "H", MAGIC), 0, 0
    at = image.find(magic)
    while 0 <= at <= len(image) - DIRENT_HEAD:
        step = 1
        if at % 4 == 0 and _order_at(bytes(image[at:at + 12])) == order:
            kind = struct.unpack_from(order + "H", image, at + 2)[0] | ACCURATE
            head, stored, size = (32, 32, DIRENT_HEAD) if kind == DIRENT else (60, 64, INODE_HEAD)
            if kind in (DIRENT, INODE) and at + size <= len(image) and \
                    crc(_as_made(image, at, head, order)) == struct.unpack_from(order + "I", image, at + stored)[0]:
                first, count, step = first if count else at, count + 1, size
        at = image.find(magic, at + step)
    return first, count


def _order_in(window: bytes) -> str | None:
    for order in ("<", ">"):
        magic = struct.pack(order + "H", MAGIC)
        at = window.find(magic)
        while 0 <= at <= len(window) - 12:
            if at % 4 == 0 and _order_at(window[at:at + 12]) == order:
                return order
            at = window.find(magic, at + 1)
    return None


def nand_strip(raw, page: int, oob: int) -> bytearray:
    """A NAND dump's data: each page without the out-of-band bytes that follow it (a last page cut short as it is),
    copied once into a buffer made for it."""
    view, unit = memoryview(raw), page + oob
    count = -(-len(raw) // unit)
    out = bytearray(count * page)
    end = 0
    for k in range(count):
        chunk = view[k * unit:k * unit + page]
        out[k * page:k * page + len(chunk)] = chunk
        end = k * page + len(chunk)
    del out[end:]
    return out


def _nand_probe(fh, first: int) -> str | None:
    """The byte order of a NAND dump with its out-of-band areas interleaved, for a volume whose first MiB holds no
    node: for each layout, the data of the pages read on past their erased start (to MAX_IMAGE), and a node looked
    for in the FIND_IN bytes after it. On NAND the out-of-band areas hold JFFS2's cleanmarkers and ECC, so the
    volume is not erased where its data is. Only a layout that puts `first`, the first byte not erased, in an
    out-of-band area of one of the first 64 pages is tried (JFFS2 writes a cleanmarker there on every erased block),
    so a volume that is not one costs no more reads."""
    for page, oob in NAND_LAYOUTS:
        if first % (page + oob) < page or first >= 64 * (page + oob):
            continue
        step = (FIND_IN // page) * (page + oob)
        at = 0
        try:
            while at < MAX_IMAGE:
                fh.seek(at)
                data = nand_strip(fh.read(step), page, oob)
                if not data:
                    break
                lead = len(data) - len(data.lstrip(b"\xff"))
                if lead < len(data):
                    fh.seek(at + (lead // page) * (page + oob))
                    found = _order_in(nand_strip(fh.read(2 * step), page, oob)[lead % page & ~3:])
                    if found:
                        return found
                    break
                at += step
        except (OSError, ValueError):
            return None
    return None


def _valid_nodes(image, limit: int = NAND_SAMPLE) -> tuple[int, int]:
    """(score, seen): of the first `limit` directory entries and inodes whose header CRC holds, how many more have a
    node CRC that holds than not, and how many were looked at. At most 4 * limit magic numbers are looked at, nodes
    or not, so a sample full of them costs no more."""
    score = seen = hits = 0
    for order in ("<", ">"):
        magic = struct.pack(order + "H", MAGIC)
        at = image.find(magic)
        while 0 <= at <= len(image) - 68 and seen < limit and hits < 4 * limit:
            hits += 1
            if at % 4 == 0 and _order_at(bytes(image[at:at + 12])) == order:
                kind = struct.unpack_from(order + "H", image, at + 2)[0] | ACCURATE
                if kind in (DIRENT, INODE):
                    seen += 1
                    end, stored = (32, 32) if kind == DIRENT else (60, 64)     # the CRC's span, where it is kept
                    score += 1 if crc(_as_made(image, at, end, order)) == struct.unpack_from(order + "I", image, at + stored)[0] \
                        else -1
            at = image.find(magic, at + 1)
    return score, seen


def _first_node(image, limit: int = 1 << 16) -> int | None:
    """Where the first directory entry or inode whose header CRC holds is, among the first `limit` magic numbers
    (on NAND every erased block's out-of-band area has a cleanmarker's before the data)."""
    found = None
    for order in ("<", ">"):
        magic = struct.pack(order + "H", MAGIC)
        at, hits = image.find(magic), 0
        while 0 <= at <= len(image) - 12 and hits < limit and (found is None or at < found):
            hits += 1
            if at % 4 == 0 and _order_at(bytes(image[at:at + 12])) == order and \
                    struct.unpack_from(order + "H", image, at + 2)[0] | ACCURATE in (DIRENT, INODE):
                found = at
                break
            at = image.find(magic, at + 1)
    return found


def _whole(image, at: int, order: str, kind: int, total: int) -> int | None:
    """The bytes a node's CRCs cover, if every one of them holds (a directory entry's or inode's header and data, an
    extended attribute's and a reference's); None if one fails or the node is not of those kinds."""
    view = memoryview(image)
    if kind == DIRENT:
        if total < DIRENT_HEAD or crc(_as_made(view, at, 32, order)) != struct.unpack_from(order + "I", image, at + 32)[0]:
            return None
        nsize = image[at + 28]
        name_crc = struct.unpack_from(order + "I", image, at + 36)[0]
        return 40 + nsize if DIRENT_HEAD + nsize <= total and crc(view[at + 40:at + 40 + nsize]) == name_crc else None
    if kind == INODE:
        if total < INODE_HEAD or crc(_as_made(view, at, 60, order)) != struct.unpack_from(order + "I", image, at + 64)[0]:
            return None
        csize = struct.unpack_from(order + "I", image, at + 48)[0]
        data_crc = struct.unpack_from(order + "I", image, at + 60)[0]
        if INODE_HEAD + csize > total:
            return None
        return 68 + csize if crc(view[at + 68:at + 68 + csize]) == data_crc else None
    if kind == XATTR:
        if total < XATTR_HEAD or crc(_as_made(view, at, 28, order)) != struct.unpack_from(order + "I", image, at + 28)[0]:
            return None
        name_len, value_len = image[at + 21], struct.unpack_from(order + "H", image, at + 22)[0]
        size = name_len + 1 + value_len
        if XATTR_HEAD + size > total:
            return None
        data_crc = struct.unpack_from(order + "I", image, at + 24)[0]
        return 32 + size if crc(view[at + 32:at + 32 + size]) == data_crc else None
    if kind == XREF:
        node_crc = struct.unpack_from(order + "I", image, at + 24)[0]
        return 28 if total >= XREF_SIZE and crc(_as_made(view, at, 24, order)) == node_crc else None
    return None


def whole_across_oob(image, page: int, oob: int) -> tuple[int, bool]:
    """(how many, whether the whole image was looked at): the directory entries, inodes, extended attributes and
    references in the image as it is with every CRC holding that lie across or inside one of a layout's out-of-band
    areas. In a NAND dump there are none (the out-of-band bytes in one cut it), so any are a sign the image is not
    one, and stripping would drop them (the commit security review of 39200dd3). Bounded (the review of 29761f3e):
    a node counted is stepped past as _scan steps past it; only aligned magic numbers whose header CRC holds count
    toward MAX_NODES, for each byte order; at most twice the image's bytes are put through a CRC. A scan that ends
    early says so, and the caller keeps the image as it is."""
    unit, count, budget = page + oob, 0, 2 * len(image)
    for order in ("<", ">"):
        magic = struct.pack(order + "H", MAGIC)
        at, headers = image.find(magic), 0
        while 0 <= at <= len(image) - 12:
            step = 1
            if at % 4 == 0 and _order_at(bytes(image[at:at + 12])) == order:
                headers += 1
                if headers > MAX_NODES:
                    return count, False
                kind, total = struct.unpack_from(order + "HI", image, at + 2)
                kind |= ACCURATE
                inside = at % unit
                if kind in (DIRENT, INODE, XATTR, XREF) and at + total <= len(image) \
                        and (inside >= page or inside + total > page):
                    budget -= min(total, len(image))
                    if budget < 0:
                        return count, False
                    if _whole(image, at, order, kind, total) is not None:
                        count += 1
                        step = max(4, (total + 3) & ~3)      # what it holds is not looked into again
            at = image.find(magic, at + step)
    return count, True


def nand_layout(image) -> tuple[tuple[int, int] | None, tuple[int, int]]:
    """((page, out-of-band size) or None, the image's own (score, seen)): a NAND dump with its out-of-band areas
    interleaved is told by a sample of NAND_SAMPLE_PAGES pages from its first magic number on. A layout is taken
    only when the image as it is has a node whose CRC fails there (one cut by out-of-band bytes), and only the
    layout whose data scores best (_valid_nodes), better than the image as it is: an image whose nodes are whole
    is never read another way (the commit security review of 120da3fc: nodes only the image as it is holds would
    have been dropped unsaid)."""
    first = _first_node(image)
    if first is None:
        return None, (0, 0)
    plain = None
    best, layout = None, None
    for page, oob in NAND_LAYOUTS:
        unit = page + oob
        if len(image) % unit or len(image) < unit:
            continue
        base = first - first % unit
        window = image[base:base + NAND_SAMPLE_PAGES * unit]
        if plain is None:
            plain = _valid_nodes(window)
            if plain[0] == plain[1]:                 # every node there whole as it is: not NAND, or nothing to mend
                return None, plain
        found = _valid_nodes(nand_strip(window, page, oob))[0]
        if found > plain[0] and (best is None or found > best):
            best, layout = found, (page, oob)
    return layout, plain or (0, 0)


def _order_at(head: bytes) -> str | None:
    for order in ("<", ">"):
        magic, _type, _total, check = struct.unpack(order + "HHII", head)
        if magic in (MAGIC, MAGIC_OLD) and crc(_as_made(head, 0, 8, order)) == check:
            return order
    return None


def is_jffs2(fh) -> bool:
    return byte_order(fh) is not None


@dataclass
class Entry:
    path: str
    name: str
    kind: str                     # file | dir | symlink | other
    size: int
    ref: int = 0                  # the inode number (a deleted name: DELETED_REF and up)
    runs: list = field(default_factory=list)
    btime: int | None = None
    mtime: int | None = None
    ctime: int | None = None
    atime: int | None = None
    link: str | None = None
    attributes: int | None = None
    uid: int | None = None
    gid: int | None = None
    deleted: bool = False
    ino: int = 0
    note: str | None = None
    streams: list = field(default_factory=list)          # the extended attributes in effect, as Stream
    attribute_history: list = field(default_factory=list)  # earlier ones: {name, value, state}


@dataclass
class Stream:
    """An extended attribute in effect: listed as a named stream of its file, its value read through open_stream."""
    name: str
    size: int
    value: bytes = b""
    deleted: bool = False


@dataclass
class _Data:
    version: int
    offset: int
    dsize: int
    isize: int
    compr: int
    at: int                       # where its compressed data starts in the image
    csize: int


class JFFS2:
    def __init__(self, fh, order: str | None = None):
        given, order = order, order or byte_order(fh)
        if order is None:
            raise Jffs2Error("no JFFS2 node at the start of the volume")
        self.order = order
        fh.seek(0, io.SEEK_END)
        size = fh.tell()
        self.problems: list[str] = bounded.Notes()
        self.unreadable: dict[str, str] = {}
        if size > MAX_IMAGE:
            self.problems.append(f"the volume is {size} bytes: only its first {MAX_IMAGE} read")
            size = MAX_IMAGE
        fh.seek(0)
        self.image = fh.read(size)
        self.nand, plain = nand_layout(self.image)   # (page, out-of-band bytes) of a NAND dump with them interleaved
        if self.nand is not None:
            across, complete = whole_across_oob(self.image, *self.nand)
            if across or not complete:
                said = (f"{across} nodes with every CRC holding lie across those out-of-band areas, which a NAND dump "
                        "cannot have" if across else "too many nodes to check that none with every CRC holding lies "
                        "across those out-of-band areas")
                self.problems.append(
                    f"the volume looks like a NAND dump of {self.nand[0]}-byte pages with {self.nand[1]} bytes out of "
                    f"band each, but {said}: read as it is, so as not to drop them")
                self.nand = None
        if self.nand is not None:
            data = nand_strip(self.image, *self.nand)
            self.image = None                        # the dump let go first: never more than two copies held
            self.image = bytes(data)
            del data
            whole = (plain[0] + plain[1]) // 2
            self.problems.append(
                f"read as a NAND dump: {self.nand[0]}-byte pages, each followed by {self.nand[1]} bytes out of band, "
                f"taken out (in the sample that chose it, read as it is, {whole} of {plain[1]} directory entries and "
                "inodes had CRCs that hold and the rest did not; those nodes are read as the NAND data has them)")
            self.order = given or _order_in(self.image[len(self.image) - len(self.image.lstrip(b"\xff")):][:FIND_IN]) \
                or self.order
        self.counts = {"nodes": 0, "obsolete": 0, "bad_crc": 0, "other": 0}
        self.dirents: dict[tuple[int, bytes], tuple[int, int, int, int]] = {}   # (pino, name) -> (version, ino, type, mctime)
        self.named: dict[tuple[int, bytes], dict[int, tuple[int, int, int]]] = {}  # (pino, name) -> {ino: (version, type, mctime)}
        self.meta: dict[int, tuple] = {}         # ino -> (version, mode, uid, gid, isize, atime, mtime, ctime)
        self.data: dict[int, list[_Data]] = {}
        self.folder_times: dict[int, tuple[int, int]] = {}   # inode -> (version, mctime) of the newest entry in it
        self.xdatums: dict[int, tuple[int, str, bytes]] = {}     # attribute ID -> (version, full name, value)
        self.xrefs: dict[int, dict[int, int]] = {}               # inode -> {attribute ID: highest sequence number}
        # The same of nodes marked as no longer used (NOR flash only): never part of the live tree. A file deleted there
        # has nothing else: Linux writes no deleting entry, it marks the file's entry and its nodes
        self._unused_dirents: dict[tuple[int, bytes], tuple[int, int, int, int]] = {}
        self._unused_times: dict[int, tuple[int, int]] = {}
        self._unused_meta: dict[int, tuple] = {}
        self._unused_data: dict[int, list[_Data]] = {}
        self._unused_versions: dict[tuple[int, int], tuple[int, int]] = {}   # (inode, version) -> its node's CRCs
        self._unused_xdatums: dict[int, tuple[int, str, bytes]] = {}
        self._unused_xrefs: dict[int, dict[int, int]] = {}
        self.renumbered: set[int] = set()        # inodes whose name may be another file's (_number_again)
        self._damaged: dict[int, list[tuple[int, int, int]]] = {}   # inode -> (version, offset, size) of its damaged nodes
        self._lost = [0, 0]                      # places and bytes where neither a whole node nor erased flash is
        self._live_lost: dict[int, str] = {}
        self.mixed: set[int] = set()             # inodes with two such nodes of one version: of more than one file
        self._crc_left: int | None = None        # how much more of damaged inodes' data is put through a CRC (_inside)
        self._scan()
        self._take_unused()
        # What the names of one inode share, by inode: built once, however many names a crafted flash gives it
        self._attribute_lists: dict[int, tuple[list, list, int]] = {}
        self._links: dict[int, str | Jffs2Error] = {}
        self._gaps: dict[int, str] = {}
        self._attribute_room, self._attributes_left_out = MAX_ATTRIBUTE_BYTES, 0
        self._paths = bounded.Paths()
        self._entries: list[Entry] | None = None
        self._by_ref: dict[int, Entry] = {}
        self.root_entry = Entry("/", "", "dir", 0, 1, attributes=0o40755)

    def taken(self) -> int:
        """How many names and inodes were read, every CRC of theirs holding: what the image has in this byte order."""
        return len(self.dirents) + len(self.meta)

    def describe(self) -> str:
        endian = "big-endian" if self.order == ">" else "little-endian"
        if self.nand is not None:
            endian += (f"; a NAND dump: {self.nand[0]}-byte pages, each followed by {self.nand[1]} bytes out of band, "
                       "taken out")
        return (f"JFFS2 file system ({endian}; {self.counts['nodes']} nodes, {self.counts['obsolete']} obsolete, "
                f"{self.counts['bad_crc']} with a wrong CRC)")

    def _scan(self) -> None:
        """Read the nodes, as Linux does: after each it goes on by the size that its header gives, whether or not the rest
        of it holds. A header alone could so have whole nodes passed by. Those are read as well, apart (_inside)."""
        rests: list[tuple[int, int]] = []
        whole = self._walk(0, len(self.image), rests)
        self._inside_names: set[tuple[int, bytes]] = set()
        self._inside_inodes: set[int] = set()
        self._inside_xids: set[int] = set()
        if whole and rests:
            whole = self._inside(rests)
        if not whole:
            self.problems.always(f"more than {MAX_NODES} nodes: the rest not read")
        if self._lost[0]:
            said = (f"{self._lost[1]} bytes in {self._lost[0]} places hold neither a whole node nor erased flash (damage, or a write "
                    "that was cut off): names can be missing from any folder, and any file can be given as it was before")
            self.problems.always(said)
            self.unreadable["/"] = IN_PART + said

    def _place(self, start: int, end: int) -> None:
        """Count what lies between two nodes where it is neither erased flash nor the few zeros that Linux pads with. None of
        the volumes Linux and mkfs.jffs2 wrote (tests/fixtures) has such a place."""
        left = self.image[start:end].strip(b"\xff")
        if left and (len(left) >= 12 or left.strip(b"\0")):
            self._lost[0] += 1
            self._lost[1] += end - start

    def _walk(self, at: int, end: int, rests: list | None = None) -> bool:
        """Read the nodes from `at` to `end`; False past MAX_NODES. With `rests`, by the sizes that they give, and what
        their CRCs do not cover of those, where there can be nodes in it, is put there; else by what the CRCs cover."""
        image, order = self.image, self.order
        magic = struct.pack(order + "H", MAGIC)
        done, at = at, image.find(magic, at, end)
        while 0 <= at <= end - 12:
            if at % 4:
                at = image.find(magic, at + 1, end)
                continue
            _m, nodetype, total, check = struct.unpack_from(order + "HHII", image, at)
            sound = crc(_as_made(image, at, 8, order)) == check
            if not sound or total < 12 or at + total > len(image):
                self.counts["bad_crc"] += not sound
                at = image.find(magic, at + 4, end)
                continue
            self.counts["nodes"] += 1
            if self.counts["nodes"] > MAX_NODES:
                return False
            total = min(total, end - at)
            covered = self._node(at, total, nodetype)
            read = ((covered or 12) + 3) & ~3
            if rests is None:
                self._inside_count += covered > 0
            else:
                if image.find(magic, at + read, at + total) >= 0:
                    rests.append((at + read, at + total))
                read = (total + 3) & ~3
                self._place(done, at)
                if not covered and nodetype | ACCURATE in (DIRENT, INODE, XATTR, XREF):
                    self._place(at, at + total)
                done = at + read
            at = image.find(magic, at + read, end)
        if rests is not None:
            self._place(done, end)
        return True

    def _node(self, at: int, total: int, nodetype: int) -> int:
        """Read one node: how many bytes its CRCs cover, 0 where one does not hold or it is of another kind."""
        accurate = bool(nodetype & ACCURATE)
        self.counts["obsolete"] += not accurate and nodetype & 0xC000 == 0xC000
        kind = nodetype | ACCURATE
        if kind == DIRENT and total >= DIRENT_HEAD:
            return self._dirent(at, total, accurate)
        if kind == INODE and total >= INODE_HEAD:
            return self._inode(at, total, accurate)
        if kind == XATTR and total >= XATTR_HEAD:
            return self._xattr(at, total, accurate)
        if kind == XREF and total >= XREF_SIZE:
            return self._xref(at, accurate)
        self.counts["other"] += 1
        return 0

    KEPT = ("dirents", "named", "meta", "data", "folder_times", "xdatums", "xrefs", "_unused_dirents", "_unused_times",
            "_unused_meta", "_unused_data", "_unused_versions", "_unused_xdatums", "_unused_xrefs")

    def _inside(self, rests: list[tuple[int, int]]) -> bool:
        """Read the nodes that lie in what others say is theirs. They can be the flash's own, behind a damaged or made-up
        header, or what a file holds (a flash image): they only add what no node outside gives, each with a note, and
        never take its place (the commit security review of 4f625159)."""
        outside, mixed = {kept: getattr(self, kept) for kept in self.KEPT}, self.mixed
        for kept in self.KEPT:
            setattr(self, kept, {})
        self.mixed, self._crc_left, self._inside_count, self._unchecked = set(), CRC_BYTES, 0, 0
        whole = all(self._walk(start, end) for start, end in rests)
        self._crc_left = None
        found = {kept: getattr(self, kept) for kept in self.KEPT}
        for kept in self.KEPT:
            setattr(self, kept, outside[kept])
        newer = sum(key in outside["dirents"] and value[0] > outside["dirents"][key][0]
                    for key, value in found["dirents"].items())
        newer += sum(ino in outside["meta"] and value[0] > outside["meta"][ino][0] for ino, value in found["meta"].items())
        known_names = outside["dirents"].keys() | outside["_unused_dirents"].keys()
        known_inodes = outside["meta"].keys() | outside["_unused_meta"].keys()
        self._inside_names = (found["dirents"].keys() | found["_unused_dirents"].keys()) - known_names
        self._inside_inodes = (found["meta"].keys() | found["_unused_meta"].keys()) - known_inodes
        self._inside_xids = (found["xdatums"].keys() | found["_unused_xdatums"].keys()) - (
            outside["xdatums"].keys() | outside["_unused_xdatums"].keys())
        self.mixed = mixed | self.mixed & self._inside_inodes
        for kept in self.KEPT:
            new = (self._inside_names if kept in ("dirents", "named", "_unused_dirents") else
                   self._inside_xids if kept in ("xdatums", "_unused_xdatums") else self._inside_inodes)
            for key, value in found[kept].items():
                if key in new or kept == "_unused_versions" and key[0] in new:
                    outside[kept].setdefault(key, value)
        attributes = len((found["xrefs"].keys() | found["_unused_xrefs"].keys()) - self._inside_inodes)
        if self._inside_count:
            self.problems.always(
                f"{self._inside_count} whole nodes lie in what other nodes say is theirs. Linux passes them by. The "
                f"{len(self._inside_names)} names and {len(self._inside_inodes)} inodes that no node outside gives are listed"
                + (f"; {newer} are of a later version than the node outside, which is the one that is read" if newer else "")
                + (f"; {attributes} other inodes have references to attributes in them, which are not read" if attributes
                   else ""))
        if self._unchecked:
            self.problems.always(f"{self._unchecked} nodes of inodes or attributes in what other nodes say is theirs were not checked, and are "
                                 "not read: too much of them overlaps")
        return whole

    def _take_unused(self) -> None:
        """Give what nodes marked as no longer used hold to what has no other: a name with no entry in use is
        deleted (its time is not known: None), an inode with no node in use is a deleted file's, read from those. An
        inode with one in use is not: an older version of the file, or an earlier file's (after a mount, Linux may
        give a deleted file's number again)."""
        for key, (version, _ino, dtype, _mctime) in self._unused_dirents.items():
            self.dirents.setdefault(key, (version, 0, dtype, None))
        self.unused = set(self._unused_meta) - set(self.meta)
        self.mixed &= self.unused
        for ino in self.unused:
            self.meta[ino], self.data[ino] = self._unused_meta[ino], self._unused_data[ino]
            times = max(self.folder_times.get(ino, (-1, 0)), self._unused_times.get(ino, (-1, 0)))
            if times[0] >= 0:
                self.folder_times[ino] = times
        del self._unused_dirents, self._unused_meta, self._unused_data, self._unused_times, self._unused_versions

    # Each of these gives how many bytes the node's CRCs cover, if they hold, else 0

    def _dirent(self, at: int, total: int, accurate: bool) -> int:
        image, order = self.image, self.order
        pino, version, ino, mctime, nsize, dtype = struct.unpack_from(order + "IIIIBB", image, at + 12)
        node_crc, name_crc = struct.unpack_from(order + "II", image, at + 32)
        name = image[at + DIRENT_HEAD:at + DIRENT_HEAD + nsize]
        if (crc(_as_made(image, at, 32, order)) != node_crc or len(name) != nsize or DIRENT_HEAD + nsize > total
                or crc(name) != name_crc or not nsize):
            self.counts["bad_crc"] += 1
            return 0
        times = self.folder_times if accurate else self._unused_times
        if version > times.get(pino, (-1, 0))[0]:
            times[pino] = version, mctime
        key = (pino, name)
        entries = self.dirents if accurate else self._unused_dirents
        have = entries.get(key)
        if have is None or version > have[0]:
            entries[key] = (version, ino, dtype, mctime)
        if ino:                                  # every inode the name has named, with the newest entry for each
            named = self.named.setdefault(key, {})
            if ino not in named or version > named[ino][0]:
                named[ino] = (version, dtype, mctime)
        return DIRENT_HEAD + nsize

    def _inode(self, at: int, total: int, accurate: bool) -> int:
        image, order = self.image, self.order
        (ino, version, mode, uid, gid, isize, atime, mtime, ctime, offset, csize, dsize, compr, _usercompr,
         _flags, data_crc, node_crc) = struct.unpack_from(order + "IIIHHIIIIIIIBBHII", image, at + 12)
        if crc(_as_made(image, at, 60, order)) != node_crc or INODE_HEAD + csize > total:
            self.counts["bad_crc"] += 1
            return 0
        if self._crc_left is not None and csize > self._crc_left:       # crafted ones can overlap (_inside)
            self._unchecked += 1
            return 0
        if csize and crc(image[at + INODE_HEAD:at + INODE_HEAD + csize]) != data_crc:
            self.counts["bad_crc"] += 1
            if self._crc_left is not None:
                self._crc_left -= csize
            elif accurate:                       # its head holds: whose it is, and what it changed, is known
                self._damaged.setdefault(ino, []).append((version, offset, dsize))
            return 0
        metas, datas = (self.meta, self.data) if accurate else (self._unused_meta, self._unused_data)
        have = metas.get(ino)
        if have is None or version > have[0]:
            metas[ino] = (version, mode, uid, gid, isize, atime, mtime, ctime)
        if not accurate and self._unused_versions.setdefault((ino, version), (node_crc, data_crc)) != (
                node_crc, data_crc):
            self.mixed.add(ino)
        datas.setdefault(ino, []).append(_Data(version, offset, dsize, isize, compr, at + INODE_HEAD, csize))
        return INODE_HEAD + csize

    def _xattr(self, at: int, total: int, accurate: bool) -> int:
        image, order = self.image, self.order
        xid, version, prefix, name_len, value_len, data_crc, node_crc = struct.unpack_from(order + "IIBBHII", image,
                                                                                            at + 12)
        if self._crc_left is not None and name_len + 1 + value_len > self._crc_left:
            self._unchecked += 1
            return 0
        data = image[at + XATTR_HEAD:at + XATTR_HEAD + name_len + 1 + value_len]
        if (crc(_as_made(image, at, XATTR_HEAD - 4, order)) != node_crc or XATTR_HEAD + len(data) > total
                or len(data) != name_len + 1 + value_len or crc(data) != data_crc):
            self.counts["bad_crc"] += 1
            self._crc_left = None if self._crc_left is None else self._crc_left - len(data)
            return 0
        name = XPREFIXES.get(prefix, f"prefix {prefix}.") + data[:name_len].decode("utf-8", "surrogateescape")
        datums = self.xdatums if accurate else self._unused_xdatums
        have = datums.get(xid)
        if have is None or version > have[0]:
            datums[xid] = (version, name, data[name_len + 1:])
        return XATTR_HEAD + len(data)

    def _xref(self, at: int, accurate: bool) -> int:
        image, order = self.image, self.order
        ino, xid, seqno, node_crc = struct.unpack_from(order + "IIII", image, at + 12)
        if crc(_as_made(image, at, XREF_SIZE - 4, order)) != node_crc:
            self.counts["bad_crc"] += 1
            return 0
        refs = (self.xrefs if accurate else self._unused_xrefs).setdefault(ino, {})
        if xid in refs or len(refs) < MAX_ATTRS:
            refs[xid] = max(refs.get(xid, -1), seqno)
        elif len(refs) == MAX_ATTRS:
            self.problems.append(f"inode {ino}: more than {MAX_ATTRS} attribute references: the rest not read")
            refs[-1] = -1                          # said once
        return XREF_SIZE

    def _attributes(self, entry: Entry, ino: int) -> None:
        """Give the entry its inode's extended attributes in effect (streams), and the earlier ones the flash still
        holds: the same lists for each of the inode's names."""
        kept = self._attribute_lists.get(ino)
        if kept is None:
            streams, history = self._attributes_of(ino)
            # what the index keeps of them, for each name
            size = sum(64 + len(st.name) for st in streams) + sum(64 + len(h["value"] or b"") for h in history)
            kept = self._attribute_lists[ino] = streams, history, size
        streams, history, size = kept
        if size > self._attribute_room:
            self._attributes_left_out += 1
            return
        self._attribute_room -= size
        entry.streams, entry.attribute_history = streams, history

    def _attributes_of(self, ino: int) -> tuple[list, list]:
        in_effect, history = [], []
        by_name: dict[str, list[tuple[int, int]]] = {}
        unknown = 0
        unused = dict(self._unused_xrefs.get(ino, {}))
        refs = self.xrefs.get(ino, {})
        if ino in self.unused:                     # a deleted file: its references marked too are all it has
            refs, unused = {xid: max(refs.get(xid, -1), unused.get(xid, -1)) for xid in refs | unused}, {}
        values: dict[int, bytes] = {}
        for xid, seqno in refs.items():
            if xid < 0:
                continue                           # the marker of references not kept
            datum = self.xdatums.get(xid)
            if datum is None and xid in self._unused_xdatums and ino not in self.unused:
                unused[xid] = seqno                # Linux skips the attribute's node, so gives no such attribute
                continue
            datum = datum or self._unused_xdatums.get(xid)
            if datum is None:
                unknown += 1
                continue
            values[xid] = datum[2]
            by_name.setdefault(datum[1], []).append((seqno, xid))
        for name in sorted(by_name):
            refs = sorted(by_name[name], reverse=True)
            seqno, xid = refs[0]                  # the newest reference decides
            if not seqno & XREF_DELETED:
                value = values[xid]
                in_effect.append(Stream(name, len(value), value))
            for old_seqno, old_xid in refs[0 if seqno & XREF_DELETED else 1:]:
                history.append({
                    "name": name, "value": values[old_xid], "sequence": old_seqno,
                    "state": "removed" if old_seqno & XREF_DELETED else "replaced by a later value"})
        for xid, seqno in sorted(unused.items(), key=lambda ref: -ref[1]):
            datum = self._unused_xdatums.get(xid) or self.xdatums.get(xid)
            if xid >= 0 and xid not in values and datum is not None:
                history.append({"name": datum[1], "value": datum[2], "sequence": seqno,
                                "state": "marked as no longer used: replaced, removed, or an earlier file's with this "
                                         "inode number"})
        if unknown:
            history.append({"name": None, "value": None, "state": f"{unknown} reference(s) to an attribute whose node "
                                                                  "is not on the flash", "sequence": None})
        return in_effect, history

    def open_stream(self, entry: Entry, name: str):
        found = next((s for s in entry.streams if s.name == name), None)
        if found is None:
            raise Jffs2Error(f"no extended attribute named {name!r}")
        return io.BytesIO(found.value)

    def _kind(self, ino: int, dtype: int) -> str:
        meta = self.meta.get(ino)
        if meta is not None:
            mode = meta[1]
            if stat.S_ISDIR(mode):
                return "dir"
            if stat.S_ISREG(mode):
                return "file"
            if stat.S_ISLNK(mode):
                return "symlink"
            return "other"
        return DT_TYPES.get(dtype, "other")

    def entries(self) -> list[Entry]:
        """The live tree, then what deleted files the flash still holds: a name whose newest entry deletes it (or a
        name now given to another inode) with the inode it named before, read from that inode's nodes; the names in
        a deleted folder the same way; a deleted name whose inode has no node left, as the name only; and an inode
        whose nodes are left but that no entry names any more, at the root as "(inode N)". Names whose folder no entry
        reaches are listed under it, as "/(inode N)/NAME": they are not known to be deleted."""
        if self._entries is not None:
            return self._entries
        children: dict[int, list[tuple[bytes, int, int, int, int]]] = {}
        for (pino, name), (version, ino, dtype, mctime) in self.dirents.items():
            children.setdefault(pino, []).append((name, version, ino, dtype, mctime))
        out: list[Entry] = []
        self._by_ref[1] = self.root_entry
        if not self.root_entry.streams and not self.root_entry.attribute_history:
            self._attributes(self.root_entry, 1)
        stack = [(self.root_entry, 0)]
        walked = {1}
        while stack:
            folder, depth = stack.pop()
            for name, version, ino, dtype, mctime in sorted(children.get(folder.ino or 1, ())):
                if ino == 0:
                    continue                        # deleted: listed below, with what it named before
                path, shown, odd = self._path(folder, name)
                if not self._paths.take(path):
                    continue
                if (folder.ino or 1, name) in self._inside_names:
                    odd = "; ".join(filter(None, [odd, INSIDE]))
                kind = self._kind(ino, dtype)
                entry = Entry(path, shown, kind, 0, ino, ino=ino, note=odd)
                if odd:
                    self.problems.append(f"{path}: {odd}")
                if self._fill(entry, ino):
                    self.problems.append(f"{path}: no inode node for inode {ino} (its metadata and data are gone)")
                    entry.note = "; ".join(filter(None, [entry.note, NO_NODE]))
                elif lost := self.lost_of(entry):
                    entry.note = "; ".join(filter(None, [entry.note, lost]))
                    self.problems.append(f"{path}: {lost}")
                out.append(entry)
                self._by_ref.setdefault(ino, entry)
                if len(out) > MAX_ENTRIES:
                    self.problems.always(f"more than {MAX_ENTRIES} entries: the rest not listed")
                    self._said_at_the_end(out)
                    self._entries = out
                    return out
                if kind == "dir":
                    if ino in walked:
                        self.problems.append(f"{path}: a folder already listed (a loop, or a second name); not again")
                    elif depth >= MAX_DEPTH:
                        self.problems.append(f"{path}: folders nested deeper than {MAX_DEPTH}; not listed")
                    else:
                        walked.add(ino)
                        stack.append((entry, depth + 1))
        live = {e.ino for e in out} | {1}
        self._deleted(out, live, walked)
        self._said_at_the_end(out)
        self._entries = out
        return out

    def _said_at_the_end(self, out: list[Entry]) -> None:
        marked = {ino for refs in (self.xrefs, self._unused_xrefs) for ino, xids in refs.items()
                  if not self._inside_xids.isdisjoint(xids)} if self._inside_xids else set()
        for entry in [self.root_entry, *out] if self._inside_inodes or marked else ():
            ino = 1 if entry is self.root_entry else entry.ino
            if ino in self._inside_inodes and INSIDE not in (entry.note or ""):
                entry.note = "; ".join(filter(None, [entry.note, INSIDE]))
            elif ino in marked and (entry.streams or entry.attribute_history):
                entry.note = "; ".join(filter(None, [entry.note, f"an extended attribute of it is {INSIDE}"]))
        for said in self._paths.notes():
            self.problems.always(said)
        if self._attributes_left_out:
            self.problems.always(f"{self._attributes_left_out} entries are listed without their extended attributes: "
                                 f"over {MAX_ATTRIBUTE_BYTES} bytes of them on the volume, counted at each name")

    @staticmethod
    def _path(folder: Entry, name: bytes) -> tuple[str, str, str | None]:
        """(the path, the name as it is shown, what is odd about it or None) of `name` in a folder."""
        shown, odd = entry_name(name.decode("utf-8", "backslashreplace"))
        return f"{folder.path.rstrip('/')}/{shown}", shown, odd

    def _fill(self, entry: Entry, ino: int) -> bool:
        """Give the entry its inode's metadata (and a link its target); True when the inode has no node left."""
        meta = self.meta.get(ino)
        if meta is None:
            return True
        meta_version, mode, uid, gid, isize, atime, mtime, ctime = meta
        entry_version, changed = self.folder_times.get(ino, (-1, 0))
        if stat.S_ISDIR(mode) and entry_version > meta_version:
            mtime = ctime = changed       # no inode node is written when a name comes or goes: the entry has the time
        entry.attributes, entry.uid, entry.gid = mode, uid, gid
        entry.size = isize if entry.kind in ("file", "symlink") else 0
        entry.atime, entry.mtime, entry.ctime = (t * 1_000_000_000 for t in (atime, mtime, ctime))
        self._attributes(entry, ino)
        if entry.kind == "symlink":
            if ino not in self._links:
                try:
                    self._links[ino] = self._contents(ino, MAX_LINK).decode("utf-8", "surrogateescape")
                except Jffs2Error as exc:
                    self._links[ino] = exc
            link = self._links[ino]
            if isinstance(link, Jffs2Error):
                self.problems.append(f"{entry.path}: link target not read ({link})")
            else:
                entry.link = link
                if isize > MAX_LINK:
                    self.problems.append(f"{entry.path}: a link of {isize} bytes, over the {MAX_LINK} one has at most: "
                                         f"only its first {MAX_LINK} are shown")
        return False

    def _deleted(self, out: list[Entry], live: set[int], walked: set[int]) -> None:
        """Add what the live tree does not hold (see entries): the deleted names of its folders and of the deleted
        folders found there; then the names in folders that nothing reaches; then the inodes nothing names."""
        self._next_ref = DELETED_REF
        self._shown: set[int] = set()               # inodes given a name here (a hard link: each of its names)
        self._by_pino: dict[int, list[bytes]] = {}
        self._held_by: dict[int, set[int]] = {}     # the folders whose newest entry of some name is this inode
        for (pino, name), (_version, ino, _type, _mctime) in self.dirents.items():
            self._by_pino.setdefault(pino, []).append(name)
            if ino:
                self._held_by.setdefault(ino, set()).add(pino)
        self._postponed: dict[int, tuple] = {}      # folders a deleted one names and one not reached yet names too
        self._reached_all = False
        # (folder, its inode, depth, its state): a live folder at its depth in the tree, a deleted one a level below its
        # parent, so a chain of deleted folders stops at MAX_DEPTH as the live walk does (the commit security review of
        # b1962f48)
        folders, self._listed = [], set()
        for e in [self.root_entry, *out]:
            ino = e.ino or 1
            if e.kind == "dir" and ino not in self._listed:
                self._listed.add(ino)
                folders.append((e, ino, e.path.count("/") if e.path != "/" else 0, "live"))
        self._listed |= walked
        if not self._names_of(folders, out, live):
            return
        # Folders that hold names and that no name reached: the entry naming them is gone, or was never there. First
        # those no other such folder names, so that a folder in one is listed inside it
        unreached = [pino for pino in self._by_pino if pino not in self._listed]
        inside = {i for pino in unreached for name in self._by_pino[pino] for i in self.named.get((pino, name), ())}
        order = sorted(unreached, key=lambda pino: (pino in inside, pino))
        found = 0
        # Those a deleted folder names as well come last, and are listed where a folder that is not known to be deleted
        # names them, if one does; then under the deleted one
        for pino in [p for p in order if p not in self._postponed] + [None] + [p for p in order if p in self._postponed]:
            if pino is None:
                self._reached_all = True
                for entry, ino, depth, state in list(self._postponed.values()):
                    if ino not in self._listed:
                        self._listed.add(ino)
                        if not self._names_of([(entry, ino, depth, state)], out, live):
                            return
                continue
            if pino in self._listed:
                continue
            self._listed.add(pino)
            entry = Entry(f"/(inode {pino})", f"(inode {pino})", "dir", 0, self._next_ref, ino=pino)
            again = pino in self.meta and self._kind(pino, 0) != "dir"
            if not again:
                self._fill(entry, pino)
            entry.note = ("a folder that is not reachable: "
                          + (f"number {pino} is another file's now" if again else
                             self._known_as(pino) or "no entry on the flash names it") + ". "
                          f"Whether it was deleted is not known. Its {len(self._by_pino[pino])} name(s) are on the flash "
                          f"and are listed in it")
            found += 1
            if not self._add(out, entry) or not self._names_of([(entry, pino, 1, "unreached")], out, live):
                return
        if found:
            self.problems.always(f"{found} folder(s) that no listed folder names hold names: they are listed at the "
                                 f"root as (inode N), with their names in them, and are not known to be deleted")
        for ino in sorted(set(self.meta) - live - self._shown - self._listed):
            kind = self._kind(ino, 0)
            entry = Entry(f"/(inode {ino})", f"(inode {ino})", kind, 0, self._next_ref, deleted=True, ino=ino)
            self._fill(entry, ino)
            known = self._known_as(ino)
            entry.note = (f"not reachable: {known}; inode {ino}, read from its {len(self.data.get(ino, ()))} node(s) on "
                          f"the flash" if known else
                          f"deleted: inode {ino}'s {len(self.data.get(ino, ()))} node(s) are still on the flash, but "
                          "no directory entry left names it (its name and folder are unknown; listed at the root). It is "
                          "as the newest node left has it, which need not be its last state"
                          + ("; part of the flash is damaged: the entry that names it can be there, and the file not deleted"
                             if self._lost[0] else "")
                          ) + self._missing(entry, ino)
            entry.deleted = not known
            if not self._add(out, entry):
                return

    def _known_as(self, ino: int) -> str:
        """What entries on the flash say of an inode that no listed name reaches: its name and folder, or ""."""
        if not hasattr(self, "_names_by_ino"):
            self._names_by_ino = {}
            for key, inos in self.named.items():        # those that only nodes inside others give come last (_inside)
                for i in inos:
                    self._names_by_ino.setdefault(i, key)
        if ino not in self._names_by_ino:
            return ""
        pino, name = self._names_by_ino[ino]
        shown = entry_name(name.decode("utf-8", "backslashreplace"))[0]
        return f"an entry names it {shown!r} in the folder of inode {pino}" + (
            f" (a name {INSIDE})" if (pino, name) in self._inside_names else "")

    def _names_of(self, folders: list, out: list[Entry], live: set[int]) -> bool:
        """The names each of `folders`, and each folder found in them, held and no longer holds; with a folder that is
        deleted or not reached, also those it still holds, which the live tree could not list. False at the limit."""
        while folders:
            folder, pino, depth, state = folders.pop()
            within = "" if state != "unreached" else f"; its folder, inode {pino}, is not reachable"

            def enter(entry: Entry, ino: int, state: str) -> None:
                if ino in self._listed or ino in self._postponed and state == "deleted":
                    return
                if state == "deleted" and not self._reached_all and depth + 1 < MAX_DEPTH and any(
                        p != pino and p not in self._listed for p in self._held_by.get(ino, ())):
                    self._postponed[ino] = entry, ino, depth + 1, state
                    return
                self._listed.add(ino)
                if depth + 1 >= MAX_DEPTH:
                    self.problems.append(f"{entry.path}: folders nested deeper than {MAX_DEPTH}; not listed")
                else:
                    folders.append((entry, ino, depth + 1, state))

            for name in sorted(self._by_pino.get(pino, ())):
                key = (pino, name)
                newest_version, newest_ino, newest_type, deleted_at = self.dirents[key]
                path, shown_name, odd = self._path(folder, name)
                odd = "".join(f"; {said}" for said in (odd, INSIDE if key in self._inside_names else None) if said)
                former = sorted(((v, i, t, m) for i, (v, t, m) in self.named.get(key, {}).items()
                                 if i != newest_ino and i not in live), reverse=True)
                if state != "live" and newest_ino:
                    # its newest entry names an inode, and only its folder is gone: this was given as an inode that "no
                    # directory entry left names", or not at all
                    self._shown.add(newest_ino)
                    kind = self._kind(newest_ino, newest_type)
                    entry = Entry(path, shown_name, kind, 0, self._next_ref, deleted=state == "deleted", ino=newest_ino)
                    gone = self._fill(entry, newest_ino)
                    entry.note = (("in a deleted folder, with no entry left that deletes this name"
                                   if state == "deleted" else
                                   f"its folder, inode {pino}, is not reachable: whether it was deleted is not known")
                                  + f" (entry version {newest_version}): inode {newest_ino}, "
                                  + ("which has no node left: the name only" if gone else
                                     f"read from its {len(self.data.get(newest_ino, ()))} node(s) on the flash")
                                  + self._missing(entry, newest_ino) + odd)
                    if not self._add(out, entry):
                        return False
                    if kind == "dir" or newest_ino in self._by_pino:
                        enter(entry, newest_ino, state)
                if newest_ino == 0 and not any(i in self.meta for _v, i, _t, _m in former):
                    # the name only: no node of an inode it named is left
                    named_ino = former[0][1] if former else 0
                    note = f"deleted ({_entry_said(newest_version, deleted_at)}): the name only"
                    if named_ino:
                        note += f"; it named inode {named_ino}, which has no node left"
                    else:
                        # a renamed file's old name, or one name of a hard-linked file: its file lives on
                        alive = sorted(i for i in self.named.get(key, {}) if i in live and i in self._by_ref)
                        if alive:
                            note += (f"; it named inode {alive[0]}, which is not deleted: its file is "
                                     f"{self._by_ref[alive[0]].path} ("
                                     + ("renamed, or another name of it)" if deleted_at is not None else
                                        "renamed, another name of it, or a later file given the same number)"))
                    held = named_ino in self._by_pino and named_ino not in self._listed
                    entry = Entry(path, shown_name, "dir" if held else DT_TYPES.get(newest_type, "other"), 0,
                                  self._next_ref, deleted=True, ino=0,
                                  mtime=None if deleted_at is None else deleted_at * 1_000_000_000,
                                  note=note + within + odd)
                    if not self._add(out, entry):
                        return False
                    if held:                        # a folder whose own nodes are gone, and names it held are not
                        enter(entry, named_ino, "deleted")
                    continue
                for version, ino, dtype, named_at in former:
                    if ino not in self.meta:
                        continue
                    self._shown.add(ino)
                    kind = self._kind(ino, dtype)
                    entry = Entry(path, shown_name, kind, 0, self._next_ref, deleted=True, ino=ino)
                    self._fill(entry, ino)
                    how = (f"deleted, when is not known: {_entry_said(newest_version, None)}" if deleted_at is None
                           else f"deleted by entry version {newest_version} at {_utc(deleted_at)}" if newest_ino == 0
                           else f"an earlier file of this name (entry version {version}); the name is inode "
                                f"{newest_ino}'s now")
                    entry.note = (f"{how}: inode {ino}, read from its {len(self.data.get(ino, ()))} node(s) still on "
                                  "the flash (a deleted file's nodes are obsolete, and garbage collection erases them: "
                                  "it is as the newest one left has it, which need not be its last state)"
                                  + self._missing(entry, ino) + self._number_again(ino, named_at) + within + odd)
                    if not self._add(out, entry):
                        return False
                    if kind == "dir":
                        enter(entry, ino, "deleted")
        return True

    def _missing(self, entry: Entry, ino: int) -> str:
        """For a deleted file: the byte ranges of its size that no node left covers (garbage collection erased
        them), which read as zeros. The kernel writes a node for a hole too (ZERO), so a file whole on the flash
        has none."""
        if ino not in self._gaps:
            self._gaps[ino] = self._missing_of(entry, ino)
        return self._gaps[ino]

    def _number_again(self, ino: int, named_at: int) -> str:
        """For a deleted file whose nodes are marked as no longer used: that its name may be another file's. After a
        mount Linux gives numbers on from the highest in use, so a deleted file's can be given again."""
        if ino not in self.unused or named_at <= max(self.meta[ino][6:8]):
            return ""
        self.renumbered.add(ino)
        return (f"; it got this name at {_utc(named_at)}, after the time of its last node: it was renamed or linked then, "
                f"or number {ino} was given to another file after a mount, and these nodes are the earlier file's")

    def _missing_of(self, entry: Entry, ino: int) -> str:
        if ino in self.mixed:
            return (f"; its nodes are of more than one deleted file (number {ino} was given again), which cannot be told "
                    "apart: its size and times are one's of them, its contents are not read")
        if entry.kind != "file":
            return ""
        nodes = self.data.get(ino, ())
        last = max((n.version for n in nodes), default=0)
        lost = last - len({n.version for n in nodes if n.version})
        older = (f"; {lost} of its {last} versions are in no node left (written over, or erased), so what they changed "
                 "may be given as it was before") if lost else ""
        return older + self._holes(entry, nodes)

    def lost_of(self, entry: Entry) -> str:
        """What is known to be lost of a file or link that is not deleted. Linux writes a node for a hole too, so bytes in no node
        are lost ones; a node whose head holds and whose data does not says what it changed. One lost whole says nothing."""
        ino = entry.ino
        if entry.kind not in ("file", "symlink") or not self.data.get(ino):
            return ""
        if ino not in self._live_lost:
            nodes = self.data[ino]
            newest = max(n.version for n in nodes)
            later: dict[tuple[int, int], int] = {}          # (offset, size) -> the last version that wrote just that
            for n in nodes:
                later[n.offset, n.dsize] = max(later.get((n.offset, n.dsize), -1), n.version)
            size = self.meta[ino][4]
            damaged = sorted({(offset, offset + dsize) for version, offset, dsize in self._damaged.get(ino, ())
                              if later.get((offset, dsize), -1) < version and (version > newest or offset < size)})
            said = [self._holes(entry, nodes, "a node of it is damaged or lost").strip("; ")]
            if damaged:
                shown = ", ".join(f"{a}-{b - 1}" for a, b in damaged[:8] if b > a) + (", ..." if len(damaged) > 8 else "")
                said.append(f"{len(damaged)} of its nodes are damaged (a wrong checksum), so what they wrote is given as it was before, or "
                            f"as zeros" + (f": bytes {shown}" if shown else ""))
            self._live_lost[ino] = "; ".join(filter(None, said))
        return self._live_lost[ino]

    @staticmethod
    def _holes(entry: Entry, nodes, why: str = "garbage collection erased them") -> str:
        if not entry.size:
            return ""
        covered = sorted((n.offset, n.offset + n.dsize) for n in nodes if n.dsize)
        gaps, at = [], 0
        for start, end in covered:
            if start > at:
                gaps.append((at, start))
            at = max(at, end)
            if at >= entry.size:
                break
        if at < entry.size:
            gaps.append((at, entry.size))
        gaps = [(a, min(b, entry.size)) for a, b in gaps if a < entry.size]
        if not gaps:
            return ""
        missing = sum(b - a for a, b in gaps)
        shown = ", ".join(f"{a}-{b - 1}" for a, b in gaps[:8]) + (", ..." if len(gaps) > 8 else "")
        return (f"; {missing} of its {entry.size} bytes are in no node left ({why}) and "
                f"read as zeros: bytes {shown}")

    def _add(self, out: list[Entry], entry: Entry) -> bool:
        """List an entry found outside the live tree; False when that reaches MAX_ENTRIES (said)."""
        self._next_ref += 1
        if self._paths.take(entry.path):
            out.append(entry)
            self._by_ref[entry.ref] = entry
        if len(out) > MAX_ENTRIES:
            self.problems.always(f"more than {MAX_ENTRIES} entries: the rest of the deleted ones not listed")
            return False
        return True

    def entry(self, ref: int) -> Entry:
        if self._entries is None:
            self.entries()
        found = self._by_ref.get(ref)
        if found is None:
            raise Jffs2Error(f"no inode {ref}")
        return found

    def _contents(self, ino: int, limit: int | None = None) -> bytes:
        """The inode's data, or its first `limit` bytes: its nodes applied in version order, each overwriting its
        range, the file then cut to that node's size. What a later node cuts off is never built: a file is as long as
        its newest node says, and of each node only what every later size leaves is written. (Built node by node, 400
        nodes that raise a link to 256 MiB and cut it to 0 again wrote 50 GiB of zeros while the volume was listed.)"""
        if ino in self.mixed:
            raise Jffs2Error(f"inode {ino}: its nodes are of more than one deleted file, which cannot be told apart")
        nodes = sorted(self.data.get(ino, ()), key=lambda n: n.version)
        if not nodes:
            raise Jffs2Error(f"inode {ino}: {NO_NODE}")
        size = nodes[-1].isize
        if size > MAX_FILE:
            raise Jffs2Error(f"a node reaches past {MAX_FILE} bytes")
        size = size if limit is None else min(size, limit)
        kept, end, work = [], size, 0
        for node in reversed(nodes):
            end = min(end, node.isize)
            if node.dsize and node.offset < end:
                if limit is not None and node.dsize > limit:
                    raise Jffs2Error(f"a node of {node.dsize} bytes, over the {limit} it can have")
                take = min(node.dsize, end - node.offset)
                work += take if node.compr == COMPR_ZERO else node.dsize
                kept.append((node, take))
        if work > MAX_WORK:
            raise Jffs2Error(f"its nodes give {work} bytes, rewritten ones counted: over the {MAX_WORK} this reads")
        out = bytearray(size)
        for node, take in reversed(kept):
            out[node.offset:node.offset + take] = bytes(take) if node.compr == COMPR_ZERO else self._piece(node)[:take]
        return bytes(out)

    def _piece(self, node: _Data) -> bytes:
        if node.compr not in (COMPR_NONE, COMPR_ZERO) and node.dsize > MAX_NODE:
            raise Jffs2Error(f"a compressed node of {node.dsize} bytes, over the {MAX_NODE} one can have")
        raw = self.image[node.at:node.at + node.csize]
        if node.compr == COMPR_NONE:
            data = raw
        elif node.compr == COMPR_ZERO:
            data = bytes(node.dsize)
        elif node.compr == COMPR_ZLIB:
            inflater = zlib.decompressobj()
            try:
                data = inflater.decompress(raw, node.dsize)
            except zlib.error as exc:
                raise Jffs2Error(f"a zlib node does not inflate ({exc})") from None
        elif node.compr == COMPR_LZO:
            try:
                data = lzodata.decompress(raw, min(node.dsize, MAX_NODE))
            except ValueError as exc:
                raise Jffs2Error(f"an LZO node does not decompress ({exc})") from None
        elif node.compr == COMPR_RTIME:
            data = _rtime(raw, node.dsize)
        else:
            raise Jffs2Error(f"compression {node.compr} (rubin or dynrubin) is not read")
        if len(data) != node.dsize:
            raise Jffs2Error(f"a node gives {len(data)} bytes, not {node.dsize}")
        return data

    def in_use_again(self, entry: Entry) -> str | None:
        """files.deleted_clusters for a deleted file. None: its contents are its own, as each node read names its
        inode, and nodes of two files with one number are told by their versions; "unknown" where bytes no node has left
        are read as zeros, or the name may be another file's."""
        if not entry.ino or entry.ino in self.renumbered or self._missing(entry, entry.ino):
            return "unknown"
        return None

    def open(self, entry: Entry):
        if entry.kind in ("dir", "other") or not entry.ino:
            return io.BytesIO(b"")
        return io.BytesIO(self._contents(entry.ino))


def _entry_said(version: int, deleted_at: int | None) -> str:
    return f"entry version {version}" + (", which the flash marks as no longer used" if deleted_at is None else "")


def _utc(seconds: int) -> str:

    return bounded.utc_text(seconds)


def _rtime(raw: bytes, size: int) -> bytes:
    """JFFS2's "rtime" compression (fs/jffs2/compr_rtime.c): pairs of a byte, then how many bytes to copy from just
    after where that byte value was last written (the copy may overlap what it writes)."""
    positions = [0] * 256
    out = bytearray()
    pos = 0
    while len(out) < size:
        if pos + 2 > len(raw):
            raise Jffs2Error(f"an rtime node ends after {len(out)} of {size} bytes")
        value, repeat = raw[pos], raw[pos + 1]
        pos += 2
        out.append(value)
        back = positions[value]
        positions[value] = len(out)
        for _ in range(min(repeat, size - len(out))):
            out.append(out[back])
            back += 1
    return bytes(out)
