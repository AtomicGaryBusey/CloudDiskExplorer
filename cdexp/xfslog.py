"""XFS: the log (journal), read as a history of metadata changes.

XFS logs metadata changes before writing them in place: each checkpoint is a transaction of items, each item a format
structure and its regions: an inode's core, its data fork (extents, a short-form directory or a symbolic link's
target), or the changed 128-byte chunks of a buffer (a directory block, an allocation group header, a B+tree block).
The log is a ring: new records overwrite the oldest. Records the volume no longer needs stay until then, so the log
holds earlier copies of inodes and directory blocks, including those of files made and deleted before their inodes
were ever written in place (xfsdeleted.py finds no extents for those).

Read as the Linux kernel's xfs_log_format.h and xfs_log_recover.c describe it, and checked against xfs_logprint
(xfsprogs 6.1) on images made in a Linux container (tests/fixtures/make-xfs-log.sh):

- A record starts on a 512-byte block with a big-endian header (magic 0xFEEDBABE, cycle, version, length, LSN, tail
  LSN, CRC32C, operation count, the first word of each data block, the format, the file system's UUID, the record
  size); a version 2 log whose records are over 32 KiB has extension headers for the words of further blocks, as
  many as the record size needs, though the CRC32C covers only those the data needs (a record written short, at a
  sync, leaves stale words in the rest). A CRC of 0 is none (mkfs writes the first record so). The first word of
  every block of a record is overwritten with the cycle number when it is written ("cycle stamping"); a block whose
  stamp is not the record's cycle was overwritten by a later pass of the ring.
- The data is a sequence of operations (transaction ID, length, client, flags); a region too long for a record is
  continued in the next one. The first region of a transaction is its header ("TRAN"), then each item's format
  structure, whose second 16-bit word counts its regions.
- The format structures and an inode's core are in the byte order of the computer that wrote the log (told from the
  transaction header's magic); buffers, extents and short-form directories are in the volume's (big-endian).

Not read: an external log device, quota and realtime items, B+tree-format data forks (only noted), attribute forks.
"""

from __future__ import annotations

import struct

from dissect.util import crc32c as _crc32c

from .xfsdeleted import bmbt_record

BB = 512
REC_MAGIC = 0xFEEDBABE
HEADER_CYCLE_SIZE = 32 * 1024            # the words of 64 blocks fit in one header
REC_HEADER_LEN = 328                     # sizeof(struct xlog_rec_header) as checksummed (64-bit Linux)
EXT_HEADER_LEN = 260
MAX_LOG = 2 << 30                        # bytes of log read, at most
MAX_RECORD = 256 << 10                   # the largest record XFS writes
MAX_OPS = 1 << 22
MAX_REGION = 1 << 20
MAX_ITEMS = 1 << 21
MAX_BUFFERED = 64 << 20                  # bytes of unfinished regions and items held across open transactions
TRANS_MAGIC = 0x5452414E                 # "TRAN"
START, COMMIT, CONTINUE, WAS_CONT, END, UNMOUNT = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
CLIENT_TRANS, CLIENT_LOG = 0x69, 0xAA
LI_EFI, LI_EFD, LI_IUNLINK, LI_INODE, LI_BUF, LI_DQUOT, LI_QUOTAOFF, LI_ICREATE = (
    0x1236, 0x1237, 0x1238, 0x123B, 0x123C, 0x123D, 0x123E, 0x123F)
ITEM_NAMES = {LI_EFI: "extent free intent", LI_EFD: "extent free done", LI_INODE: "inode", LI_BUF: "buffer",
              LI_DQUOT: "quota", LI_QUOTAOFF: "quota off", LI_ICREATE: "inode chunk created",
              0x1240: "reverse map intent", 0x1241: "reverse map done", 0x1242: "refcount intent",
              0x1243: "refcount done", 0x1244: "block map intent", 0x1245: "block map done",
              0x1246: "attribute intent", 0x1247: "attribute done", 0x1248: "exchange intent",
              0x1249: "exchange done"}
ILOG_CORE, ILOG_DDATA, ILOG_DEXT, ILOG_DBROOT, ILOG_DEV = 0x1, 0x2, 0x4, 0x8, 0x10
BLF_CHUNK = 128
BLFT_SHIFT, BLFT_MASK = 11, 0x1F
BLFT_NAMES = {1: "user quota", 2: "project quota", 3: "group quota", 4: "B+tree block", 5: "AGF", 6: "AGFL",
              7: "AGI", 8: "inode cluster", 9: "symbolic link block", 10: "directory block", 11: "directory data",
              12: "directory free index", 13: "directory leaf", 14: "directory node leaf", 15: "directory node",
              16: "attribute leaf", 17: "attribute value", 18: "superblock", 19: "realtime bitmap",
              20: "realtime summary"}
DIR_TYPES = (10, 11)
DIR_MAGICS = (b"XDB3", b"XDD3", b"XD2B", b"XD2D")
FILE_TYPES = {0o010000: "fifo", 0o020000: "char device", 0o040000: "dir", 0o060000: "block device",
              0o100000: "file", 0o120000: "symlink", 0o140000: "socket"}


class LogError(ValueError):
    pass


def lsn_text(cycle: int, block: int) -> str:
    return f"{cycle}:{block}"


class Record:
    __slots__ = ("block", "cycle", "lsn", "tail", "length", "ops", "crc", "version", "xheads", "nblocks", "state")

    def __init__(self, block, cycle, lsn, tail, length, ops, crc, version, xheads, nblocks):
        self.block, self.cycle, self.lsn, self.tail, self.length, self.ops = block, cycle, lsn, tail, length, ops
        self.crc, self.version, self.xheads, self.nblocks = crc, version, xheads, nblocks
        self.state = None                               # set by load()


class Log:
    """A log of `size` bytes read with read(offset, length)."""

    WINDOW = 8 << 20

    def __init__(self, read, size: int, uuid: bytes, notes: list):
        self.read, self.notes, self.uuid = read, notes, uuid
        if size > MAX_LOG:
            notes.append(f"the log is {size} bytes: only its first {MAX_LOG} read")
            size = MAX_LOG
        self.blocks = size // BB

    def blocks_at(self, start: int, count: int) -> bytes:
        """`count` blocks from `start`, wrapping at the end of the log."""
        start %= self.blocks
        if start + count <= self.blocks:
            return self.read(start * BB, count * BB)
        return self.read(start * BB, (self.blocks - start) * BB) + self.read(0, (start + count - self.blocks) * BB)

    def records(self):
        """Each record header of the log, in the order of its blocks. A data block's first word is always the cycle
        stamp, so the magic is looked for in every block, inside records too: a newer record written over part of
        an older one is found."""
        for window in range(0, self.blocks, self.WINDOW // BB):
            count = min(self.WINDOW // BB, self.blocks - window)
            raw = self.read(window * BB, count * BB)
            at = raw.find(b"\xfe\xed\xba\xbe")
            while at >= 0:
                if at % BB == 0:
                    rec = self._header(raw[at:at + BB], window + at // BB)
                    if rec:
                        yield rec
                at = raw.find(b"\xfe\xed\xba\xbe", at + 1)

    def _header(self, h: bytes, block: int) -> Record | None:
        if len(h) < BB:
            return None
        cycle, version, length = struct.unpack_from(">III", h, 4)
        lsn, tail = struct.unpack_from(">QQ", h, 16)
        crc, = struct.unpack_from("<I", h, 32)
        nops, = struct.unpack_from(">i", h, 40)
        h_size, = struct.unpack_from(">i", h, 320)
        if (version not in (1, 2) or not 0 < length <= MAX_RECORD or not 0 <= nops <= MAX_OPS
                or (self.uuid and h[304:320] != self.uuid) or lsn != (cycle << 32 | block)):
            return None
        if version == 2 and h_size > MAX_RECORD:
            return None                                # no log has records larger than 256 KiB
        xheads = -(-h_size // HEADER_CYCLE_SIZE) if version == 2 and h_size > HEADER_CYCLE_SIZE else 1
        nblocks = -(-length // BB)
        if nblocks > xheads * (HEADER_CYCLE_SIZE // BB):
            return None                                # more blocks than its headers keep the first words of
        return Record(block, cycle, lsn, tail, length, nops, crc, version, xheads, nblocks)

    def load(self, rec: Record) -> bytes:
        """The record's data with the cycle stamps undone, and rec.state: "checksum good", "checksum wrong", "no
        checksum" (version 1, or 0 as mkfs writes) or "partly overwritten" (a block stamped with another cycle: no
        data is returned)."""
        head = self.blocks_at(rec.block, rec.xheads)
        data = bytearray(self.blocks_at(rec.block + rec.xheads, rec.nblocks))
        if rec.version == 2 and rec.crc:
            body = head[:32] + b"\0\0\0\0" + head[36:REC_HEADER_LEN]
            for x in range(1, min(rec.xheads, -(-rec.length // HEADER_CYCLE_SIZE))):
                body += head[x * BB:x * BB + EXT_HEADER_LEN]     # those the data needs (the rest may be stale)
            rec.state = "checksum good" if _crc32c.crc32c(body + bytes(data[:rec.length])) == rec.crc \
                else "checksum wrong"
        else:
            rec.state = "no checksum"
        for x in range(1, rec.xheads):
            if struct.unpack_from(">I", head, x * BB)[0] != rec.cycle:
                rec.state = "partly overwritten"
                return b""
        for i in range(rec.nblocks):
            if struct.unpack_from(">I", data, i * BB)[0] != rec.cycle:
                rec.state = "partly overwritten"
                return b""
            x, j = divmod(i, HEADER_CYCLE_SIZE // BB)
            word_at = (44 if x == 0 else x * BB + 4) + 4 * j
            data[i * BB:i * BB + 4] = head[word_at:word_at + 4]
        return bytes(data[:rec.length])


def operations(record: Record, data: bytes, notes: list):
    """(tid, flags, client, region bytes) of each operation of a record's data."""
    at = 0
    for _ in range(record.ops):
        if at + 12 > len(data):
            notes.append(f"record {lsn_text(record.cycle, record.block)}: its operations run past its length")
            return
        tid, length, client, flags = struct.unpack_from(">IIBB", data, at)
        at += 12
        if length > len(data) - at:
            notes.append(f"record {lsn_text(record.cycle, record.block)}: an operation runs past its length")
            return
        yield tid, flags, client, data[at:at + length]
        at += length


class Transaction:
    __slots__ = ("tid", "lsn", "header", "items", "pending", "committed", "torn", "states", "current", "need",
                 "ordinal")

    def __init__(self, tid, lsn, ordinal=0):
        self.tid, self.lsn, self.header, self.items, self.ordinal = tid, lsn, None, [], ordinal
        self.states: set = set()                       # its records' states (load())
        self.pending: bytes | None = None             # a region continued in the next operation
        self.committed = False
        self.torn = False                              # its start lost (overwritten), or started again unfinished
        self.current: list | None = None              # the item being read, and the regions it has
        self.need = 0


def events(log: Log, recs: list, notes: list):
    """The log's transactions as they are read (records sorted by LSN, each loaded in turn): ("start", trans),
    ("item", trans, regions) as soon as an item's last region is read, and ("end", trans), with `committed` set when
    its commit operation was found. Nothing is kept of an item once it is given, so a checkpoint of many records
    costs no more memory than its largest item. A transaction whose start was overwritten has no header, so where its
    items begin is not known: none of them is given (recovery ignores it too)."""
    open_: dict[int, Transaction] = {}
    nitems = ordinal = 0
    held = 0                                           # bytes held in open transactions (MAX_BUFFERED)
    for rec in sorted(recs, key=lambda r: r.lsn):
        data = log.load(rec)
        if not data:
            continue
        for tid, flags, client, region in operations(rec, data, notes):
            if client != CLIENT_TRANS:
                continue
            trans = open_.get(tid)
            if flags & START or trans is None:
                if trans is not None:
                    trans.torn = True
                    held -= _held(trans)
                    yield from _finish(trans)
                trans = open_[tid] = Transaction(tid, rec.lsn, ordinal)
                ordinal += 1
                trans.torn = not flags & START
                yield "start", trans
            trans.states.add(rec.state)
            if flags & START and not region:
                continue
            if flags & WAS_CONT and trans.pending is not None:
                held -= len(trans.pending)
                region = trans.pending + region
                trans.pending = None
            elif flags & WAS_CONT:
                trans.torn = True                      # the rest of a region whose start was lost
                region = b""
            if flags & CONTINUE:
                trans.pending = region if len(region) <= MAX_REGION else None
                held += len(trans.pending or b"")
                if held > MAX_BUFFERED:
                    notes.append(f"more than {MAX_BUFFERED} bytes of unfinished transactions: the rest not read")
                    return
                continue
            if region:
                if trans.header is None and len(region) >= 16 and _trans_magic(region):
                    trans.header = region
                elif trans.header is not None:
                    if trans.current is None:
                        nitems += 1
                        if nitems > MAX_ITEMS:
                            notes.append(f"more than {MAX_ITEMS} log items: the rest not read")
                            return
                        trans.current, trans.need = [], _total(region, trans.header)
                    trans.current.append(region)
                    held += len(region)
                    if len(trans.current) >= trans.need:
                        held -= sum(map(len, trans.current))
                        yield "item", trans, trans.current
                        trans.current = None
                    elif held > MAX_BUFFERED:
                        notes.append(f"more than {MAX_BUFFERED} bytes of unfinished transactions: the rest not read")
                        return
            if flags & COMMIT or flags & END and not region:
                trans.committed = bool(flags & COMMIT)
                del open_[tid]
                held -= _held(trans)
                yield from _finish(trans)
    for trans in open_.values():
        yield from _finish(trans)


def _held(trans: Transaction) -> int:
    return len(trans.pending or b"") + sum(map(len, trans.current or ()))


def _finish(trans: Transaction):
    if trans.current:                                  # an item cut short: given with the regions it has
        yield "item", trans, trans.current
        trans.current = None
    yield "end", trans


def transactions(log: Log, recs: list, notes: list):
    """Each transaction, in log order, with its items (lists of regions) gathered: events(), kept whole."""
    for event in events(log, recs, notes):
        if event[0] == "item":
            event[1].items.append(event[2])
        elif event[0] == "end":
            yield event[1]


def _trans_magic(region: bytes) -> str | None:
    if struct.unpack_from("<I", region, 0)[0] == TRANS_MAGIC:
        return "<"
    if struct.unpack_from(">I", region, 0)[0] == TRANS_MAGIC:
        return ">"
    return None


def _total(first: bytes, header: bytes | None) -> int:
    order = (_trans_magic(header) if header else None) or "<"
    return max(1, struct.unpack_from(order + "H", first, 2)[0]) if len(first) >= 4 else 1


def byte_order(trans: Transaction) -> str:
    return (_trans_magic(trans.header) if trans.header else None) or "<"


def item_type(regions: list, order: str) -> int:
    return struct.unpack_from(order + "H", regions[0], 0)[0] if len(regions[0]) >= 2 else 0


def inode_item(regions: list, order: str, geo) -> dict | None:
    """An inode item: {inode, fields, core..., extents, short-form entries or link}; None when it has no core."""
    fmt = regions[0]
    if len(fmt) < 52:
        return None
    _t, _size, fields, asize, dsize = struct.unpack_from(order + "HHIHH", fmt, 0)
    ino, = struct.unpack_from(order + "Q", fmt, 16)
    out = {"inode": ino, "fields": fields}
    if not fields & ILOG_CORE or len(regions) < 2:
        return out
    core = regions[1]
    if len(core) < 96 or core[:2] not in (b"IN", b"NI"):
        return out
    mode, version, dformat = struct.unpack_from(order + "HBB", core, 2)
    uid, gid, nlink = struct.unpack_from(order + "III", core, 8)
    size, nblocks = struct.unpack_from(order + "qQ", core, 56)
    nextents, = struct.unpack_from(order + "I", core, 76)
    gen, = struct.unpack_from(order + "I", core, 92)
    flags2 = struct.unpack_from(order + "Q", core, 120)[0] if version == 3 and len(core) >= 128 else 0
    bigtime = bool(flags2 & 0x8)

    def ts(at):
        if at + 8 > len(core):
            return None
        if bigtime:
            return struct.unpack_from(order + "Q", core, at)[0] - (1 << 31) * 1_000_000_000
        seconds, nsec = struct.unpack_from(order + "iI", core, at)
        return seconds * 1_000_000_000 + nsec

    out.update(mode=mode, version=version, format=dformat, uid=uid, gid=gid, links=nlink, size=size,
               nblocks=nblocks, nextents=nextents, generation=gen, accessed=ts(32), modified=ts(40),
               changed=ts(48), created=ts(144) if version == 3 else None)
    fork = regions[2] if len(regions) > 2 and fields & (ILOG_DDATA | ILOG_DEXT | ILOG_DBROOT) else None
    if fork is None:
        return out
    if fields & ILOG_DEXT:
        extents = []
        for at in range(0, len(fork) - 15, 16):
            offset, start, count, unwritten = bmbt_record(fork[at:at + 16])
            if not geo.fsb_valid(start, count):
                out["extents_damaged"] = True
                break
            extents.append((offset, start, count, unwritten))
        out["extents"] = extents
    elif fields & ILOG_DDATA:
        kind = mode & 0o170000
        if kind == 0o040000:
            out["entries"] = shortform_entries(fork, geo.ftype)
        elif kind == 0o120000:
            out["link"] = fork[:size if 0 <= size <= len(fork) else len(fork)]
    elif fields & ILOG_DBROOT:
        out["btree_fork"] = True
    return out


def shortform_entries(data: bytes, ftype: bool) -> list[dict]:
    """A short-form directory's entries (its parent first, as ".."): {name, inode, state}."""
    if len(data) < 6:
        return []
    count, i8 = data[0], data[1]
    width = 8 if i8 else 4
    fmt = ">Q" if i8 else ">I"
    out = [{"name": b"..", "inode": struct.unpack_from(fmt, data, 2)[0], "state": "live"}]
    at = 2 + width
    for _ in range(count or i8):
        if at + 3 > len(data):
            break
        namelen = data[at]
        end = at + 3 + namelen + (1 if ftype else 0) + width
        if not namelen or end > len(data):
            break
        name = data[at + 3:at + 3 + namelen]
        out.append({"name": name, "inode": struct.unpack_from(fmt, data, end - width)[0], "state": "live"})
        at = end
    return out


def buffer_item(regions: list, order: str) -> dict | None:
    """A buffer item: {daddr, length (bytes), type, chunks: {offset: 128 bytes}}."""
    fmt = regions[0]
    if len(fmt) < 20:
        return None
    _t, _size, flags, bblen = struct.unpack_from(order + "HHHH", fmt, 0)
    daddr, = struct.unpack_from(order + "q", fmt, 8)
    mapsize, = struct.unpack_from(order + "I", fmt, 16)
    words = [struct.unpack_from(order + "I", fmt, 20 + 4 * i)[0] for i in range(min(mapsize, (len(fmt) - 20) // 4))]
    data = b"".join(regions[1:])
    chunks, pos = {}, 0
    for w, word in enumerate(words):
        for bit in range(32):
            if word >> bit & 1:
                if pos + BLF_CHUNK > len(data):
                    break
                chunks[(w * 32 + bit) * BLF_CHUNK] = data[pos:pos + BLF_CHUNK]
                pos += BLF_CHUNK
    return {"daddr": daddr, "length": bblen * BB, "type": (flags >> BLFT_SHIFT) & BLFT_MASK,
            "cancelled": bool(flags & 0x4), "chunks": chunks}


def directory_entries(chunks: dict, geo) -> tuple[int | None, list[dict]]:
    """The owner (from a v5 header, if logged) and the entries found in a directory buffer's logged chunks: {offset,
    name, inode, state: live or freed (then inode is its low 32 bits only, unless whole), ftype: its file type (v5,
    kept when it is freed), else None}. An entry is taken only
    where its tag (its last two bytes) is its own offset and it lies wholly in logged bytes."""
    owner = None
    first = chunks.get(0)
    if first and first[:4] in (b"XDB3", b"XDD3"):
        owner, = struct.unpack_from(">Q", first, 40)
    head = 64 if first and first[:4] in (b"XDB3", b"XDD3") else 16
    out = []
    for start in sorted(chunks):
        run_end = start
        while run_end in chunks:
            run_end += BLF_CHUNK
        if start - BLF_CHUNK in chunks:
            continue                                   # inside a run begun earlier
        run = b"".join(chunks[o] for o in range(start, run_end, BLF_CHUNK))
        q = max(start, head)
        while q + 16 <= run_end:
            found = _entry(run, q - start, q, geo)
            if found:
                out.append(found)
                q += found.pop("size")
            else:
                q += 8
    return owner, out


def _entry(run: bytes, rel: int, offset: int, geo) -> dict | None:
    namelen = run[rel + 8]
    if not namelen:
        return None
    size = (8 + 1 + namelen + (1 if geo.ftype else 0) + 2 + 7) // 8 * 8
    if rel + size > len(run) or struct.unpack_from(">H", run, rel + size - 2)[0] != offset & 0xFFFF:
        return None
    name = run[rel + 9:rel + 9 + namelen]
    if b"\0" in name or b"/" in name:
        return None
    freed = run[rel:rel + 2] == b"\xff\xff"
    inode = struct.unpack_from(">I" if freed else ">Q", run, rel + (4 if freed else 0))[0]
    if not freed and not geo.inode_valid(inode):
        return None
    ftype = run[rel + 9 + namelen] if geo.ftype else None
    return {"offset": offset, "name": name, "inode": inode, "state": "freed" if freed else "live", "size": size,
            "ftype": ftype}


def efi_extents(regions: list, order: str) -> list[tuple[int, int]]:
    """An extent free intent's extents: (first file system block, count)."""
    fmt = regions[0]
    if len(fmt) < 16:
        return []
    n, = struct.unpack_from(order + "I", fmt, 4)
    body = len(fmt) - 16
    width = 16 if n and body >= 16 * n else 12
    out = []
    for i in range(min(n, body // width)):
        start, count = struct.unpack_from(order + "QI", fmt, 16 + width * i)
        out.append((start, count))
    return out


def kind_of(mode: int) -> str:
    if mode == 0:
        return "free"
    return FILE_TYPES.get(mode & 0o170000, f"mode {mode:o}")


def unmounted(log: Log, rec: Record) -> bool:
    """Whether a record is an unmount record (a clean unmount, when it is the newest)."""
    data = log.load(rec)
    return any(client == CLIENT_LOG and flags & UNMOUNT for _tid, flags, client, _r in operations(rec, data, []))


def read_extents(fh, geo, extents, size: int) -> bytes:
    """A file's first `size` bytes from its extents, holes as zeros."""
    out = bytearray(size)
    for file_block, fsb, count, unwritten in extents:
        start = file_block * geo.block_size
        if start >= size or unwritten:
            continue
        length = min(count * geo.block_size, size - start)
        fh.seek(geo.fsb_to_byte(fsb))
        data = fh.read(length)
        out[start:start + len(data)] = data
    return bytes(out)
