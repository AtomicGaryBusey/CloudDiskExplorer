"""XFS: what Linux would write at its next mount from the log of a volume cut off while mounted (replayed.py's view).

Linux 6.8's fs/xfs/xfs_log_recover.c and the xfs_*_item_recover.c files are followed:

- The head of the log is where its blocks' cycle numbers step down, taken back to the start of a record written in part.
  The newest record gives the tail. Its last eight records can be torn: at the first of them with a wrong checksum the
  log ends. A wrong checksum near the tail is passed by where the head can have overwritten it. Anywhere else Linux
  refuses to mount the volume, and so there is no view: a replay up to the damage is a state that Linux never shows.
- Transactions are put together from their pieces over the records and count only with their commit. First the buffers
  cancelled (freed) later are gathered; none of them is replayed, nor an inode in one. Then, transaction by transaction:
  new inode chunks and buffers, inodes, the unlinked pointers of inode clusters. A buffer or inode is passed by where it
  bears a later LSN than the transaction's.
- A version 4 volume has no LSN and no checksum in its blocks: every copy is laid over it. Its inodes have a count of the
  times they were written, and one that was written more often than the log's copy tells is kept.
- A logged inode is in the log's own form, in the byte order of the machine: it is converted as Linux does.

Of what Linux does after that, block map intents without their done item are finished (`_Map`), where that needs no new
block of the file's B+tree: which one Linux takes is not known. The rest is counted, not done (`XfsReplay`): other intents,
and unlinked inodes. Freeing extents, and the reverse map and reference counts, change no file; a block map intent that is
left, or an attribute intent, can, and is said first. Quota blocks are left out and counted: they are no file's.

A logged block has the checksum and LSN it had in memory, both older than its contents. Linux puts them right as it
writes; here nothing is written, so a checksum of a block laid over says nothing.
"""

from __future__ import annotations

import errno
import struct
from bisect import bisect_right
from array import array
from collections import OrderedDict

from .bounded import Table
from .replayed import MAX_BLOCKS, MAX_ORPHANS, NoReplay, Overlay, Replay, _count, _crc32c, _fetch
from .unread import unanswered
from . import xfslog as L

BB = 512
CHUNK = 128                       # the log's unit of a buffer, and the map's
WINDOW = 256 << 10                # bytes of the log read at once
WINDOWS = 24                      # of them kept
MAX_RECORD = 256 << 10
MAX_ICLOGS = 8                    # records Linux can have in flight
MAX_PIECES = 1 << 23              # places in a map (8 bytes each)
MAX_HELD = 128 << 20              # bytes of pieces kept in memory: inodes converted, and what the log has in two parts
MAX_OPEN = 192 << 20              # bytes of transactions whose commit is not read yet
REGION_COST = 400                 # what a region takes beside its bytes
MAX_INTENTS = 1 << 20
MAX_MAPPED, MAX_MAP_BLOCKS, MAX_MAP_FILES = 1 << 20, 1 << 14, 1 << 12   # read to finish block map updates: extents, tree blocks, files
MAX_AGS = 1 << 16                 # allocation groups whose unlinked lists are followed
HELD = 1 << 63
KNOWN_RO, KNOWN_INCOMPAT, KNOWN_LOG = 0xF, 0x3F, 0x1
NEEDSREPAIR = 0x10
START, COMMIT, CONTINUE, WAS_CONT, END, UNMOUNT = 1, 2, 4, 8, 0x10, 0x20
FORM_LINUX_LE = 1
BLF_INODE_BUF, BLF_CANCEL, BLF_QUOTA = 0x1, 0x2, 0x4 | 0x8 | 0x10
BLFT_RT = (19, 20)
CORE = 176                        # an inode's fixed part, version 3
CORE_V2, CORE_V2_LOG = 100, 96    # version 2: on the disk, and what the log has of it (not the unlinked pointer)
MOST_WRITES = 0xFFFF              # an inode's count of writes begins again after it
CORE_LOG = "<2sHbbHIIIHH8s8s8s8sQQI6sBbIHHI"        # struct xfs_log_dinode, to di_gen
CORE_DISK = CORE_LOG.replace("<", ">")
BIGTIME, NREXT64 = 0x8, 0x10
NULL_INO = 0xFFFFFFFF
INTENTS = {0x1236: "extents to free", 0x1240: "reverse map updates", 0x1242: "reference count updates",
           0x1244: "block map updates", 0x1246: "attribute updates"}
DONE = {kind + 1: kind for kind in INTENTS}
CHANGE_FILES = ("block map updates", "attribute updates")
MAP_UPDATES = 0x1244
MAPPED, UNMAPPED, UNWRITTEN = 1, 2, 1 << 30     # what a block map update does (its low byte), and of what kind the extent is
MAX_EXTENT, MAX_OFFSET = (1 << 21) - 1, 1 << 54
QUOTA_ITEMS = (L.LI_DQUOT, L.LI_QUOTAOFF)

# a version 5 block's LSN, UUID and CRC, by its magic
_SHORT, _DIR = (24, 32, 52), (16, 24, 4)
FIELDS = {**dict.fromkeys((b"AB3B", b"AB3C", b"IAB3", b"FIB3", b"RMB3", b"R3FC", b"ABTB", b"ABTC", b"IABT", b"FIBT"),
                          _SHORT),
          b"BMA3": (32, 40, 64), b"BMAP": (32, 40, 64), b"XAGF": (208, 64, 216), b"XAFL": (24, 8, 32),
          b"XAGI": (320, 296, 312), b"XSLM": (48, 16, 12), b"XFSB": (240, 32, 224),
          **dict.fromkeys((b"XDB3", b"XDD3", b"XDF3"), _DIR)}
DA_FIELDS = (24, 32, 12)          # directory and attribute B+tree blocks, whose magic is at byte 8
DA_MAGICS = (0x3DF1, 0x3DFF, 0x3EBE, 0x3BEE)
INODE_FIELDS = (112, 160, 100)


def refused(what: str) -> NoReplay:
    return NoReplay(f"{what}, so Linux would not mount the volume")


class Ring:
    """The log, in 512-byte blocks, going round its end."""

    def __init__(self, fh, at: int, blocks: int):
        self.fh, self.at, self.blocks = fh, at, blocks
        self.windows: OrderedDict = OrderedDict()

    def bytes(self, at: int, n: int) -> bytes:
        size = self.blocks * BB
        out = bytearray()
        while n:
            at %= size
            number, within = divmod(at, WINDOW)
            window = self.windows.get(number)
            if window is None:
                self.fh.seek(self.at + number * WINDOW)
                want = min(WINDOW, size - number * WINDOW)
                window = self.fh.read(want)
                if len(window) != want:
                    raise NoReplay("the log goes past the end of the image")
                self.windows[number] = window
                if len(self.windows) > WINDOWS:
                    self.windows.popitem(last=False)
            else:
                self.windows.move_to_end(number)
            part = window[within:within + n]
            out += part
            at, n = at + len(part), n - len(part)
        return bytes(out)

    def is_header(self, block: int) -> bool:
        return self.bytes(block * BB, 4) == b"\xfe\xed\xba\xbe"

    def cycle(self, block: int) -> int:
        first, second = struct.unpack(">II", self.bytes(block * BB, 8))
        return second if first == L.REC_MAGIC else first


class Header:
    __slots__ = ("block", "cycle", "version", "length", "lsn", "tail", "crc", "ops", "form", "uuid", "size", "magic")

    def __init__(self, ring: Ring, block: int):
        raw = ring.bytes(block * BB, 328)
        self.block = block
        self.magic, self.cycle, self.version, self.length, self.lsn, self.tail = struct.unpack_from(">IIIIQQ", raw)
        self.crc, = struct.unpack_from("<I", raw, 32)
        self.ops, = struct.unpack_from(">I", raw, 40)
        self.form, = struct.unpack_from(">I", raw, 300)
        self.uuid = raw[304:320]
        self.size, = struct.unpack_from(">I", raw, 320)


class Damaged(Exception):
    """A record that is not whole. `block`: where it starts."""

    def __init__(self, block: int, what: str):
        super().__init__(what)
        self.block, self.what = block, what


class Log:
    """The log's head and tail as Linux finds them, and its records."""

    def __init__(self, ring: Ring, uuid: bytes, v2: bool, unit: int):
        self.ring, self.uuid, self.v2 = ring, uuid, v2
        self.buffer = max(32 << 10, unit)               # m_logbsize where the mount names none
        self.record = MAX_RECORD if v2 else 32 << 10
        self.good: set = set()                          # records whose checksum was found right
        self.head = self.tail = self.cycle = 0
        self.clean = False
        self.sealed = True                              # whether a record without a checksum is refused

    # -- xlog_find_head

    def _cycle_start(self, first: int, last: int, cycle: int) -> int:
        while last - first > 1:
            middle = first + (last - first) // 2
            if self.ring.cycle(middle) == cycle:
                last = middle
            else:
                first = middle
        return last

    def _first_of(self, start: int, count: int, cycle: int) -> int | None:
        return next((b for b in range(start, start + count) if self.ring.cycle(b) == cycle), None)

    def _whole_before(self, start: int, last: int, extra: int = 0) -> int | None:
        """`last`, or where the record before it starts when it does not end there; None where the log's start came
        first."""
        at = last - 1
        while at >= 0 and not self.ring.is_header(at):
            at -= 1
            if 0 <= at < start:
                raise refused("the log has no record where its newest should be")
        if at < 0:
            return None
        head = Header(self.ring, at)
        if head.uuid != self.uuid and any(head.uuid):
            raise refused("the log is another file system's")
        return last if last - at + extra == -(-head.length // BB) + self._headers(head) else at

    def _headers(self, head: Header) -> int:
        if self.v2 and head.version & 2 and head.size > L.HEADER_CYCLE_SIZE:
            return -(-head.size // L.HEADER_CYCLE_SIZE)
        return 1

    def _find_head(self) -> int:
        ring, end = self.ring, self.ring.blocks
        reach = MAX_ICLOGS * self.record // BB
        first, last = ring.cycle(0), ring.cycle(end - 1)
        if not first:
            raise NoReplay("the log is empty", nothing=True)
        if not last:                                                    # never written to its end
            head = self._cycle_start(0, end - 1, 0)
            start = head - min(head, reach)
            hole = self._first_of(start, head - start, 0)
            head = self._whole_before(start, head if hole is None else hole)
            if head is None:
                raise refused("the log has no record where its newest should be")
            return head
        if first == last:
            head, stop = end, last - 1
        else:
            head, stop = self._cycle_start(0, end - 1, last), last
        count = min(end, reach)
        if head >= count:
            hole = self._first_of(head - count, count, stop)
        else:
            hole = self._first_of(end - (count - head), count - head, stop - 1)
            if hole is None:
                hole = self._first_of(0, head, stop)
        head = head if hole is None else hole
        back = self.record // BB
        found = self._whole_before(max(0, head - back), head)
        if found is None:
            at = self._whole_before(end - (back - head), end, head)
            if at is None:
                raise refused("the log has no record where its newest should be")
            found = head if at == end else at
        return 0 if found == end else found

    # -- xlog_find_tail

    def _back(self, head: int, tail: int, count: int) -> tuple[int, int, bool]:
        """(how many, the last block, whether the log's end was passed) of up to `count` records back from `head`."""
        found, at = 0, 0
        for block in range(head - 1, (tail if head > tail else 0) - 1, -1):
            if self.ring.is_header(block):
                found, at = found + 1, block
                if found == count:
                    return found, at, False
        wrapped = False
        if tail >= head:
            for block in range(self.ring.blocks - 1, tail - 1, -1):
                if self.ring.is_header(block):
                    found, at, wrapped = found + 1, block, True
                    if found == count:
                        break
        return found, at, wrapped

    def _forward(self, head: int, tail: int, count: int) -> int:
        """The `count`th record from `tail` on, or the last there is."""
        end, found, at = self.ring.blocks, 0, None
        blocks = [range(tail, min(end, head + 1))] if head > tail else [range(tail, end), range(0, head)]
        for part in blocks:
            for block in part:
                if self.ring.is_header(block):
                    found, at = found + 1, block
                    if found == count:
                        return at
        if at is None:
            raise refused("the log's tail is no record")
        return at

    def _is_unmount(self, newest: Header) -> bool:
        data = (newest.block + self._headers(newest)) % self.ring.blocks
        return (self.head == (data + -(-newest.length // BB)) % self.ring.blocks and newest.ops == 1
                and bool(self.ring.bytes(data * BB, BB)[9] & UNMOUNT))

    def find(self) -> None:
        """Sets head, tail and clean, and `cycle`, that of the head."""
        size = self.ring.blocks
        self.head = self._find_head()
        found, at, wrapped = self._back(self.head, self.head, 1)
        if not found:
            raise refused("the log holds no record")
        newest = Header(self.ring, at)
        self.tail, self.clean = newest.tail & 0xFFFFFFFF, self._is_unmount(newest)
        self.cycle = newest.cycle + wrapped
        if self.clean or not self.v2:
            return
        if self.tail >= size:
            raise refused("the newest record of the log gives a tail that is not in it")
        found, at, _ = self._back(self.head, self.tail, MAX_ICLOGS)
        if not found:
            raise NoReplay("the log has no record between its tail and its head, which Linux does not look for")
        try:
            self._check(self.head, at)
        except Damaged as bad:
            if not bad.block:
                raise refused(f"the log's record at block 0 {bad.what}") from None
            found, at, wrapped = self._back(bad.block, self.tail, 1)
            if not found:
                raise refused(f"the log's record at block {bad.block} {bad.what}, and none is before it") from None
            newest = Header(self.ring, at)
            self.head, self.tail = bad.block, newest.tail & 0xFFFFFFFF
            self.cycle, self.clean = newest.cycle + wrapped, self._is_unmount(newest)
        if self.head != self.tail:
            self._find_tail(newest.size)
        begun, start = newest.tail >> 32, newest.tail & 0xFFFFFFFF       # xlog_clear_stale_blocks
        if not (start <= self.head < size if begun == self.cycle else self.head < start and self.cycle == begun + 1):
            raise refused("the log's tail does not lie before its head")

    def _find_tail(self, unit: int) -> None:
        """xlog_verify_tail: a damaged record that the head can have been writing over is passed by."""
        self.tail = self._forward(self.head, self.tail, 1)
        while True:
            try:
                return self._check(self.head, self.tail)
            except Damaged as bad:
                ahead = (bad.block - self.head) if self.head < bad.block else bad.block + self.ring.blocks - self.head
                if not bad.block or ahead > MAX_ICLOGS * unit // BB:
                    raise refused(f"the log's record at block {bad.block} {bad.what}") from None
                tail = self._forward(self.head, bad.block, 2)
                if tail == bad.block:
                    raise refused(f"the log's record at block {bad.block} {bad.what}") from None
                self.tail = tail

    # -- xlog_do_recovery_pass

    def _headers_from(self, head: int, tail: int):
        """(record, its header's blocks) of each from `tail` to `head`."""
        first, end = Header(self.ring, tail), self.ring.blocks
        size = first.size
        if size < first.length <= self.buffer and first.ops == 1:       # as mkfs.xfs writes its record
            size = self.buffer
        at, round_the_end = tail, tail > head
        headers = None
        while at < (end if round_the_end else head):
            rec = Header(self.ring, at)
            if rec.magic != L.REC_MAGIC or not rec.version or rec.version & ~3:
                raise Damaged(at, "is not a record")
            if not 0 < rec.length <= min(size, MAX_RECORD):
                raise Damaged(at, "has a length that cannot be")
            headers = headers or self._headers(rec)
            if headers * BB > MAX_RECORD:
                raise Damaged(at, "has a size that cannot be")
            yield rec, headers
            at += headers + -(-rec.length // BB)
            if round_the_end and at >= end:
                at, round_the_end = at - end, False

    def _checksum(self, rec: Header, headers: int) -> int:
        """As xlog_cksum: of the header, those of its extensions its data needs, and the data as it lies."""
        ring, at = self.ring, rec.block * BB
        head = ring.bytes(at, 328)
        crc = _crc32c(head[:32] + bytes(4) + head[36:], 0xFFFFFFFF)
        for x in range(1, -(-rec.length // L.HEADER_CYCLE_SIZE)):
            crc = _crc32c(ring.bytes(at + x * BB, L.EXT_HEADER_LEN), crc)
        return _crc32c(ring.bytes(at + headers * BB, rec.length), crc) ^ 0xFFFFFFFF

    def _check(self, head: int, tail: int) -> None:
        for rec, headers in self._headers_from(head, tail):
            if rec.crc and rec.block not in self.good:
                if self._checksum(rec, headers) != rec.crc:
                    raise Damaged(rec.block, "has a wrong checksum")
                self.good.add(rec.block)

    def transactions(self):
        """Each transaction from the tail to the head whose commit is there, as (LSN, items): xlog_recover_process_data.
        An item is its regions, each a `Region`."""
        open_: dict = {}
        held, ring = 0, self.ring
        try:
            for rec, headers in self._headers_from(self.head, self.tail):
                if self.sealed and rec.block not in self.good:
                    raise refused(f"the log's record at block {rec.block} has no checksum")
                if rec.form != FORM_LINUX_LE:
                    raise NoReplay(f"the log was written by a machine of another kind (format {rec.form}): only that of a "
                                   f"little-endian Linux is followed here")
                if rec.uuid != self.uuid and any(rec.uuid):
                    raise refused("the log is another file system's")
                start = (rec.block + headers) * BB
                data = bytearray(ring.bytes(start, -(-rec.length // BB) * BB))
                for i in range(len(data) // BB):                # the words the cycle numbers were written over
                    x, j = divmod(i, L.HEADER_CYCLE_SIZE // BB)
                    word = rec.block * BB + (44 if not x else x * BB + 4) + 4 * j
                    data[i * BB:i * BB + 4] = ring.bytes(word, 4)
                at, end, ops = 0, rec.length, rec.ops
                while at < end and ops:
                    if at + 12 > end:
                        raise refused(f"an operation of the log's record at block {rec.block} runs past its end")
                    tid, length, client, flags = struct.unpack_from(">IIBB", data, at)
                    at, ops = at + 12, ops - 1
                    if client not in (L.CLIENT_TRANS, L.CLIENT_LOG) or length > end - at:
                        raise refused(f"an operation of the log's record at block {rec.block} is damaged")
                    place, body = start + at, bytes(data[at:at + length])
                    at += length
                    trans = open_.get(tid)
                    if trans is None:
                        if flags & START:
                            open_[tid] = Transaction(rec.lsn)
                            held += REGION_COST
                        if held > MAX_OPEN:
                            raise NoReplay(f"more than {MAX_OPEN >> 20} MiB of transactions of the log are open at once")
                        continue
                    flags &= ~END
                    if flags & WAS_CONT:
                        flags &= ~CONTINUE
                    if flags in (0, CONTINUE):
                        held += trans.add(body, place)
                    elif flags == WAS_CONT:
                        held += trans.go_on(body, place)
                    elif flags in (COMMIT, UNMOUNT):
                        held -= trans.held + REGION_COST
                        del open_[tid]
                        if flags == COMMIT:
                            yield trans.lsn, trans.whole()
                    else:
                        raise refused(f"an operation of the log's record at block {rec.block} has flags that cannot be")
                    if held > MAX_OPEN:
                        raise NoReplay(f"more than {MAX_OPEN >> 20} MiB of transactions of the log are open at once")
        except Damaged as bad:
            raise refused(f"the log's record at block {bad.block} {bad.what}") from None


class Region:
    """One region of a log item: its bytes, and where in the log they are: [(offset in it, byte of the log)]."""
    __slots__ = ("data", "places")

    def __init__(self, data: bytes, place: int):
        self.data, self.places = data, [(0, place)]

    def place(self, at: int, n: int) -> int | None:
        """The byte of the log these `n` bytes are at in one piece, or None."""
        for i, (offset, place) in enumerate(self.places):
            end = self.places[i + 1][0] if i + 1 < len(self.places) else len(self.data)
            if offset <= at and at + n <= end:
                return place + at - offset
        return None


class Transaction:
    """A transaction as its pieces come (xlog_recover_add_to_trans, xlog_recover_add_to_cont_trans)."""
    __slots__ = ("lsn", "items", "held")
    HEADER = 16

    def __init__(self, lsn: int):
        self.lsn, self.items, self.held = lsn, None, 0          # [[regions due, [Region]]], None before its header

    def add(self, body: bytes, place: int) -> int:
        if not body:
            return 0
        if self.items is None:
            if body[:4] != b"NART" or len(body) > self.HEADER:
                raise refused("a transaction of the log has a damaged header")
            if len(body) == self.HEADER:
                self.items = [[0, []]]
            return 0
        due, regions = self.items[-1]
        if due and due == len(regions):
            due, regions = 0, []
            self.items.append([0, regions])
        if not due:
            due = struct.unpack_from("<H", body, 2)[0] if len(body) >= 4 else 0
            if not 0 < due <= 1024:
                raise refused("an item of the log has a number of parts that cannot be")
            self.items[-1][0] = due
        regions.append(Region(body, place))
        self.held += len(body) + REGION_COST
        return len(body) + REGION_COST

    def go_on(self, body: bytes, place: int) -> int:
        if self.items is None:
            if len(body) > self.HEADER:
                raise refused("a transaction of the log has a damaged header")
            self.items = [[0, []]]
            return 0
        regions = self.items[-1][1]
        if not regions:
            raise refused("a transaction of the log goes on where nothing was begun")
        regions[-1].places.append((len(regions[-1].data), place))
        regions[-1].data += body
        self.held += len(body)
        return len(body)

    def whole(self) -> list:
        for due, regions in self.items or ():
            if not regions or len(regions) < due:
                raise NoReplay("an item of a transaction of the log is not whole, which Linux does not look for")
        return [regions for _, regions in self.items or ()]


class Pieces(Overlay):
    """The volume with 128-byte pieces of it read from the log, or from memory: `held`, with its bound. For each block
    with any, an array of a word for each piece: 0, what lies in place; HELD and a number, a piece in memory; else the
    piece's byte in the log, divided by 4, and in the low half the word that the cycle number was written over, where
    a 512-byte block of the log begins inside the piece."""

    def __init__(self, base, size: int, block_size: int, log_at: int, log_size: int):
        super().__init__(base, size, block_size, array("Q"), array("Q"))
        self.log_at, self.log_size, self.each = log_at, log_size, block_size // CHUNK
        self.map = Table(min(MAX_BLOCKS, MAX_PIECES // self.each))
        self.held, self.origins = bytearray(), array("Q")

    def _words(self, at: int) -> tuple[array, int]:
        block, within = divmod(at, self.block_size)
        words = self.map.get(block)
        if words is None:
            words = array("Q", bytes(8 * self.each))
            if not self.map.put(block, words):
                raise NoReplay(f"the log holds more than {self.map.limit} blocks")
        return words, within // CHUNK

    def lay(self, at: int, region: Region, offset: int) -> None:
        """The piece at volume byte `at` is `offset` of a region."""
        place = region.place(offset, CHUNK)
        if place is not None:
            place %= self.log_size
        if place is None or place % 4 or place + CHUNK > self.log_size:
            return self.hold(at, region.data[offset:offset + CHUNK], region.places[0][1])
        words, i = self._words(at)
        stamp = -place % BB
        word = struct.unpack_from("<I", region.data, offset + stamp)[0] if stamp < CHUNK else 0
        words[i] = place // 4 << 32 | word
        return None

    def hold(self, at: int, data: bytes, origin: int) -> None:
        """These whole pieces from volume byte `at` on are kept in memory. `origin`: where in the log they came from."""
        for start in range(0, len(data), CHUNK):
            words, i = self._words(at + start)
            if words[i] & HELD:
                number = words[i] ^ HELD
            else:
                number = len(self.origins)
                if len(self.held) + CHUNK > MAX_HELD:
                    raise NoReplay(f"more than {MAX_HELD >> 20} MiB of the log would have to be kept in memory")
                self.held += bytes(CHUNK)
                self.origins.append(0)
                words[i] = HELD | number
            self.held[number * CHUNK:(number + 1) * CHUNK] = data[start:start + CHUNK]
            self.origins[number] = origin % self.log_size

    def at(self, at: int, n: int) -> bytes:
        """`n` bytes from volume byte `at`: fewer where the image ends."""
        data = bytearray(self._from_base(at, n))
        for start, words in self._laid(at, len(data)):
            i = 0
            while i < self.each:
                word, first = words[i], i
                i += 1
                if not word or start + i * CHUNK <= at or start + first * CHUNK >= at + len(data):
                    continue
                if word & HELD:
                    piece = (word ^ HELD) * CHUNK
                    self._put(data, start + first * CHUNK - at, self.held[piece:piece + CHUNK])
                    continue
                place = word >> 32
                while i < self.each and not words[i] & HELD and words[i] >> 32 == place + (i - first) * CHUNK // 4:
                    i += 1                                      # those that follow it in the log too: one read
                copy = bytearray(self._from_base(self.log_at + place * 4, (i - first) * CHUNK))
                if len(copy) != (i - first) * CHUNK:
                    raise OSError(errno.EIO, f"the log's copy at volume byte {self.log_at + place * 4} is not there to read")
                for n in range(first, i):
                    stamp = -(words[n] >> 32) * 4 % BB
                    if stamp < CHUNK:
                        struct.pack_into("<I", copy, (n - first) * CHUNK + stamp, words[n] & 0xFFFFFFFF)
                self._put(data, start + first * CHUNK - at, copy)
        return bytes(data)

    @staticmethod
    def _put(data: bytearray, at: int, piece) -> None:
        if at < 0:
            piece, at = piece[-at:], 0
        n = min(len(piece), len(data) - at)
        data[at:at + n] = piece[:n]

    def _laid(self, at: int, n: int):
        """(its volume byte, its words) of each block with pieces in these bytes."""
        first, last = at // self.block_size, (at + n - 1) // self.block_size
        blocks = range(first, last + 1) if last - first < len(self.map) else \
            sorted(b for b in self.map if first <= b <= last)
        for block in blocks if n else ():
            words = self.map.get(block)
            if words is not None:
                yield block * self.block_size, words

    def read(self, n=-1):
        left = max(0, self.size - self._pos)
        data = self.at(self._pos, left if n is None or n < 0 else min(n, left))
        self._pos += len(data)
        return data

    def copies(self, start: int, length: int) -> list[tuple[int, int]]:
        """(block, byte of the volume where the log has the item) for what of these bytes is not read in place."""
        out = []
        for at, words in self._laid(start, length):
            before = None
            for i, word in enumerate(words):
                if not word or at + (i + 1) * CHUNK <= start or at + i * CHUNK >= start + length:
                    continue
                place = self.origins[word ^ HELD] if word & HELD else (word >> 32) * 4
                if before is None or place not in (before, before + CHUNK):
                    out.append((at // self.block_size, self.log_at + place))
                before = place
        return out


class XfsReplay(Replay):
    """What a view of an XFS volume was made of."""

    def __init__(self):
        super().__init__()
        self.intents: dict[str, int] = {}               # what Linux would still finish, by its kind
        self.finished = self.finished_files = 0         # block map updates finished here as Linux would, and of how many files
        self.unfinished_inodes: list = []               # the files of those that are left out
        self.quota = 0                                  # quota items and blocks left out

    @property
    def left_out(self) -> int:
        return sum(self.intents.get(kind, 0) for kind in CHANGE_FILES)

    @property
    def unfinished(self) -> dict:
        return {"updates_left_out": self.left_out, "updates_finished": self.finished, "intents_not_finished": sum(self.intents.values()) - self.left_out,
                "orphans_not_finished": len(self.orphans)}

    @property
    def note(self) -> str:
        said = (f"{_count(self.transactions, 'transaction')} ({self.first} to {self.last}), {_count(self.blocks, 'block')} "
                f"read from the log, {self.differs} of them different in place")
        if self.finished:
            said += (f". {_count(self.finished, 'block map update')} that the log had begun, of "
                     f"{_count(self.finished_files, 'file')}, {'is' if self.finished == 1 else 'are'} finished here, as Linux does")
        if self.left_out:
            what = " and ".join(f"{self.intents[k]} {k}" for k in CHANGE_FILES if self.intents.get(k))
            text = (f"{what} begun in the log and not finished there {'is' if self.left_out == 1 else 'are'} left out, so "
                    f"this is not yet what Linux would show: files can have other contents or attributes there. It is the "
                    f"volume with the log's transactions replayed in memory by cdexp, {said}")
        else:
            text = f"{self.as_linux('log')}: {said}"
        rest = [f"{n} {kind}" for kind, n in self.intents.items() if kind not in CHANGE_FILES]
        if self.orphans:
            more = "at least " if self.orphans_more else ""
            rest.append(f"{more}{_count(len(self.orphans), 'unlinked inode')} (deleted while open) to free")
        if rest:
            text += (f". Linux would then also finish what the log had begun, which changes no file: {', '.join(rest)}. Not "
                     f"done here")
        if self.unfinished_inodes:
            text += (f". The block map updates left out are of {'file' if len(self.unfinished_inodes) == 1 else 'files'} with inode "
                     f"{', '.join(map(str, self.unfinished_inodes[:8]))}{' and others' if len(self.unfinished_inodes) > 8 else ''}")
        if self.orphans_more and not self.orphans:
            text += ". A list of unlinked inodes, which Linux would then free, is damaged: they are not counted"
        if self.quota:
            text += f". {_count(self.quota, 'change')} of quota blocks left out"
        return text + self.unread_said

    @property
    def short(self) -> str:
        left = f", without {self.left_out} of its updates" if self.left_out else ""
        return f"read with the log{self.in_part} replayed in memory by cdexp{left}: not as the bytes lie on the disk"


class _Volume:
    """What of the superblock the replay needs, as it lies in place."""

    def __init__(self, fh, laid_over: bool = False):
        fh.seek(0)
        raw = fh.read(BB)
        if len(raw) < BB or raw[:4] != b"XFSB":
            raise NoReplay("the volume's superblock cannot be read")
        self.block, self.dblocks = struct.unpack_from(">IQ", raw, 4)
        self.realtime, = struct.unpack_from(">Q", raw, 16)          # the blocks of its realtime device
        self.logstart, = struct.unpack_from(">Q", raw, 48)
        self.agblocks, self.agcount = struct.unpack_from(">II", raw, 84)
        self.logblocks, version, self.sector, self.inode, self.per = struct.unpack_from(">IHHHH", raw, 96)
        self.inopblog, self.agblklog = raw[123], raw[124]
        self.align, = struct.unpack_from(">I", raw, 180)
        self.unit, = struct.unpack_from(">I", raw, 196)
        self.v5, self.v2 = version & 0xF == 5, version & 0xF == 5 or bool(version & 0x400)
        # (version 4 ends before these: what lies there means nothing)
        self.ro, self.incompat, self.log = struct.unpack_from(">III", raw, 212) if self.v5 else (0, 0, 0)
        self.uuid, self.lsn = raw[32:48], struct.unpack_from(">Q", raw, 240)[0] if self.v5 else 0
        self.meta_uuid = raw[248:264] if self.v5 and self.incompat & 0x4 else self.uuid
        if not (512 <= self.block <= 65536 and self.block.bit_count() == 1 and self.agblocks and self.agcount
                and 512 <= self.sector <= 32768 and self.sector.bit_count() == 1 and self.agblklog < 32):
            raise NoReplay("the volume's superblock is damaged")
        least = 512 if self.v5 else 256
        if not (least <= self.inode <= min(2048, self.block) and self.inode.bit_count() == 1):
            raise NoReplay("the volume's superblock is damaged")
        if self.v5:
            fh.seek(0)
            if not laid_over and not _good(fh.read(self.sector), 224):
                raise refused("the superblock's checksum is wrong")
        self.size = self.dblocks * self.block

    def byte(self, fsb: int) -> int:
        return ((fsb >> self.agblklog) * self.agblocks + (fsb & (1 << self.agblklog) - 1)) * self.block

    def inode_byte(self, ino: int) -> int:
        return self.byte(ino >> self.inopblog) + (ino & (1 << self.inopblog) - 1) * self.inode


def _good(raw: bytes, at: int) -> bool:
    return _crc32c(raw[:at] + bytes(4) + raw[at + 4:], 0xFFFFFFFF) ^ 0xFFFFFFFF == struct.unpack_from("<I", raw, at)[0]


def _fields(raw: bytes) -> tuple[int, int, int] | None:
    """Where a block has its LSN, UUID and CRC, by its magic; None where it is none of those with one."""
    found = FIELDS.get(raw[:4])
    if found is None and len(raw) >= 64 and struct.unpack_from(">H", raw, 8)[0] in DA_MAGICS:
        return DA_FIELDS
    return found


def disk_inode(core: bytes, old: bytes, lsn: int) -> bytearray:
    """A logged inode's fixed part as Linux writes it on the disk (xfs_log_dinode_to_disk). `old`: the inode in place,
    which keeps its unlinked pointer and what lies behind the fixed part. Of a version 2 inode Linux sets the count of
    writes to 0."""
    values = list(struct.unpack_from(CORE_LOG, core))
    v3 = len(core) == CORE
    changes, _, flags2, cow, _, born, ino = struct.unpack_from("<QQQI12s8sQ", core, 104) if v3 else (0,) * 7

    def time(raw):
        return raw[::-1] if flags2 & BIGTIME else raw[3::-1] + raw[:3:-1]
    values[0], values[4] = b"IN", 0                             # the magic, in this order; di_onlink
    values[10] = values[10][::-1] if flags2 & NREXT64 else bytes(8)
    values[11:14] = map(time, values[11:14])
    counts = values[17]                                         # 32 and 16 bits: extents of the data, of the attributes
    values[17] = counts[3::-1] + (bytes(2) if flags2 & NREXT64 else counts[:3:-1])
    out = bytearray(old)
    struct.pack_into(CORE_DISK, out, 0, *values)
    if not v3:
        return out
    struct.pack_into(">QQQI12s", out, 104, changes, lsn, flags2, cow, bytes(12))
    out[144:152] = time(born)
    struct.pack_into(">Q", out, 152, ino)
    out[160:176] = core[160:176]
    return out


def _damaged_inode(raw: bytes, sb: _Volume, start: int, counts: tuple[int, int]) -> bool:
    """Whether an inode's kind, size, flags and forks do not go together (xfs_dinode_verify). `start`: where its forks
    begin; `counts`: the extents of its data and of its attributes. (Linux 6.8 also refuses a small folder not in
    the inode, and an empty one. Newer versions do not, nor does this.)"""
    mode, form = struct.unpack_from(">HxB", raw, 2)
    size, blocks, hint = struct.unpack_from(">QQI", raw, 56)
    flags, = struct.unpack_from(">H", raw, 90)
    kind, fork, room = mode & 0o170000, raw[82] * 8, len(raw) - start
    regular, folder, realtime = kind == 0o100000, kind == 0o040000, flags & 1
    if size >> 63 or blocks and not any(counts) or realtime and mode and not sb.realtime:
        return True
    if fork and (form > 3 or (fork != 8 if form == 0 else fork >= room)):
        return True
    # xfs_inode_validate_extsize: the hint of an extent's size, for a file's own or for what is made in a folder
    if flags & 0x800 and not regular or flags & 0x1000 and not folder or (not hint if flags & 0x1800 else hint and mode) \
            or hint > (0x1FFFFF if realtime else min(sb.agblocks // 2, 0x1FFFFF)):
        return True
    more, = struct.unpack_from(">Q", raw, 120) if sb.v5 else (0,)
    if more & 6 and not sb.ro & 4 or more & 2 and (not regular or realtime) or more & BIGTIME and not sb.incompat & 8:
        return True                                         # shared blocks, and times past 2038, where the volume has none

    def damaged(form, room, extents):
        return form not in (1, 2, 3) or form == 1 and extents > 0 or form == 2 and extents > room // 16
    if regular or folder or kind == 0o120000:
        within = fork or room
        if damaged(form, within, counts[0]) or form == 1 and (regular or size > within):
            return True
    elif mode and (kind not in (0o010000, 0o020000, 0o060000, 0o140000) or form):
        return True
    return damaged(raw[83], room - fork, counts[1]) if fork else raw[83] not in (0, 2) or counts[1] > 0


def _written_since(core: bytes, old: bytes) -> bool:
    """Whether a version 2 inode was written in place after the log's copy of it, by its count of writes (di_flushiter)."""
    copy, there = struct.unpack_from("<H", core, 30)[0], struct.unpack_from(">H", old, 30)[0]
    return copy < there and not (there == MOST_WRITES and copy < MOST_WRITES >> 1)


def _root(region: bytes, room: int, head: int) -> bytes:
    """A fork's B+tree root as the disk has it (xfs_bmbt_to_bmdr): the keys and pointers of the one in memory moved
    together behind a header of 4 bytes, in place of one of `head`."""
    if len(region) < head:
        raise refused("the log has an inode with a damaged B+tree root")
    level, count = struct.unpack_from(">HH", region, 4)
    most, held = (room - 4) // 16, (len(region) - head) // 16
    if not level or count > min(most, held):
        raise refused("the log has an inode with a damaged B+tree root")
    out = bytearray(4 + most * 16)
    struct.pack_into(">HH", out, 0, level, count)
    out[4:4 + 8 * count] = region[head:head + 8 * count]
    pointers = head + 8 * held
    out[4 + 8 * most:4 + 8 * most + 8 * count] = region[pointers:pointers + 8 * count]
    return bytes(out)


class _Changes:
    """The second pass: each committed transaction's items laid over the volume."""

    def __init__(self, fh, sb: _Volume, view: Pieces, cancelled: dict, replay: XfsReplay):
        self.fh, self.sb, self.view, self.cancelled, self.replay = fh, sb, view, cancelled, replay
        self.lsns: dict = {}                            # a buffer's or inode's byte -> the LSN it was last replayed with
        self.clusters: set = set()                      # inode clusters looked at
        self.open = {kind: Table(MAX_INTENTS) for kind in INTENTS}
        self.masks: dict = {}                           # a piece's byte -> {(offset, length)} of its LSN and CRC

    def transaction(self, lsn: int, items: list) -> None:
        self.lsn = lsn
        first, rest, clusters, cancels = [], [], [], []
        for regions in items:
            kind, = struct.unpack_from("<H", regions[0].data)
            if kind == L.LI_BUF:
                flags, = struct.unpack_from("<H", regions[0].data, 4)
                (cancels if flags & BLF_CANCEL else clusters if flags & BLF_INODE_BUF else first).append(regions)
            else:
                (first if kind == L.LI_ICREATE else rest).append(regions)
        for regions in first + rest + clusters[::-1] + cancels[::-1]:
            kind, = struct.unpack_from("<H", regions[0].data)
            if kind == L.LI_BUF:
                self.buffer(regions)
            elif kind == L.LI_ICREATE:
                self.created(regions[0].data, regions[0].places[0][1])
            elif kind == L.LI_INODE:
                self.inode(regions)
            elif kind in INTENTS or kind in DONE:
                self.intent(kind, regions[0].data, regions[0].places[0][1])
            else:
                self.replay.quota += 1

    def intent(self, kind: int, data: bytes, origin: int) -> None:
        if len(data) < 16:
            raise refused("the log has a damaged intent")
        number, = struct.unpack_from("<Q", data, 8)
        if kind in DONE:
            self.open[DONE[kind]].pop(number, None)
        elif not self.open[kind].put(number, (bytes(data[:48]), len(data), origin) if kind == MAP_UPDATES else True):
            raise NoReplay(f"the log holds more than {MAX_INTENTS} intents")

    def _place(self, daddr: int, length: int) -> int:
        at, sb = daddr * BB, self.sb
        if daddr < 0 or not length or at + length > sb.size:
            raise refused(f"the log names 512-byte block {daddr}, which is not on the volume")
        if at < self.view.log_at + self.view.log_size and at + length > self.view.log_at:
            raise NoReplay(f"the log names 512-byte block {daddr}, which is its own")
        return at

    def _read(self, at: int, n: int) -> bytes:
        data = self.view.at(at, n)
        if len(data) != n:
            raise NoReplay(f"volume byte {at + len(data)}, which the log changes, is past the end of the image")
        return data

    def buffer(self, regions: list) -> None:
        flags, daddr, length, bits = buffer_format(regions[0].data)
        key = daddr, length
        if key in self.cancelled:
            if flags & BLF_CANCEL:
                self.cancelled[key] -= 1
                if not self.cancelled[key]:
                    del self.cancelled[key]
            return
        if flags & BLF_CANCEL:
            return
        at = self._place(daddr, length)
        if flags & BLF_QUOTA:
            self.replay.quota += 1
            return
        head = self._read(at, min(length, BB))
        fields = self._fields(head)
        if fields and flags >> L.BLFT_SHIFT & L.BLFT_MASK not in BLFT_RT:
            there = self._lsn(at, head, fields)
            if there and there >= self.lsn:
                if at not in self.lsns and not _good(self._read(at, length), fields[2]):
                    raise refused(f"the block at volume byte {at} was written after the log's copy of it, and its checksum "
                                  f"is wrong")
                return
        chunks = _chunks(regions, bits, length)
        if flags & BLF_INODE_BUF:
            return self.unlinked(at, length, chunks)
        for offset, region, within in chunks:
            self.view.lay(at + offset, region, within)
        self._laid(at, self._fields(self._read(at, min(length, BB))))
        return None

    def _fields(self, raw: bytes):
        """Where this block has its LSN, UUID and CRC. None of version 4 has them, whatever lies there."""
        return _fields(raw) if self.sb.v5 else None

    def _lsn(self, at: int, head: bytes, fields) -> int:
        """The LSN a block or inode bears, 0 where it has none that counts."""
        if at in self.lsns:                             # Linux wrote it with that, once this transaction's LSN is another
            return self.lsns[at] if self.lsns[at] != self.lsn else 0
        lsn, = struct.unpack_from(">Q", head, fields[0])
        good = head[fields[1]:fields[1] + 16] == self.sb.meta_uuid or fields is INODE_FIELDS
        return lsn if good and lsn != 0xFFFFFFFFFFFFFFFF else 0

    def _laid(self, at: int, fields) -> None:
        self.lsns[at] = self.lsn
        for place, n in ((fields[0], 8), (fields[2], 4)) if fields else ():
            self.masks.setdefault(at + place // CHUNK * CHUNK, set()).add((place % CHUNK, n))

    def unlinked(self, at: int, length: int, chunks: list) -> None:
        """An inode cluster's buffer: of it only the unlinked pointers are taken."""
        logged = {offset: (region, within) for offset, region, within in chunks}
        for inode in range(0, length, self.sb.inode):
            place = inode + 96
            found = logged.get(place // CHUNK * CHUNK)
            if found is None:
                continue
            region, within = found
            pointer = region.data[within + place % CHUNK:within + place % CHUNK + 4]
            block = int.from_bytes(pointer, "big") >> self.sb.inopblog
            if pointer != b"\xff" * 4 and not 3 * self.sb.sector // self.sb.block < block < self.sb.agblocks:
                raise refused("the log has an inode cluster with an unlinked pointer that cannot be")
            piece = bytearray(self._read(at + place // CHUNK * CHUNK, CHUNK))
            piece[place % CHUNK:place % CHUNK + 4] = pointer
            self.view.hold(at + place // CHUNK * CHUNK, piece, region.places[0][1])

    def created(self, data: bytes, origin: int) -> None:
        """A new inode chunk (xfs_ialloc_inode_init): free inodes, whatever lies there."""
        sb = self.sb
        if len(data) < 28 or struct.unpack_from("<H", data, 2)[0] != 1:
            raise refused("the log has a damaged inode chunk item")
        ag, block, count, size, length, generation = struct.unpack_from(">IIIIII", data, 4)
        per = sb.block // sb.inode
        if (ag >= sb.agcount or not 0 < block < sb.agblocks or size != sb.inode or not count
                or count // per != length or length * sb.block > 2 << 20 or block + length > sb.agblocks):
            raise refused("the log has a damaged inode chunk item")
        start = (ag * sb.agblocks + block) * sb.block
        unit = cluster_size(sb)
        for at in range(start, start + length * sb.block, unit):
            if (at // BB, unit) in self.cancelled:
                return
        self._place(start // BB, length * sb.block)
        for i in range(count):
            number = (ag << sb.agblklog | block) << sb.inopblog
            raw = bytearray(sb.inode)
            struct.pack_into(">2sHb", raw, 0, b"IN", 0, 3)
            struct.pack_into(">II", raw, 92, generation, NULL_INO)
            struct.pack_into(">Q16s", raw, 152, number + i, sb.meta_uuid)
            self.view.hold(start + i * sb.inode, raw, origin)
            self._laid(start + i * sb.inode, INODE_FIELDS)

    def inode(self, regions: list) -> None:
        sb = self.sb
        fields, ino, daddr, length, offset = inode_format(regions[0].data)
        if (daddr, length) in self.cancelled:
            return
        at = self._place(daddr, length)
        if (at, length) not in self.clusters:
            self.clusters.add((at, length))
            self.whole_cluster(at, length)
        at += offset
        if offset < 0 or offset + sb.inode > length or at != sb.inode_byte(ino) or not fields & L.ILOG_CORE:
            raise NoReplay(f"the log puts inode {ino} where no such inode is, which Linux does not look for")
        core = regions[1].data if len(regions) > 1 else b""
        size = CORE if sb.v5 else CORE_V2_LOG
        if len(core) == size and core[:2] == b"NI" and core[4] == 1 and not sb.v5:
            raise NoReplay(f"the log has inode {ino} in the form of before 2007 (version 1), which is not followed here")
        if len(core) != size or core[:2] != b"NI" or core[4] != (3 if sb.v5 else 2):
            raise refused(f"the log's copy of inode {ino} is damaged")
        old = self._read(at, sb.inode)
        if self._lsn(at, old, INODE_FIELDS) > self.lsn if sb.v5 else _written_since(core, old):
            return
        new = disk_inode(core, old, self.lsn)
        fork, start = new[82] * 8, CORE if sb.v5 else CORE_V2
        if start + fork > sb.inode or sb.v5 and (
                struct.unpack_from(">Q", new, 152)[0] != ino or new[160:176] != sb.meta_uuid):
            raise refused(f"the log's copy of inode {ino} is damaged")
        many = sb.v5 and new[127] & NREXT64             # xlog_dinode_verify_extent_counts
        blocks, pad = struct.unpack_from(">Q", new, 64)[0], core[80:82] if many else core[24:32]
        extents = struct.unpack_from(">Q44xI" if many else ">52xIH", new, 24)
        if sb.v5 and any(pad) or sum(extents) > blocks or many and not sb.incompat & 0x20:
            raise refused(f"the log's copy of inode {ino} has a number of extents that cannot be")
        if fields & L.ILOG_DEV:
            new[start:start + 4] = regions[0].data[24 if len(regions[0].data) == 56 else 20:][:4][::-1]
        parts = [r.data for r in regions[2:]]
        for flags, root, begin, end in ((L.ILOG_DDATA | L.ILOG_DEXT, L.ILOG_DBROOT, start, start + fork if fork else sb.inode),
                                        (L.ILOG_ADATA | L.ILOG_AEXT, L.ILOG_ABROOT, start + fork, sb.inode)):
            if not fields & (flags | root):
                continue
            if not parts:
                raise refused(f"the log's copy of inode {ino} is not whole")
            data = parts.pop(0)
            if fields & root:
                data = _root(data, end - begin, 72 if sb.v5 else 24)
            if begin + len(data) > end:
                raise refused(f"the log's copy of inode {ino} is larger than an inode")
            new[begin:begin + len(data)] = data
        if _damaged_inode(new, sb, start, extents):
            raise refused(f"the log's copy of inode {ino} is damaged")
        self.view.hold(at, new, regions[1].places[0][1])
        self._laid(at, INODE_FIELDS if sb.v5 else None)
        if not sb.v5:
            self.masks.setdefault(at, set()).add((30, 2))       # the count of writes, which says nothing of the file

    def whole_cluster(self, at: int, length: int) -> None:
        """xfs_inode_buf_verify, which the buffer under a logged inode has to pass."""
        raw = self._read(at, length)
        for i in range(0, length - self.sb.inode + 1, self.sb.inode):
            if raw[i:i + 2] != b"IN" or raw[i + 4] not in ((3,) if self.sb.v5 else (1, 2)):
                raise refused(f"what the log takes for the inodes at volume byte {at} are none")

    def finish_maps(self) -> None:
        """The block map updates that the log had begun and not finished (copied blocks put in their file's place, blocks
        shared with another file), done as Linux does them after its replay. All of a file's are done or none: those that
        cannot be are left open, and counted."""
        table, files = self.open[MAP_UPDATES], {}
        for number, (data, size, origin) in table.items():
            if size == 48 and len(data) == 48:
                files.setdefault(struct.unpack_from("<Q", data, 16)[0], []).append((number, data, origin))
        self.extents_left, self.map_blocks_left = MAX_MAPPED, MAX_MAP_BLOCKS
        for ino, updates in list(files.items())[:MAX_MAP_FILES]:
            tree = _Map(self, ino)
            if tree.sound and all(tree.update(*struct.unpack_from("<QQII", data, 24)) for _, data, _ in updates) \
                    and tree.write(updates[-1][2]):
                self.replay.finished += len(updates)
                self.replay.finished_files += 1
                for number, _, _ in files.pop(ino):
                    table.pop(number, None)
        self.replay.unfinished_inodes = sorted(files)

    def differs(self) -> int:
        """The blocks whose contents are others in place. An LSN and a checksum alone are not contents."""
        out = 0
        for block in sorted(self.view.map):
            at = block * self.view.block_size
            old, new = bytearray(self.view._from_base(at, self.view.block_size)), bytearray(self._read(at, self.view.block_size))
            if old != new:
                for piece in range(at, at + self.view.block_size, CHUNK):
                    for offset, n in self.masks.get(piece, ()):
                        start = piece - at + offset
                        old[start:start + n] = new[start:start + n] = bytes(n)
                out += old != new
        return out


class _Map:
    """The extents of a file's contents as the replayed volume has them, to change and to put back in the same inode and
    B+tree blocks. `sound`: they could be read, and are what Linux can have written."""

    def __init__(self, changes: _Changes, ino: int):
        self.changes, self.sb, self.view, self.ino = changes, changes.sb, changes.view, ino
        self.records: list = []                         # (offset in the file, block, blocks, whether unwritten)
        self.leaves: list = []                          # (byte, the offset its first record has)
        self.nodes: list = []                           # (byte, its block, [the leaf that each child begins with])
        self.delta = 0                                  # blocks the file has more
        self.head = 72 if self.sb.v5 else 24
        self.sound = self._read()

    def _on_volume(self, fsb: int, blocks: int = 1) -> bool:
        sb = self.sb
        ag, start = fsb >> sb.agblklog, fsb & (1 << sb.agblklog) - 1
        return ag < sb.agcount and start + blocks <= sb.agblocks and sb.byte(fsb) + blocks * sb.block <= sb.size

    def _read(self) -> bool:
        sb = self.sb
        if not self._on_volume(self.ino >> sb.inopblog) or self.ino & (1 << sb.inopblog) - 1 >= sb.per:
            return False
        self.at = sb.inode_byte(self.ino)
        self.raw = raw = bytearray(self.view.at(self.at, sb.inode))
        if len(raw) < sb.inode or raw[:2] != b"IN" or raw[4] != (3 if sb.v5 else 2) or raw[91] & 1 or \
                sb.v5 and struct.unpack_from(">Q", raw, 152)[0] != self.ino:            # (raw[91] & 1: a realtime file)
            return False
        mode, self.form = struct.unpack_from(">H", raw, 2)[0], raw[5]
        self.start, fork = CORE if sb.v5 else CORE_V2, raw[82] * 8
        self.room = fork or sb.inode - self.start
        self.many = sb.v5 and bool(raw[127] & NREXT64)
        told, = struct.unpack_from(">Q", raw, 24) if self.many else struct.unpack_from(">I", raw, 76)
        if mode >> 12 != 8 or self.start + self.room > sb.inode or told > self.changes.extents_left:
            return False
        if self.form == 2:
            if told > self.room // 16:
                return False
            self._take(raw[self.start:self.start + told * 16])
        elif self.form != 3 or not self._walk(raw[self.start:self.start + self.room], told):
            return False
        end = 0
        for offset, fsb, blocks, _ in self.records:
            if offset < end or not blocks or not self._on_volume(fsb, blocks):
                return False
            end = offset + blocks
        return len(self.records) == told

    def _take(self, raw: bytes) -> None:
        self.changes.extents_left -= len(raw) // 16
        for high, low in struct.iter_unpack(">QQ", raw):
            self.records.append((high >> 9 & MAX_OFFSET - 1, (high & 0x1FF) << 43 | low >> 21, low & MAX_EXTENT, high >> 63))

    def _walk(self, root: bytes, told: int) -> bool:
        """The tree's leaves from the left. A block is met once, one level below the one that names it."""
        block, seen = self.sb.block, set()
        self.root_level, count = struct.unpack_from(">HH", root)
        most = (self.room - 4) // 16
        if not 0 < self.root_level < 10 or not 0 < count <= most:
            return False
        self.root = (count, [])
        todo = [(fsb, self.root_level - 1, self.root[1]) for fsb in struct.unpack_from(f">{count}Q", root, 4 + 8 * most)][::-1]
        while todo:
            fsb, level, firsts = todo.pop()
            if not self._on_volume(fsb) or fsb in seen or not self.changes.map_blocks_left:
                return False
            seen.add(fsb)
            self.changes.map_blocks_left -= 1
            at = self.sb.byte(fsb)
            raw = self.view.at(at, block)
            if len(raw) < block or raw[:4] != (b"BMA3" if self.sb.v5 else b"BMAP") or \
                    self.sb.v5 and struct.unpack_from(">Q", raw, 56)[0] != self.ino:
                return False
            its, count = struct.unpack_from(">HH", raw, 4)
            most = (block - self.head) // 16
            if its != level or not 0 < count <= most:
                return False
            firsts.append(len(self.leaves))
            if level:
                self.nodes.append((at, raw, []))
                todo += [(child, level - 1, self.nodes[-1][2])
                         for child in struct.unpack_from(f">{count}Q", raw, self.head + 8 * most)][::-1]
            else:
                self.leaves.append((at, struct.unpack_from(">Q", raw, self.head)[0] >> 9 & MAX_OFFSET - 1))
                self._take(raw[self.head:self.head + 16 * count])
                if len(self.records) > told:
                    return False                        # (the rest is not read)
        return True

    def update(self, fsb: int, offset: int, blocks: int, flags: int) -> bool:
        """One update, as the log has it. False: not one that Linux can do here."""
        what = flags & 0xFF
        if what not in (MAPPED, UNMAPPED) or flags & ~(0xFF | UNWRITTEN) or not 0 < blocks <= MAX_EXTENT or \
                offset + blocks > MAX_OFFSET or not self._on_volume(fsb, blocks):
            return False
        records, end = self.records, offset + blocks
        first = bisect_right(records, (offset, -1, 0, 0))
        if first and records[first - 1][0] + records[first - 1][2] > offset:
            first -= 1
        last = first
        while last < len(records) and records[last][0] < end:
            last += 1
        if what == MAPPED:
            if first != last:
                return False                            # blocks are there already
            new = [(offset, fsb, blocks, int(bool(flags & UNWRITTEN)))]
            if first and self._joins(records[first - 1], new[0]):
                first -= 1
                new = [(records[first][0], records[first][1], records[first][2] + blocks, new[0][3])]
            if last < len(records) and self._joins(new[0], records[last]):
                new = [(*new[0][:2], new[0][2] + records[last][2], new[0][3])]
                last += 1
            self.delta += blocks
        else:
            new = []
            for start, place, length, unwritten in records[first:last]:
                if start < offset:
                    new.append((start, place, offset - start, unwritten))
                if start + length > end:
                    new.append((end, place + end - start, start + length - end, unwritten))
                self.delta -= min(start + length, end) - max(start, offset)
        records[first:last] = new
        return True

    @staticmethod
    def _joins(a: tuple, b: tuple) -> bool:
        return a[0] + a[2] == b[0] and a[1] + a[2] == b[1] and a[3] == b[3] and a[2] + b[2] <= MAX_EXTENT

    @staticmethod
    def _packed(records: list) -> bytes:
        return b"".join(struct.pack(">QQ", unwritten << 63 | offset << 9 | fsb >> 43, (fsb & (1 << 43) - 1) << 21 | blocks)
                        for offset, fsb, blocks, unwritten in records)

    def _shares(self) -> list | None:
        """Each leaf's records: those of its own offsets, or as many for each where a leaf would have none or too many.
        None where they need another block, which only Linux can choose."""
        most, n, leaves = (self.sb.block - self.head) // 16, len(self.records), len(self.leaves)
        cuts = [0, *(bisect_right(self.records, (first, -1, 0, 0)) for _, first in self.leaves[1:]), n]
        if any(not 0 < b - a <= most for a, b in zip(cuts, cuts[1:])):
            cuts = [n * k // leaves for k in range(leaves + 1)]
            if any(not 0 < b - a <= most for a, b in zip(cuts, cuts[1:])):
                return None
        return [self.records[a:b] for a, b in zip(cuts, cuts[1:])]

    def write(self, origin: int) -> bool:
        """The changed list put where the old one was. False, with nothing changed, where there is no room for it."""
        sb, raw, out, n = self.sb, self.raw, [], len(self.records)
        if n <= self.room // 16:                        # it fits in the inode, and Linux frees the tree's blocks then
            self.delta -= len(self.leaves) + len(self.nodes)
            raw[5] = 2
            raw[self.start:self.start + n * 16] = self._packed(self.records)
        elif self.form == 2:
            return False
        else:
            shares = self._shares()
            if shares is None:
                return False
            for (at, _), records in zip(self.leaves, shares):
                old = self.view.at(at, sb.block)
                new = bytearray(old)
                struct.pack_into(">H", new, 6, len(records))
                new[self.head:self.head + 16 * len(records)] = self._packed(records)
                out.append((at, old, new))
            for at, old, firsts in self.nodes:
                new = bytearray(old)
                struct.pack_into(f">{len(firsts)}Q", new, self.head, *(shares[k][0][0] for k in firsts))
                out.append((at, old, new))
            count, firsts = self.root
            struct.pack_into(f">{count}Q", raw, self.start + 4, *(shares[k][0][0] for k in firsts))
        out = [(at, new) for at, old, new in out if old != new]
        if len(self.view.held) + len(out) * sb.block + sb.inode > MAX_HELD or len(self.view.map) + len(out) + 1 > self.view.map.limit:
            return False
        blocks = struct.unpack_from(">Q", raw, 64)[0] + self.delta
        if not 0 <= blocks < 1 << 63:                   # (more than the volume has can be right: blocks shared in one file)
            return False
        struct.pack_into(">Q", raw, 64, blocks)
        struct.pack_into(*((">Q", raw, 24) if self.many else (">I", raw, 76)), n)
        for at, new in [*out, (self.at, raw)]:
            self.view.hold(at, new, origin)
        return True


def cluster_size(sb: _Volume) -> int:
    """M_IGEO(mp)->blocks_per_cluster, in bytes: 8 KiB for 256-byte inodes, twice that for each doubling (version 5),
    where the inode chunks are aligned to as much."""
    size = 8192 * sb.inode // 256
    if sb.align * sb.block < size:
        size = 8192
    return max(size, sb.block)


def buffer_format(raw: bytes) -> tuple[int, int, int, list[int]]:
    """(flags, first 512-byte block, bytes, the numbers of the 128-byte pieces logged) of a buffer item."""
    if len(raw) < 20:
        raise refused("the log has a damaged buffer item")
    flags, length = struct.unpack_from("<HH", raw, 4)
    daddr, words = struct.unpack_from("<qI", raw, 8)
    if 20 + 4 * words > len(raw):
        raise refused("the log has a damaged buffer item")
    bits = int.from_bytes(raw[20:20 + 4 * words], "little")
    return flags, daddr, length * BB, [] if not bits else [i for i in range(bits.bit_length()) if bits >> i & 1]


def inode_format(raw: bytes) -> tuple[int, int, int, int, int]:
    """(fields, inode, its cluster's first 512-byte block, the cluster's bytes, the inode's place in it) of an inode
    item, in its form of 64-bit machines or the shorter one of 32-bit x86."""
    if len(raw) not in (56, 52):
        raise refused("the log has a damaged inode item")
    fields, = struct.unpack_from("<I", raw, 4)
    ino, = struct.unpack_from("<Q", raw, 16 if len(raw) == 56 else 12)
    daddr, length, offset = struct.unpack_from("<qii", raw, 40 if len(raw) == 56 else 36)
    if not 0 < length <= 1 << 11:
        raise NoReplay("the log has an inode item with a length that cannot be, which Linux does not look for")
    return fields, ino, daddr, length * BB, offset


def _chunks(regions: list, bits: list[int], length: int) -> list:
    """[(offset in the buffer, region, offset in the region)] of each piece logged, as xlog_recover_do_reg_buffer: a
    region to each run of pieces, or several where Linux wrote one in parts."""
    out, i, number = [], 0, 1
    while i < len(bits):
        run = 1
        while i + run < len(bits) and bits[i + run] == bits[i] + run:
            run += 1
        if number >= len(regions):
            raise refused("a buffer item of the log is not whole")
        region = regions[number]
        run = min(run, len(region.data) // CHUNK)
        if not run or (bits[i] + run) * CHUNK > length:
            raise refused("the log has a damaged buffer item")
        out += [((bits[i] + n) * CHUNK, region, n * CHUNK) for n in range(run)]
        i, number = i + run, number + 1
    return out


def _gather(log: Log, sb: _Volume, replay: XfsReplay) -> tuple[dict, list]:
    """The first pass: ({(block, bytes): how often it is cancelled}, the places the second one reads)."""
    cancelled, places = Table(MAX_BLOCKS), Table(4 * MAX_BLOCKS)
    known = {L.LI_BUF, L.LI_INODE, L.LI_ICREATE, *QUOTA_ITEMS, *INTENTS, *DONE}
    for lsn, items in log.transactions():
        text = L.lsn_text(lsn >> 32, lsn & 0xFFFFFFFF)
        replay.transactions += 1
        replay.first, replay.last = replay.first or text, text
        for regions in items:
            kind, = struct.unpack_from("<H", regions[0].data)
            if kind not in known:
                raise NoReplay(f"the log has an item of a kind not known here ({kind:#x})")
            if kind == L.LI_BUF:
                flags, daddr, length, _ = buffer_format(regions[0].data)
                if flags & BLF_CANCEL:
                    if not cancelled.put((daddr, length), cancelled.get((daddr, length), 0) + 1):
                        raise NoReplay(f"the log cancels more than {MAX_BLOCKS} blocks")
                    continue
            elif kind == L.LI_INODE:
                _, _, daddr, length, _ = inode_format(regions[0].data)
            else:
                continue
            if 0 <= daddr * BB < sb.size and not places.put((daddr, length), True):
                raise NoReplay(f"the log holds more than {places.limit} blocks")
    return cancelled, sorted((daddr * BB, length) for daddr, length in places if (daddr, length) not in cancelled)


def replay(volume) -> tuple[Overlay, Replay]:
    sb = _Volume(volume.fh)
    if not sb.logstart:
        raise NoReplay("the log is on another device")
    at, size = sb.byte(sb.logstart), sb.logblocks * sb.block
    if not 0 < size <= L.MAX_LOG or size % BB or at + size > min(sb.size, volume.size):
        raise NoReplay("the superblock gives a log that cannot be")
    log = Log(Ring(volume.fh, at, size // BB), sb.uuid, sb.v2, sb.unit)
    log.sealed = sb.v5
    log.find()
    if log.clean:
        raise NoReplay("the volume was unmounted cleanly: its log holds nothing to replay", nothing=True)
    if not sb.v2:
        raise NoReplay("the log is of version 1, which is not followed here")
    if sb.incompat & NEEDSREPAIR:
        raise refused("the volume is marked as needing xfs_repair")
    if sb.incompat & ~KNOWN_INCOMPAT or sb.ro & ~KNOWN_RO or sb.log & ~KNOWN_LOG:
        raise NoReplay(f"the volume has features not known here (incompat {sb.incompat:#x}, ro_compat {sb.ro:#x}, log "
                       f"{sb.log:#x})")
    if (sb.lsn >> 32, sb.lsn & 0xFFFFFFFF) > (log.cycle, log.head):
        raise refused("the superblock was written after the log's end")
    if log.head == log.tail:
        raise NoReplay("the log holds nothing to replay", nothing=True)
    made = XfsReplay()
    cancelled, places = _gather(log, sb, made)
    if not made.transactions:
        raise NoReplay("the log holds no whole transaction: nothing is to be replayed", nothing=True)
    _fetch(volume, [(start, min(n, volume.size - start)) for start, n in places if start < volume.size])
    view = Pieces(volume.fh, volume.size, sb.block, at, size)
    changes = _Changes(volume.fh, sb, view, cancelled, made)
    for lsn, items in log.transactions():
        changes.transaction(lsn, items)
    changes.finish_maps()
    made.intents = {INTENTS[kind]: len(table) for kind, table in changes.open.items() if table}
    made.blocks, made.differs = len(view.map), changes.differs()
    if not made.differs:
        raise NoReplay("all that Linux would replay is in place already" if not made.left_out else
                       "what is not in place is in updates begun in the log and not finished only, which cdexp does not do",
                       nothing=not made.left_out)
    return view, made


def unlinked(view, made: XfsReplay) -> None:
    """The inodes on the unlinked lists of the replayed volume: deleted while open, which Linux then frees."""
    fh, sb = view.fh, _Volume(view.fh, laid_over=True)
    seen = Table(MAX_ORPHANS)
    made.orphans_more = sb.agcount > MAX_AGS
    try:
        for ag in range(min(sb.agcount, MAX_AGS)):
            raw = fh.at(ag * sb.agblocks * sb.block + 2 * sb.sector, 296)
            if len(raw) < 296 or raw[:4] != b"XAGI":
                made.orphans_more = True
                continue
            for number in struct.unpack_from(">64I", raw, 40):
                while number not in (NULL_INO, 0):
                    ino = ag << sb.agblklog + sb.inopblog | number
                    inode = fh.at(sb.inode_byte(ino), 100)
                    if number >> sb.inopblog >= sb.agblocks or inode[:2] != b"IN" or ino in seen or not seen.put(ino, True):
                        made.orphans_more = True
                        break
                    number, = struct.unpack_from(">I", inode, 96)
    except Exception as exc:
        if unanswered(exc) is not None:
            raise
        made.orphans_more = True
    made.orphans = list(seen)
