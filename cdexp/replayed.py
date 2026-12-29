"""A volume as Linux would show it after it replayed the journal: the volume LABEL@replayed.

This is the layer, and ext3 and ext4; XFS is in xfsreplay.py.

A volume cut off while mounted has changes in its journal that are not in place (notreplayed.py). Linux writes them at
its next mount. Here nothing is written: a map in memory says which blocks of the volume have a newer copy in the
journal, and where, and `Overlay` is the volume read through it. The readers above it need no change.

ext3 and ext4 (fs/jbd2/recovery.c of Linux 6.8, whose three passes are followed):

- From the journal superblock's start each block has a header with the sequence number that is due, until one has not.
  A transaction counts only with its commit block. A block's last copy counts, unless the same transaction or a later
  one revokes the block. A copy whose first word was the journal's magic has it put back.
- Checksums, of journals that have them: the superblock's, each descriptor, revoke and commit block's, and each logged
  block's (v2 and v3), or one over the whole transaction (the older journal_checksum). Where one is wrong, Linux 6.8
  refuses to mount the volume, but for what is older than the transaction before it: that is an earlier journal's, and
  the log ends there. So here: a replay up to the damage would be a state that Linux never shows.
- Fast commits, which are no copies of blocks, are done over that: extfast.py.
- After the replay Linux also finishes the files on the orphan list, which were open though deleted, or being cut.
  They are counted, not finished.

A view is whole or it is refused (`NoReplay`, with the reason). A source that does not answer is an error, not a reason.
What the map rests on, the journal and its inode, is read from the volume under it, never through it.
"""

from __future__ import annotations

import errno
import io
import struct
import zlib
from array import array
from bisect import bisect_left, bisect_right
from typing import TYPE_CHECKING

from . import jbd2
from .bounded import Capped, Table
from .unread import answered, unanswered
from .xfsdeleted import Geometry

if TYPE_CHECKING:
    from .disk import Volume

SUFFIX = "@replayed"
MAX_BLOCKS = 1 << 18              # blocks in a map: more, and the view is refused, never given in part
MAX_LOGGED = 1 << 20              # copies read to make one (a block can be logged by many transactions)
MAX_RUNS = 1 << 16                # pieces the journal can be in
MAX_ORPHANS = 1 << 16
READ_AHEAD = 256 << 10            # bytes of the journal read at once: the log is read from its tail to its head
KNOWN_INCOMPAT = 0x3F
COMPAT_CHECKSUM = 0x1
CRC32C = 4                        # s_checksum_type
COMMIT_HEADER = 64                # struct commit_header
MADE_OF = ("ext", "xfs", "btrfs")
MAX_SAID = 4                      # of a file's blocks read from the journal, how many places are given
MIN_JOURNAL = 1024                # blocks the ring keeps beside the fast commits' (JBD2_MIN_JOURNAL_BLOCKS)
DEFAULT_FAST_BLOCKS = 256
_BITS = bytes(int(f"{n:08b}"[::-1], 2) for n in range(256))


class NoReplay(ValueError):
    """There is no such view of this volume; the message says why. `nothing`: because Linux would change nothing."""

    def __init__(self, why: str, nothing: bool = False):
        super().__init__(why)
        self.nothing = nothing


class Overlay(io.RawIOBase):
    """`base` with some of its blocks read from another place of it. `blocks`: their numbers, rising; `places`: for each
    the byte of `base` where its copy is, plus 1 where the copy's first word stands for the journal's magic."""

    def __init__(self, base, size: int, block_size: int, blocks: array, places: array):
        self.base, self.size, self.block_size = base, size, block_size
        self.blocks, self.places = blocks, places
        self._pos = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=io.SEEK_SET):
        at = {io.SEEK_SET: 0, io.SEEK_CUR: self._pos, io.SEEK_END: self.size}[whence] + offset
        if at < 0:
            raise OSError(errno.EINVAL, f"negative seek position {at}")
        self._pos = at
        return at

    def _from_base(self, at: int, n: int) -> bytes:
        self.base.seek(at)
        return self.base.read(n)

    def read(self, n=-1):
        left = max(0, self.size - self._pos)
        n = left if n is None or n < 0 else min(n, left)
        out, at, end, bs = [], self._pos, self._pos + n, self.block_size
        i = bisect_left(self.blocks, at // bs)
        while at < end:
            block = self.blocks[i] if i < len(self.blocks) else None
            if block is None or block * bs >= end:
                want, data = end - at, self._from_base(at, end - at)
            elif block * bs > at:
                want, data = block * bs - at, self._from_base(at, block * bs - at)
            else:
                within = at - block * bs
                want, place = min(end - at, bs - within), self.places[i]
                data = self._from_base((place & ~1) + within, want)
                if len(data) != want:           # it was there when the map was made
                    raise OSError(errno.EIO, f"block {block}'s copy in the journal is not there to read")
                if place & 1 and within < 4:
                    data = (struct.pack(">I", jbd2.MAGIC)[within:] + data[4 - within:])[:want]
                i += 1
            out.append(data)
            at += len(data)
            if len(data) < want:                # the image ends inside the volume: as a read of the volume itself
                break
        self._pos = at
        return b"".join(out)

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)

    def block(self, number: int) -> bytes:
        self.seek(number * self.block_size)
        return self.read(self.block_size)

    def copies(self, start: int, length: int) -> list[tuple[int, int]]:
        """(block, byte of the volume its copy is at) of the blocks in [start, start + length) read from the journal."""
        lo = bisect_left(self.blocks, start // self.block_size)
        hi = bisect_right(self.blocks, (start + length - 1) // self.block_size) if length > 0 else lo
        return [(self.blocks[i], self.places[i] & ~1) for i in range(lo, hi)]


class Replay:
    """What a view was made of."""

    def __init__(self):
        self.transactions = 0
        self.blocks = 0                 # in the map
        self.differs = 0                # of them, those whose copy differs from what lies in place
        self.fast_commits = 0
        self.fast_blocks = 0            # that they change
        self.fast_undated = 0           # files and folders that Linux would give the time of its mount
        self.orphans: list[int] = []    # inodes on the orphan list, which Linux frees, or cuts to their size
        self.orphans_more = False       # the list goes on, or loops
        self.first = self.last = None   # sequence numbers
        self.unread = ""                # what of the journal it was made of nobody read (neverread.Gap.said)
        self.at: int | None = None      # where the volume lies on the disk (Volume.fetch_at)

    @property
    def left_out(self) -> int:
        """What of the journal is not in the view though it can change files."""
        return 0

    @property
    def unfinished(self) -> dict:
        """What Linux does beside, in figures (volinfo, the GUI's volume list)."""
        return {"fast_commits_replayed": self.fast_commits, "fast_commits_left_out": 0, "orphans_not_finished": len(self.orphans)}

    @property
    def note(self) -> str:
        """What everything read from the view has to say of itself."""
        said = f"{_count(self.transactions, 'transaction')} ({self.first} to {self.last}), {_count(self.blocks, 'block')} " \
               f"read from the journal, {self.differs} of them different in place"
        if self.fast_commits:
            said = (f"{said}, then " if self.transactions else "") + \
                f"{_count(self.fast_commits, 'fast commit')}, by which {_count(self.fast_blocks, 'block')} differ"
        text = f"{self.as_linux('journal')}: {said}"
        if self.fast_undated:
            text += (f". Linux would set times of change of {self.fast_undated} of its files and folders to the time of its "
                     f"mount: here they are as they were")
        if self.orphans:
            more = "at least " if self.orphans_more else ""
            text += (f". {more}{_count(len(self.orphans), 'file')} on the orphan list (open though deleted, or being cut "
                     f"when the volume stopped) would then be freed or cut by Linux too: not done here")
        elif self.orphans_more:
            text += ". Its orphan list, of files Linux would then free or cut too, is damaged: they are not counted"
        return text + self.unread_said

    def as_linux(self, journal: str) -> str:
        """What the view is where nothing known was left out of it: not Linux's after all where some was not read."""
        if self.unread:
            return f"the volume with what is there of the {journal} replayed in memory by cdexp, which can be less than Linux would"
        return f"the volume as Linux would show it after its replay of the {journal}, computed by cdexp in memory"

    @property
    def unread_said(self) -> str:
        return (f". Of what it was made from, {self.unread}: transactions can be missing from it, or blocks be other than "
                f"what was written") if self.unread else ""

    @property
    def in_part(self) -> str:
        return ", some of which nobody read," if self.unread else ""

    @property
    def short(self) -> str:
        """The same in a few words, for each thing read."""
        return f"read with the journal{self.in_part} replayed in memory by cdexp: not as the bytes lie on the disk"


def _fetch(volume, ranges: list) -> None:
    """Fetch these ranges of the volume together, where its source can: a request each would be a round trip each."""
    fetch = getattr(getattr(volume.fh, "parent", None), "prefetch_ranges", None)
    if fetch is not None and volume.offset is not None and ranges:
        fetch([(volume.offset + at, n) for at, n in ranges])


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}{'' if n == 1 else 's'}"


def _crc32c(data: bytes, crc: int) -> int:
    """CRC32C as Linux's crc32c() takes and gives it: not inverted."""
    from dissect.util import crc32c

    return crc32c.crc32c(data, crc ^ 0xFFFFFFFF) ^ 0xFFFFFFFF


def _crc32_be(data: bytes, crc: int) -> int:
    """Linux's crc32_be(): the same polynomial as zlib's, each byte's high bit first."""
    start = int(f"{crc:032b}"[::-1], 2) ^ 0xFFFFFFFF
    return int(f"{zlib.crc32(data.translate(_BITS), start) ^ 0xFFFFFFFF:032b}"[::-1], 2)


class _Blocks:
    """The journal's blocks, read from the volume itself by the runs of the journal's inode."""

    def __init__(self, fh, runs, block_size: int, volume_blocks: int):
        self.fh, self.bs = fh, block_size
        self.starts, self.runs, at = [], Capped(MAX_RUNS), 0
        for start, count in runs:
            if start is None or start <= 0 or count <= 0 or start + count > volume_blocks:
                raise NoReplay(f"the journal's own list of blocks is damaged at its block {at}")
            if not self.runs.add((start, count)):
                raise NoReplay(f"the journal is in more than {MAX_RUNS} pieces")
            self.starts.append(at)
            at += count
        self.count = at
        self._held, self._data = 0, b""
        self._spans = sorted((start, start + count) for start, count in self.runs)

    def _run(self, number: int) -> tuple[int, int]:
        """(the volume's block of journal block `number`, how many follow it on the volume)."""
        if not 0 <= number < self.count:
            raise NoReplay(f"the log goes to block {number} of the journal, which has {self.count}")
        i = bisect_right(self.starts, number) - 1
        within = number - self.starts[i]
        start, count = self.runs.items[i]
        return start + within, count - within

    def place(self, number: int) -> int:
        return self._run(number)[0] * self.bs

    def read(self, number: int) -> bytes:
        at, bs = number - self._held, self.bs
        if not 0 <= at < len(self._data) // bs:
            block, follow = self._run(number)
            self.fh.seek(block * bs)
            data = self.fh.read(min(follow, max(1, READ_AHEAD // bs)) * bs)
            if len(data) < bs:
                raise NoReplay(f"block {number} of the journal is past the end of the image")
            self._held, self._data, at = number, data, 0
        return self._data[at * bs:(at + 1) * bs]

    def holds(self, block: int) -> bool:
        """Whether this block of the volume is one of the journal's."""
        i = bisect_right(self._spans, (block, 1 << 64)) - 1
        return i >= 0 and self._spans[i][0] <= block < self._spans[i][1]


class _Log(jbd2.Journal):
    """The journal superblock as Linux 6.8 checks it (journal_load_superblock, jbd2_journal_load), and its checksums."""

    def __init__(self, blocks: _Blocks):
        self.blocks = blocks
        sb = blocks.read(0)[:1024]
        try:
            super().__init__(io.BytesIO(sb), [])
        except ValueError as exc:
            raise NoReplay(str(exc)) from None
        two = struct.unpack_from(">I", sb, 4)[0] == jbd2.SB_V2
        self.compat, = struct.unpack_from(">I", sb, 0x24) if two else (0,)
        ro, = struct.unpack_from(">I", sb, 0x2C) if two else (0,)
        if self.block_size != blocks.bs:
            raise NoReplay(f"the journal's block size, {self.block_size}, is not the volume's")
        if self.incompat & ~KNOWN_INCOMPAT or ro:
            raise NoReplay(f"the journal has features not known here (incompat {self.incompat:#x}, ro_compat {ro:#x})")
        if self.maxlen > blocks.count:
            raise NoReplay(f"the journal says it has {self.maxlen} blocks and has {blocks.count}")
        self.last = self.maxlen
        if self.incompat & jbd2.INCOMPAT_FAST_COMMIT:
            fast = struct.unpack_from(">I", sb, 0x54)[0] or DEFAULT_FAST_BLOCKS
            if self.last - fast >= MIN_JOURNAL:
                self.last -= fast
        self.seed = 0
        if self.csum:
            if self.incompat & (jbd2.INCOMPAT_CSUM_V2 | jbd2.INCOMPAT_CSUM_V3) == 0x18 or self.compat & COMPAT_CHECKSUM:
                raise NoReplay("the journal says it has checksums of two kinds")
            if sb[0x50] != CRC32C:
                raise NoReplay(f"the journal's checksums are of a kind not known here ({sb[0x50]})")
            if _crc32c(sb[:0xFC] + bytes(4) + sb[0x100:], 0xFFFFFFFF) != struct.unpack_from(">I", sb, 0xFC)[0]:
                raise NoReplay("the journal superblock's checksum is wrong, so Linux would not mount the volume")
            self.seed = _crc32c(sb[0x30:0x40], 0xFFFFFFFF)

    def block(self, number: int) -> bytes:
        return self.blocks.read(number)

    def tail_good(self, raw: bytes) -> bool:
        """A descriptor or revoke block's checksum, in its last four bytes."""
        return not self.csum or _crc32c(raw[:-4] + bytes(4), self.seed) == struct.unpack(">I", raw[-4:])[0]

    def commit_good(self, raw: bytes) -> bool:
        """The commit block's, over all of it, or as if zeros followed its header: Linux takes that as whole too, as only
        the sector with the header may have been written."""
        if not self.csum:
            return True
        said, = struct.unpack_from(">I", raw, 16)
        return any(_crc32c(raw[:16] + bytes(4) + rest, self.seed) == said for rest in
                   (raw[20:], raw[20:COMMIT_HEADER].ljust(len(raw) - 20, b"\0")))

    def copy_good(self, checksum: int, sequence: int, raw: bytes) -> bool:
        """A logged block's checksum, which its tag has: 32 bits in v3, the low 16 of them in v2."""
        if not self.csum:
            return True
        found = _crc32c(raw, _crc32c(struct.pack(">I", sequence), self.seed))
        return checksum == (found if self.incompat & jbd2.INCOMPAT_CSUM_V3 else found & 0xFFFF)

    def tags(self, number: int, raw: bytes) -> list[tuple[int, int, int, int]]:
        """(volume block, journal block, flags, checksum) of each copy a descriptor block names."""
        end, at, position, out = len(raw) - (4 if self.csum else 0), 12, number, []
        while at + self.tag_size <= end:
            checksum = high = 0
            if self.incompat & jbd2.INCOMPAT_CSUM_V3:
                low, flags, high, checksum = struct.unpack_from(">IIII", raw, at)
                flags &= 0xFFFF         # Linux reads the tag's 16-bit field in either form
            else:
                low, checksum, flags = struct.unpack_from(">IHH", raw, at)
                if self.wide:
                    high, = struct.unpack_from(">I", raw, at + 8)
            position = self.after(position)
            out.append((low | (high << 32 if self.wide else 0), position, flags, checksum))
            at += self.tag_size + (0 if flags & jbd2.FLAG_SAME_UUID else 16)
            if flags & jbd2.FLAG_LAST_TAG:
                break
        return out


def _scan(log: _Log) -> tuple[list, int]:
    """([(sequence, [descriptor block], [revoke block])], the sequence number after the last), as jbd2's first pass: the
    transactions Linux would replay. NoReplay where it would refuse the mount."""
    first, ring = log.sequence, log.last - log.first
    if not log.first <= log.start < log.last:
        raise NoReplay(f"the log starts at block {log.start}, which is not in it")
    at, sequence, left = log.start, first, ring
    out, copies, end = [], 0, None
    descriptors, revokes, doubt = [], [], None
    before, crc = 0, 0xFFFFFFFF                                 # the last commit's time; journal_checksum's sum

    def refuse(what):
        return NoReplay(f"{what} in transaction {sequence} has a wrong checksum, so Linux would not mount the volume")
    while True:
        raw = log.block(at)
        magic, kind, number = struct.unpack_from(">III", raw)
        if magic != jbd2.MAGIC or number != sequence or kind not in (jbd2.DESCRIPTOR, jbd2.COMMIT, jbd2.REVOKE):
            break
        step = 1
        if kind == jbd2.COMMIT:
            when, = struct.unpack_from(">Q", raw, 0x30)
            if doubt:
                if when >= before:
                    raise refuse(doubt)
                break                                           # an earlier journal's: the log ended before it
            if end is not None and log.compat & COMPAT_CHECKSUM:
                sequence = (first + end) & 0xFFFFFFFF           # not the last: Linux refuses it, async commits or not
                raise refuse("the commit block")
            good = log.commit_good(raw)
            if log.compat & COMPAT_CHECKSUM:
                found, = struct.unpack_from(">I", raw, 16)
                good = (found, raw[12], raw[13]) == (crc, 1, 4) or (found, raw[12], raw[13]) == (0, 0, 0)
                crc = 0xFFFFFFFF
            if not good:
                if when < before:
                    break
                if not log.incompat & jbd2.INCOMPAT_ASYNC_COMMIT:
                    if not sequence:                            # Linux 6.8 keeps the number, and takes 0 for none
                        break
                    raise refuse("the commit block")
                if not sequence:                                # Linux 6.8 then goes past it, or not, by what follows
                    raise NoReplay("the commit block in transaction 0 has a wrong checksum, and Linux's treatment of "
                                   "that number is not followed here")
                end = len(out)                                  # not written whole: the replay ends before the last such
            before = when
            out.append((sequence, descriptors, revokes))
            descriptors, revokes, sequence = [], [], (sequence + 1) & 0xFFFFFFFF
        elif kind == jbd2.REVOKE:
            if not log.tail_good(raw):
                doubt = doubt or "a revoke block"
            revokes.append(at)
        else:
            if not log.tail_good(raw):
                doubt = doubt or "a descriptor block"
            tags = log.tags(at, raw)
            step += len(tags)
            copies += len(tags)
            if copies > MAX_LOGGED:
                raise NoReplay(f"the log holds more than {MAX_LOGGED} copies of blocks")
            if log.compat & COMPAT_CHECKSUM and step <= left:
                crc = _crc32_be(raw, crc)
                for _, position, _, _ in tags:
                    crc = _crc32_be(log.block(position), crc)
            descriptors.append(at)
        left -= step
        if left < 0 or (left == 0 and (descriptors or revokes)):
            raise NoReplay(f"transaction {sequence} goes round the whole log")
        at = log.after(at, step)
        if left == 0:
            break
    return out[:end], (first + len(out[:end])) & 0xFFFFFFFF


def _ext(volume) -> tuple[Overlay, Replay]:
    from . import extfast
    from .extdeleted import Layout

    fs, fh = volume.fs, volume.fh
    sb = fs.sb
    if not sb.s_feature_compat & 0x4:
        raise NoReplay("the volume has no journal", nothing=True)
    by_copy = getattr(fs, "cdexp_by_copy", False)            # whether the volume was unmounted is not known from it
    if not sb.s_feature_incompat & 0x4 and not by_copy:
        raise NoReplay("the volume was unmounted cleanly: its journal holds nothing to replay", nothing=True)
    if not sb.s_journal_inum:
        raise NoReplay("the journal is on another device")
    count = Layout(fs, []).block_count
    try:
        runs = fs.get_inode(sb.s_journal_inum).dataruns()
        blocks = _Blocks(fh, runs, fs.block_size, count)
    except NoReplay:
        raise
    except Exception as exc:
        if unanswered(exc) is not None:
            raise
        raise NoReplay(f"the journal's inode cannot be read: {exc}") from None
    log, replay = _Log(blocks), Replay()
    if not log.start:
        raise NoReplay("the journal is empty: nothing is to be replayed", nothing=True)
    transactions, following = _scan(log)
    replay.transactions, replay.first, replay.last = len(transactions), log.sequence, (following - 1) & 0xFFFFFFFF

    revoked = Table(MAX_BLOCKS)                                 # block -> the last transaction that revokes it
    for order, (sequence, _, revokes) in enumerate(transactions):
        for at in revokes:
            raw = log.block(at)
            if struct.unpack_from(">I", raw, 12)[0] > len(raw) - (4 if log.csum else 0):
                raise NoReplay(f"a revoke block of transaction {sequence} is damaged, so Linux would not mount the volume")
            for block in log._revoked(raw):
                if not revoked.put(block, order):
                    raise NoReplay(f"the log revokes more than {MAX_BLOCKS} blocks")
    copies = Table(MAX_BLOCKS)                                  # block -> its last copy's byte, plus 1 when escaped
    for order, (sequence, descriptors, _) in enumerate(transactions):
        for at in descriptors:
            for block, position, flags, checksum in log.tags(at, log.block(at)):
                if revoked.get(block, -1) >= order:
                    continue
                if not log.copy_good(checksum, sequence, log.block(position)):
                    raise NoReplay(f"the copy of block {block} in transaction {sequence} has a wrong checksum, so Linux "
                                   f"would not mount the volume")
                if block >= count or (block + 1) * fs.block_size > volume.size:
                    raise NoReplay(f"transaction {sequence} names block {block}, past the volume's end")
                if blocks.holds(block):
                    raise NoReplay(f"transaction {sequence} names block {block}, which is the journal's own")
                if not copies.put(block, blocks.place(position) | bool(flags & jbd2.FLAG_ESCAPE)):
                    raise NoReplay(f"the log holds more than {MAX_BLOCKS} blocks")
    tags = []
    if log.incompat & jbd2.INCOMPAT_FAST_COMMIT:
        tags, replay.fast_commits = extfast.scan(log, following, fs.sb.s_inode_size or 128)

    order = sorted(copies)
    _fetch(volume, [(block * fs.block_size, fs.block_size) for block in order])
    overlay = Overlay(fh, volume.size, fs.block_size, array("Q", order), array("Q", (copies[b] for b in order)))
    replay.blocks = len(order)
    for block in order:
        overlay.seek(block * fs.block_size)
        copy = overlay.read(fs.block_size)
        fh.seek(block * fs.block_size)
        replay.differs += fh.read(fs.block_size) != copy
    if not transactions and not replay.fast_commits:
        raise NoReplay("the log holds no whole transaction: nothing is to be replayed", nothing=True)
    if tags:
        whole = _again(volume, overlay)
        fast = extfast.Fast(whole, overlay, tags)
        edited = fast.run()
        replay.fast_blocks = sum(bytes(raw) != overlay.block(block) for block, (raw, _) in edited.held.items())
        replay.fast_undated, overlay = len(fast.undated), edited
    if not replay.differs and not replay.fast_blocks:
        raise NoReplay("all that Linux would replay is in place already", nothing=True)
    if by_copy:
        raise NoReplay("the volume's superblock is lost, and a view is made only from the volume's own")
    return overlay, replay


def _again(volume, fh):
    """The file system of `volume` opened over `fh`, the same with changes laid over it."""
    from .disk import Volume, detect_into

    view = Volume(volume.label, None, volume.size, "", fh)
    detect_into(view)
    if view.fs_type != volume.fs_type:
        raise NoReplay(f"the volume does not read as {volume.fs_type} once its journal is replayed")
    return view.fs


def _ext_orphans(fs, replay: Replay) -> None:
    """The orphan list as the replayed volume has it: from the superblock through the inodes' deletion times, or in the
    orphan file (feature orphan_file)."""
    fs.fh.seek(1024)
    raw = fs.fh.read(1024)
    compat, = struct.unpack_from("<I", raw, 0x5C)
    seen = Table(MAX_ORPHANS)

    def add(number) -> bool:
        if number in seen or not 0 < number <= fs.sb.s_inodes_count or not seen.put(number, True):
            replay.orphans_more = True
            return False
        return True
    number, = struct.unpack_from("<I", raw, 0xE8)
    try:
        while number and add(number):
            number = int(fs.get_inode(number).inode.i_dtime)
        if compat & 0x1000:
            file, = struct.unpack_from("<I", raw, 0x280)
            size = fs.block_size
            for start, count in fs.get_inode(file).dataruns() if file else ():
                for block in range(start or 0, (start or 0) + min(count, MAX_ORPHANS)):
                    fs.fh.seek(block * size)
                    for number, in struct.iter_unpack("<I", fs.fh.read(size)[:size - 8]):
                        if number and not add(number) and seen.full:
                            raise ValueError
    except Exception as exc:
        if unanswered(exc) is not None:
            raise
        replay.orphans_more = True
    replay.orphans = list(seen)


@answered()
def view_of(base):
    """The volume `base` with its journal replayed: a Volume labelled LABEL@replayed. NoReplay says why there is none."""
    from . import neverread, xfsreplay
    from .disk import Volume, detect_into

    if base.fs_type not in MADE_OF:
        raise NoReplay("a replayed view is made of ext3, ext4, XFS and Btrfs volumes only")
    look = neverread.Aside(base)
    try:
        if base.fs_type == "btrfs":
            return _btrfs(base, look)
        overlay, replay = look.during(lambda: (_ext if base.fs_type == "ext" else xfsreplay.replay)(base))
        replay.unread = look.gap.said() if look.gap else ""
        view = Volume(base.label + SUFFIX, None, base.size, "", overlay)
        detect_into(view)
        if view.fs_type != base.fs_type:
            raise NoReplay(f"the volume does not read as {base.fs_type} once its journal is replayed")
        if base.fs_type == "ext":
            _ext_orphans(view.fs, replay)
        else:
            xfsreplay.unlinked(view, replay)
    except NoReplay as exc:
        if look.gap:                    # as the journal reads with what is there instead, not as it was
            raise NoReplay(f"{exc}. But of what tells it, {look.gap.said()}") from None
        raise
    except Exception as exc:            # damage: a read error of the image, or what a reader made of it
        if unanswered(exc) is not None:
            raise
        raise NoReplay(f"its journal could not be read ({type(exc).__name__}: {str(exc)[:200]})"
                       + (f". Of it, {look.gap.said()}" if look.gap else "")) from None
    replay.at = base.offset
    view.replay = replay
    view.description = f"volume {base.label}, {replay.note}"
    return view


def _btrfs(base, look):
    """The view of a Btrfs volume: its blocks are those of the volume, and its trees have the log's items (btrfsreplay.py)."""
    from . import btrfsreplay
    from .disk import Volume, detect_into

    view, replay = Volume(base.label + SUFFIX, None, base.size, "", base.fh), btrfsreplay.BtrfsReplay()

    def made():
        detect_into(view)
        if view.fs_type != "btrfs" or view.fs is None:
            raise NoReplay("the volume does not read as Btrfs")
        btrfsreplay.replay(view.fs, replay)
    look.during(made)
    replay.unread = look.gap.said() if look.gap else ""
    replay.at = base.offset
    view.replay = replay
    view.description = f"volume {base.label}, {replay.note}"
    return view


def is_view(volume) -> bool:
    return getattr(volume, "replay", None) is not None


def offered(volume) -> tuple[Volume | None, str | None]:
    """(the view of a detected volume, or None; why there is none where Linux would replay something, or refuse to).
    (None, None) where nothing is to be replayed, or no view is made of this file system yet."""
    if volume.fs_type not in MADE_OF or is_view(volume) or not isinstance(getattr(volume, "label", None), str):
        return None, None
    try:
        return view_of(volume), None
    except NoReplay as exc:
        return None, None if exc.nothing else str(exc)


def said_with(volume, note: str) -> str:
    """notreplayed.py's note of a volume, and where to read it as Linux would show it."""
    view, why = offered(volume)
    if view is not None:
        return f"{note}. {view.label} is the volume with its journal replayed in memory (-v {view.label})"
    return f"{note}. There is no {volume.label}{SUFFIX} view of it: {why}" if why else note


def refuse_deleted(volume, what: str) -> None:
    """What reads deleted files reads the volume as it lies: in the view, a block of theirs may be the journal's."""
    if is_view(volume):
        label = volume.label.removesuffix(SUFFIX)
        raise SystemExit(f"{what} reads what is left of deleted files, from the volume as it lies: run it on volume "
                         f"{label}, not on {volume.label}")


def rests_on(volume, entry) -> str:
    """What an export's row says of a file read from the view: that it is, and which of the journal's blocks its inode
    and contents were read from. "" for any other volume."""
    if not is_view(volume):
        return ""
    from .files import node_runs

    said = volume.replay.short
    if volume.fs_type == "btrfs":
        return said
    number = entry["ref"]
    try:
        fs, size = volume.fs, entry["size"] or 0
        if volume.fs_type == "xfs":
            geo = Geometry(fs.sb)
            low = geo.agblklog + geo.inopblog
            inode = volume.fh.copies(geo.inode_byte(number >> low, number & (1 << low) - 1), geo.inode_size)
        else:
            group, index = divmod(number - 1, fs.sb.s_inodes_per_group)
            gd = fs._read_group_desc(group)
            at = ((getattr(gd, "bg_inode_table_hi", 0) << 32) | gd.bg_inode_table_lo) * fs.block_size
            inode = volume.fh.copies(at + index * fs.sb.s_inode_size, fs.sb.s_inode_size)
        contents, reached = [], 0
        for start, count in node_runs(fs.get_inode(number)):
            length = min(count * fs.block_size, size - reached)
            if length <= 0:
                break
            if start is not None:
                contents += volume.fh.copies(start * fs.block_size, length)
            reached += count * fs.block_size
    except Exception as exc:            # what it rests on is not known then: the view is said all the same
        if unanswered(exc) is not None:
            raise
        return said

    def places(copies):
        shown = ", ".join(str(at) for _, at in copies[:MAX_SAID])
        return shown + (f" and {len(copies) - MAX_SAID} more" if len(copies) > MAX_SAID else "")
    parts = [f"its inode from the journal's copy at volume byte {places(inode)}"] if inode else []
    if contents:
        parts.append(f"{_count(len(contents), 'block')} of its contents from the journal's copies at volume bytes "
                     f"{places(contents)}")
    return f"{said} ({'; '.join(parts) or 'its inode and contents are those in place'})"
