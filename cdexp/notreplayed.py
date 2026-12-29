"""What a journal holds that is not in place on the volume: XFS and ext3/ext4, and Btrfs by btrfslog.py (volinfo, and the
index's problems).

A volume cut off while mounted (its plug pulled, or imaged while running) has changes in its journal that were not
written in place. Linux writes them when it next mounts the volume; cdexp writes nothing and reads the volume as it
lies (LABEL@replayed, replayed.py, is the volume with them), so files can be missing, there still, or older than Linux would show them. Measured on 339 such volumes against
Linux 6.8 after its replay (tests/linuxvm, 2026-12-23): of 100 XFS volumes 99 read otherwise, on 65 of them 9 in 10
entries were missing; of 239 of ext4, 80. On the same ext4 volumes imaged through the running Linux's own block device
(as dd does) its last metadata was in place and contents were not: with data=journal, 59 files on 9 of 60 volumes had
the right size and times and older contents.

How much is told by walking what Linux would replay, and only that (from the log's tail to its head), and comparing
the last copy of each block with the volume:

- XFS: the committed transactions of the records from the newest record's tail on. A block or inode of a v5 volume
  bears the LSN it was last written with, and Linux passes by a copy that is not newer; other blocks, and v4's, are
  compared by their logged bytes. A buffer cancelled later is not replayed, nor the inodes in it. Not counted: blocks
  of inodes (each inode has its own item; an unlinked list alone is not said), quota items, and intents (what Linux
  still does after the replay).
- ext: the transactions from the journal superblock's start on, each with the next sequence number and a commit
  block; a block revoked by a later transaction is not replayed. Then the fast commits, counted (their checksums
  verified, as Linux does) and not compared. Checksums of the other journal blocks are not verified.

Nothing is written, and what is damaged is said.
"""

from __future__ import annotations

import hashlib
import struct

from . import btrfslog, neverread
from .bounded import Table
from .unread import answered, unanswered

MAX_BLOCKS = 1 << 18              # blocks and inodes compared, at most (each kept as two numbers)
MAX_CHUNKS = 1 << 18              # 128-byte pieces compared by their contents (32 MiB of log)
HEAD_BACK = 4096                  # 512-byte blocks around the log's head searched for its newest record (2 MiB: XFS
                                  # writes at most 8 records of 256 KiB at once, so no older gap is further)
MAX_FAST_BLOCKS = 1 << 16         # of the fast commit area (256 by default)
MAX_TORN = 64                     # records written in part passed by at the head
FC_TAG_INODE, FC_TAG_PAD, FC_TAG_TAIL, FC_TAG_HEAD = 6, 7, 8, 9

# where a v5 block has its LSN and the file system's UUID, by its magic (xfs_buf_item_recover.c)
LSN_AT = {**dict.fromkeys((b"AB3B", b"AB3C", b"IAB3", b"FIB3", b"RMB3", b"R3FC"), (24, 32)), b"BMA3": (32, 40),
          b"XAGF": (208, 64), b"XAFL": (16 + 8, 8), b"XAGI": (320, 296), b"XSLM": (48, 16), b"XFSB": (240, 32),
          **dict.fromkeys((b"XDB3", b"XDD3", b"XDF3"), (16, 24))}
DA_MAGICS = (0x3DF1, 0x3DFF, 0x3EBE, 0x3BEE)     # directory and attribute B+tree blocks: the magic is at byte 8
INODE_CORE_V2 = "HHBBHIIIHH6sHiIiIiIqQIIHBBIHHI"
ONLINK, PAD, FLUSHITER = 4, 10, 11               # fields of it Linux converts or passes by


class Pending:
    """What is not in place. `state`: "clean" (nothing to replay), "pending", or "unknown" (`why`)."""

    def __init__(self, state: str = "clean", why: str | None = None):
        self.state, self.why = state, why
        self.transactions = 0
        self.blocks = 0                 # not in place
        self.inodes = 0                 # XFS: not in place
        self.contents = 0               # ext: blocks not in place that are not known metadata: files' contents
        self.fast_commits = 0
        self.fast_inodes = 0
        self.changed = 0                # Btrfs: of `inodes`, those the volume has too
        self.added, self.removed = [], []       # Btrfs: names, the first of them, and how many there are
        self.names_added = self.names_removed = 0
        self.at_least = False
        self.damaged: list[str] = []
        self.unread = ""                # what of the bytes this was told from nobody read (neverread.Gap.said)
        self.seemed_clean = False       # "unknown" for that alone: what is there reads as a clean journal
        self.places: list = []          # (byte, length) of each block and inode not in place

    @property
    def differs(self) -> bool:
        return bool(self.blocks or self.inodes or self.fast_commits or self.at_least or self.damaged)


def read(volume) -> Pending | None:
    """None for a file system without a journal read here, or a volume made without one."""
    kind = getattr(volume, "fs_type", None)
    reader = {"xfs": _xfs, "ext": _ext}.get(kind)
    if reader is None and kind != "btrfs":
        return None
    look = neverread.Aside(volume)
    found = look.during(lambda: _read(volume, kind, reader))
    if look.gap:
        found.unread = look.gap.said()
        if found.state == "clean" or found.state == "pending" and not found.differs:
            # lost sectors read as zeros, and a journal ends at the first block that is not one of its own
            found.seemed_clean = found.state == "clean"
            found.state, found.why = "unknown", f"of what tells it, {found.unread}"
    return found


def _read(volume, kind: str, reader) -> Pending:
    try:
        with answered():                # also where a reader inside took the failed read for damage
            return btrfslog.pending(volume) if kind == "btrfs" else reader(volume.fs)
    except Exception as exc:            # a damaged journal: that is the answer, never the end of the caller's work
        if unanswered(exc) is not None:     # the source is gone: nothing is known of the journal, and an index must
            raise                           # not keep that as what the volume holds
        return Pending("unknown", f"it could not be read ({type(exc).__name__}: {str(exc)[:200]})")


def describe(volume, found: Pending | None) -> tuple[str | None, bool]:
    """(a note, whether it is a problem of the listing): None where there is nothing to say."""
    if found is None or found.state == "clean":
        return None, False
    if volume.fs_type == "btrfs" and found.state != "unknown":
        return btrfslog.describe(found) + _unread(found), True
    journal = {"xfs": "log", "ext": "journal", "btrfs": "log tree"}[volume.fs_type]
    start = {"xfs": "the log was not replayed: ", "ext": "the journal needs recovery: ",
             "btrfs": "the log tree was not replayed: "}[volume.fs_type]
    if found.seemed_clean:
        return (f"whether the {journal} holds what is not in place on the volume is not known: it reads as clean, but "
                f"{found.why}. If it does, files can be missing, or older than Linux would show them"), True
    if found.state == "unknown":
        if found.why == EXTERNAL:
            start = f"the {journal} is on another device: "
            return start + ("whether it holds changes not yet in place on this volume is not known from here. If it "
                            "does, files can be missing, or older than Linux would show them"), True
        return (f"{start}the volume was not unmounted cleanly (or was in use when imaged), and how much of its "
                f"{journal} is not in place is not known: {found.why}. Files can be missing, or older than Linux "
                f"would show them" + ("" if found.unread in found.why else _unread(found))), True
    unclean = "the volume was not unmounted cleanly (or was in use when imaged)"
    if not found.differs:
        return f"{start}{unclean}, but all that Linux would replay ({_count(found.transactions, 'transaction')}) " \
               "is in place already: the files read as Linux would show them", False
    parts = []
    if volume.fs_type == "xfs":
        parts.append(f"{_count(found.blocks, 'block')} and {_count(found.inodes, 'inode')}")
    else:
        parts.append(_count(found.blocks, "block"))
    text = (f"{start}{unclean}. {_count(found.transactions, 'transaction')} in it would be replayed by Linux at its "
            f"next mount, {'at least ' if found.at_least else ''}{parts[0]} of them not in place on the volume")
    if found.fast_commits:
        text += (f"; and {_count(found.fast_commits, 'fast commit')} with {_count(found.fast_inodes, 'inode')}, not "
                 "compared")
    text += (". cdexp reads the volume as it lies: files can be missing here, or still listed though deleted or "
             "renamed since, or have an older size, times or contents than Linux would show after its replay")
    if found.contents:
        text += (f". {found.contents} of the blocks {'is' if found.contents == 1 else 'are'} not known metadata and "
                 "can be files' contents (data=journal): a file whose size and times are right can have older "
                 "contents")
    if found.damaged:
        text += ". The figures can be too low: " + "; ".join(found.damaged[:4])
    text += _unread(found)
    return text + f". `{'xfs-log' if volume.fs_type == 'xfs' else 'ext-journal'}` lists what the {journal} holds", True


def _unread(found: Pending) -> str:
    return f". This can be wrong: of what tells it, {found.unread}" if found.unread else ""


def verdict(found: Pending | None) -> bool | None:
    """Whether the journal holds changes that are not in place, for a program: None where that is not known. False for a
    clean one, one whose changes are all in place, and a volume without a journal."""
    if found is None or found.state == "clean":
        return False
    return None if found.state == "unknown" else found.differs


def for_index(volume) -> tuple[str | None, bool | None]:
    """(the note an index keeps of a volume's journal, among its problems, or None; verdict()). Of a replayed view
    (replayed.py): what it is, and whether anything of the journal was left out of it."""
    from . import replayed

    if replayed.is_view(volume):
        return volume.replay.note, volume.replay.left_out > 0 or (None if volume.replay.unread else False)
    found = read(volume)
    note, problem = describe(volume, found)
    return replayed.said_with(volume, note) if problem else None, verdict(found)


EXTERNAL = "external"


def _count(n: int, noun: str, several: str | None = None) -> str:
    return f"{n} {noun if n == 1 else several or noun + 's'}"


# -- XFS -------------------------------------------------------------------------------------------------------------

def _xfs(fs) -> Pending:
    from . import xfsdeleted as X, xfslog as L

    sb, geo = fs.sb, X.Geometry(fs.sb)
    if not sb.sb_logstart:
        return Pending("unknown", EXTERNAL)
    notes: list = []
    at, size = geo.fsb_to_byte(sb.sb_logstart), sb.sb_logblocks * sb.sb_blocksize

    def read_log(offset, length):
        fs.fh.seek(at + offset)
        return fs.fh.read(length)

    log = L.Log(read_log, size, bytes(sb.sb_uuid), notes)
    newest, goes_on = _newest(log)
    if newest is None:
        return Pending("unknown", "no whole record of this file system in its log")
    if L.unmounted(log, newest):
        # an unmount record is the end of a log only where nothing newer was begun after it
        return Pending("unknown", "its newest records are damaged") if goes_on else Pending()
    found = Pending("pending")
    if goes_on:
        found.damaged.append("the log goes on after its newest whole record, with what was written in part or is "
                             "damaged")
    tail, behind = newest.tail & 0xFFFFFFFF, newest.lsn - newest.tail
    if newest.tail > newest.lsn or tail >= log.blocks or behind >> 32 > 1:
        return Pending("unknown", f"its newest record gives a tail ({L.lsn_text(newest.tail >> 32, tail)}) that "
                                  "cannot be")
    span = (newest.block + newest.xheads + newest.nblocks - tail) % log.blocks or log.blocks
    recs = {r.lsn: r for start, count in _ring(tail, span, log.blocks) for r in log.records(start, count)
            if newest.tail <= r.lsn <= newest.lsn}
    state = _XfsState(fs, geo, found)
    for event in L.events(log, list(recs.values()), notes):
        trans = event[1]
        if event[0] == "item" and trans.header is not None:
            state.item(trans, event[2])
        elif event[0] == "end":
            state.end(trans)
    bad = sum(r.state in ("checksum wrong", "partly overwritten", "cut short") for r in recs.values())
    if bad:
        found.damaged.append(f"{bad} of the {len(recs)} records to replay {'is' if bad == 1 else 'are'} damaged or cut "
                             "short, where Linux would stop or refuse")
    found.damaged += notes[:3]
    state.compare()
    return found


def _ring(start: int, count: int, blocks: int) -> list[tuple[int, int]]:
    """(start, count) of a stretch of the ring, in one piece or, where it goes round its end, two."""
    count = min(count, blocks)
    start %= blocks
    first = min(count, blocks - start)
    return [(start, first)] + ([(0, count - first)] if count > first else [])


def _newest(log):
    """(the log's newest whole record or None, whether the log goes on after it). The first word of every block is the
    cycle it was written in (a header's is its second), so the place where it steps down is found by halving, as Linux
    does, and only what lies around it is read: a log can be 2 GiB, on a disk far away. The whole log is read where
    that finds no record."""
    def cycle(block):
        head = log.blocks_at(block, 1)
        first, second = struct.unpack_from(">II", head) if len(head) >= 8 else (0, 0)
        return second if first == 0xFEEDBABE else first

    low, high = 0, log.blocks - 1
    if log.blocks < 2:
        return None, False
    first = cycle(low)
    if cycle(high) != first:
        while high - low > 1:
            middle = (low + high) // 2
            if cycle(middle) == first:
                low = middle
            else:
                high = middle
        head = high
    else:
        head = 0                        # the ring full to its end: the newest record is the last
    near = _ring(head - HEAD_BACK, 2 * HEAD_BACK, log.blocks)
    for stretches in (near, [(0, log.blocks)]):
        # few kept: a log of nothing but headers has four million
        recs: list = []
        for start, count in stretches:
            for rec in log.records(start, count):
                recs.append(rec)
                if len(recs) >= 4 * MAX_TORN:
                    recs = sorted(recs, key=lambda r: -r.lsn)[:MAX_TORN]
        for n, rec in enumerate(sorted(recs, key=lambda r: -r.lsn)[:MAX_TORN]):
            log.load(rec)
            if rec.state in ("checksum good", "no checksum"):       # one written in part is not there to Linux either
                end = (rec.block + rec.xheads + rec.nblocks) % log.blocks
                return rec, n > 0 or cycle(end) == rec.cycle + (end <= rec.block)
    return None, False


class _XfsState:
    """The last copy of each block and inode the log would replay."""

    def __init__(self, fs, geo, found: Pending):
        self.fs, self.geo, self.found = fs, geo, found
        self.open: dict = {}            # a transaction's items until its commit is read, by its ordinal
        self.held = 0
        self.buffers = Table(MAX_BLOCKS)    # (byte, length) -> LSN of the last transaction with it
        self.chunks: dict = {}          # (byte, length) -> {offset: digest of its last 128 bytes}
        self.kept_chunks = 0
        self.inodes = Table(MAX_BLOCKS)     # inode -> (LSN, cluster's block, core fields (v4) or None, fork's digest)
        self.clusters: dict = {}        # an inode cluster's first 512-byte block -> its inodes

    def item(self, trans, regions) -> None:
        from . import xfslog as L

        order = L.byte_order(trans)
        kind = L.item_type(regions, order)
        if kind == L.LI_BUF:
            buf = L.buffer_item(regions, order)
            if buf is None or not self._inside(buf["daddr"] * 512, buf["length"]):
                return
            at = buf["daddr"] * 512, buf["length"]
            if buf["cancelled"]:
                what = "cancel", at, None
            elif buf["type"] == 8 or not buf["chunks"]:
                return                                      # an inode cluster: its inodes have their own items
            else:
                what = "buffer", at, {o: _digest(c) for o, c in buf["chunks"].items()}
        elif kind == L.LI_INODE and len(regions) > 1 and len(regions[0]) >= 56:
            fields, = struct.unpack_from(order + "I", regions[0], 4)
            ino, = struct.unpack_from(order + "Q", regions[0], 16)
            cluster, = struct.unpack_from(order + "q", regions[0], 40)
            core = regions[1]
            if not self.geo.inode_valid(ino) or len(core) < 96:
                return
            fork = regions[2] if len(regions) > 2 and fields & (L.ILOG_DDATA | L.ILOG_DEXT) else b""
            what = "inode", ino, (cluster, None if self.geo.v5 else struct.unpack_from(order + INODE_CORE_V2, core),
                                  (len(fork), _digest(fork)))
        else:
            return
        if self.held >= MAX_BLOCKS:
            self.found.at_least = True
            return
        self.held += 1
        self.open.setdefault(trans.ordinal, []).append(what)

    def end(self, trans) -> None:
        items = self.open.pop(trans.ordinal, [])
        self.held -= len(items)
        if not trans.committed or trans.header is None:
            return                                          # Linux passes it by too
        self.found.transactions += 1
        for what, key, value in items:
            if what == "cancel":                            # copies before this one are not replayed
                self.buffers.pop(key, None)
                self.kept_chunks -= len(self.chunks.pop(key, ()))
                for ino in self.clusters.pop(key[0] // 512, ()):
                    self.inodes.pop(ino, None)
            elif what == "buffer":
                if not self.buffers.put(key, trans.lsn, len(self.inodes)):
                    self.found.at_least = True
                    continue
                mine = self.chunks.setdefault(key, {})
                before = len(mine)
                if self.kept_chunks + len(value) <= MAX_CHUNKS:
                    mine.update(value)
                    self.kept_chunks += len(mine) - before
                else:
                    self.found.at_least = True
            elif not self.inodes.put(key, (trans.lsn, *value), len(self.buffers)):
                self.found.at_least = True
            else:
                self.clusters.setdefault(value[0], set()).add(key)

    def _inside(self, at: int, length: int) -> bool:
        return at >= 0 and 0 < length and at + length <= self.geo.dblocks * self.geo.block_size

    def _read(self, at: int, length: int) -> bytes:
        self.fs.fh.seek(at)
        return self.fs.fh.read(length)

    def compare(self) -> None:
        for (at, length), lsn in sorted(self.buffers.items()):
            raw = self._read(at, min(length, 64 << 10))
            there = self._lsn(raw)
            if there is not None:
                older = there < lsn
            else:
                older = any(offset + 128 <= len(raw) and _digest(raw[offset:offset + 128]) != digest
                            for offset, digest in self.chunks.get((at, length), {}).items())
            if older:
                self.found.blocks += 1
                self.found.places.append((at, length))
        geo = self.geo
        for ino, (lsn, _cluster, core, (length, digest)) in sorted(self.inodes.items()):
            low = geo.agblklog + geo.inopblog
            at = geo.inode_byte(ino >> low, ino & ((1 << low) - 1))
            raw = self._read(at, geo.inode_size)
            if len(raw) < geo.inode_size or raw[:2] != b"IN":
                older = True
            elif core is None:
                older = struct.unpack_from(">Q", raw, 112)[0] < lsn
            else:
                now = struct.unpack_from(">" + INODE_CORE_V2, raw)
                # a higher flush count: written in place since, and Linux passes the copy by
                older = now[FLUSHITER] <= core[FLUSHITER] and (
                    any(a != b for n, (a, b) in enumerate(zip(now, core)) if n not in (ONLINK, PAD, FLUSHITER))
                    or _digest(raw[100:100 + length]) != digest)
            if older:
                self.found.inodes += 1
                self.found.places.append((at, geo.inode_size))

    def _lsn(self, raw: bytes) -> int | None:
        """The LSN a v5 block of this file system was last written with; None where it bears none."""
        if not self.geo.v5 or len(raw) < 512:
            return None
        place = LSN_AT.get(raw[:4])
        if place is None and struct.unpack_from(">H", raw, 8)[0] in DA_MAGICS:
            place = (24, 32)
        if place is None or raw[place[1]:place[1] + 16] not in (bytes(self.fs.sb.sb_uuid), self._meta_uuid()):
            return None
        lsn, = struct.unpack_from(">Q", raw, place[0])
        return lsn if lsn != 0xFFFFFFFFFFFFFFFF else None

    def _meta_uuid(self) -> bytes:
        """The UUID its blocks bear where the volume's was changed later (xfs_admin -U)."""
        return bytes(getattr(self.fs.sb, "sb_meta_uuid", None) or self.fs.sb.sb_uuid)


def _digest(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=8).digest()


# -- ext3 and ext4 --------------------------------------------------------------------------------------------------

def _ext(fs) -> Pending | None:
    from . import extdeleted, jbd2

    sb = fs.sb
    if not sb.s_feature_compat & 0x4:
        return None
    by_copy = getattr(fs, "cdexp_by_copy", False)            # of the superblock, in which Linux does not keep this flag current
    if not sb.s_feature_incompat & 0x4 and not by_copy:     # needs_recovery
        return Pending()
    if not sb.s_journal_inum:
        return Pending("unknown", "its journal is on another device")
    notes: list = []
    journal = jbd2.Journal.open(fs, notes)
    if journal is None:
        return Pending("unknown", "; ".join(notes))
    if by_copy and not journal.start:
        return Pending()                                    # the journal says itself that it holds nothing to replay
    found = Pending("pending")
    last, following = Table(MAX_BLOCKS), journal.sequence   # file system block -> the journal's copy (block, flags)
    if journal.start:
        if not journal.first <= journal.start < journal.last:
            return Pending("unknown", f"its start, block {journal.start}, is not in it")
        revoked = Table(MAX_BLOCKS)
        order: dict = {}
        for number, (tags, revokes) in enumerate(_replayed(journal, found)):
            found.transactions += 1
            for tag in tags:
                if last.put(tag.fs_block, tag):
                    order[tag.fs_block] = number
            for block in revokes:
                revoked.put(block, number)
        found.at_least |= last.full or revoked.full
        for block, number in revoked.items():               # not replayed from it or a transaction before it
            if order.get(block, number + 1) <= number:
                del last[block]
        following = (journal.sequence + found.transactions) & 0xFFFFFFFF
        _fast_commits(fs, journal, following, found)
    layout = extdeleted.Layout(fs, [])
    bs = journal.block_size
    for block, tag in sorted(last.items()):
        if block >= layout.block_count:
            found.damaged.append(f"a transaction names block {block}, past the volume's end")
            continue
        copy = journal.logged(tag)
        fs.fh.seek(block * bs)
        if fs.fh.read(bs) == copy:
            continue
        found.blocks += 1
        found.places.append((block * bs, bs))
        found.contents += _maybe_contents(layout, block, copy)
    found.damaged += notes[:3]
    return found


def _replayed(journal, found: Pending):
    """([tags], [revoked blocks]) of each transaction Linux would replay, walked as it does: from the log's start,
    each block's header with the sequence number expected, until one is not; one with no commit block is not there."""
    from . import jbd2

    at, sequence, left = journal.start, journal.sequence, journal.last - journal.first
    tags: list = []
    revokes: list = []
    kept = 0
    while left > 0:
        raw = journal.block(at)
        if len(raw) < 12:
            found.damaged.append(f"journal block {at} is not there to read")
            return
        magic, kind, seq = struct.unpack_from(">III", raw)
        if magic != jbd2.MAGIC or seq != sequence:
            return
        step = 1
        if kind == jbd2.DESCRIPTOR:
            mine = journal._tags(at, raw)
            step += len(mine)
            if kept + len(mine) > jbd2.MAX_TAGS:
                found.at_least = True
                return
            kept += len(mine)
            tags += [t for t in mine if not t.flags & jbd2.FLAG_DELETED]
        elif kind == jbd2.REVOKE:
            mine = journal._revoked(raw)
            if kept + len(mine) > jbd2.MAX_TAGS:
                found.at_least = True
                return
            kept += len(mine)
            revokes += mine
        elif kind == jbd2.COMMIT:
            yield tags, revokes
            tags, revokes, sequence = [], [], (sequence + 1) & 0xFFFFFFFF
        else:
            return
        at, left = journal.after(at, step), left - step


def _maybe_contents(layout, block: int, copy: bytes) -> bool:
    """Whether a logged block is none of the metadata cdexp knows: then it can be a file's contents (data=journal), a
    long symbolic link's target, or a block map."""
    from . import extdeleted

    if layout.classify(block)[0] or extdeleted.extent_header(copy) is not None \
            or copy[:4] == struct.pack("<I", extdeleted.XATTR_MAGIC):
        return False
    if extdeleted.dir_entries(copy, layout.inodes_count, layout.filetype) is not None:
        return False                                        # a directory's block, its index's too (one empty entry)
    return True


def _fast_commits(fs, journal, sequence: int, found: Pending) -> None:
    """The fast commits after the last whole transaction (fs/ext4/fast_commit.h): tags of (type, length), each commit
    ended by a tail with its CRC32C, valid for the transaction the journal would write next."""
    from dissect.util import crc32c

    if journal.last >= journal.maxlen:
        return
    inodes: set = set()
    mine: set = set()                                       # of the commit being read
    crc = 0
    for number in range(journal.last + 1, min(journal.maxlen, journal.last + MAX_FAST_BLOCKS)):
        raw, at = journal.block(number), 0
        while at + 4 <= len(raw):
            tag, length = struct.unpack_from("<HH", raw, at)
            body = raw[at + 4:at + 4 + length]
            if tag == FC_TAG_TAIL and len(body) >= 8:
                tid, want = struct.unpack_from("<II", body)
                if tid != sequence or _raw_crc(crc32c, raw[at:at + 8], crc) != want:
                    break                                   # one not written whole, or an earlier transaction's
                found.fast_commits += 1
                inodes |= mine
                mine, crc, at = set(), 0, len(raw)          # nothing follows a tail in its block
                continue
            if not 1 <= tag <= FC_TAG_HEAD or tag == FC_TAG_TAIL or len(body) < length or \
                    tag == FC_TAG_HEAD and (length < 8 or struct.unpack_from("<I", body, 4)[0] != sequence):
                break
            if tag == FC_TAG_INODE and length >= 4:
                mine.add(struct.unpack_from("<I", body)[0])
            crc = _raw_crc(crc32c, raw[at:at + 4 + length], crc)
            at += 4 + length
        else:
            continue                                        # the block read to its end: the next
        break
    found.fast_inodes = len(inodes)


def _raw_crc(crc32c, data: bytes, crc: int) -> int:
    """CRC32C as ext4 takes it here: from `crc`, not inverted before or after."""
    return crc32c.crc32c(data, crc ^ 0xFFFFFFFF) ^ 0xFFFFFFFF
