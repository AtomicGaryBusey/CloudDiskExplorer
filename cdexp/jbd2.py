"""The ext3/ext4 journal (jbd2): which file-system blocks each transaction logged, and the journal's copy of each,
for `ext-journal` and `ext-deleted` (cdexp/extdeleted.py has the inode and directory decoders).

dissect.extfs opens the journal (`ExtFS.journal`, a JDB2 over the journal inode's data) and checks its magic; the
blocks are read here. Its walker follows descriptor tags without a bound and skips revoke blocks, so the descriptor
tags, revoke records and commit blocks are parsed here, every one bounded by the block it is in.

The journal is a ring. Every block of it is read for a jbd2 header (data blocks that would start with the magic are
logged "escaped", so a header is never confused with data), and the blocks are grouped by sequence number. A
transaction is "intact" when its commit block was found and no block of another transaction lies between its
descriptor and its commit: then the blocks its tags point to are the ones it logged. Otherwise a later
transaction may have overwritten some of them, and their copies are reported but not used to recover files.

A logged block is the block's content as that transaction left it. For a transaction already checkpointed (older
than the log's start) the copy is older than the volume; for one still in the log (the volume was not unmounted
cleanly), it is newer, and Linux would write it on the next mount. Checksums (journal csum v2/v3) are not verified.

Read from the evidence; nothing here writes.
"""

from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass, field

MAGIC = 0xC03B3998
DESCRIPTOR, COMMIT, SB_V1, SB_V2, REVOKE = 1, 2, 3, 4, 5
INCOMPAT_REVOKE, INCOMPAT_64BIT, INCOMPAT_ASYNC_COMMIT, INCOMPAT_CSUM_V2, INCOMPAT_CSUM_V3, INCOMPAT_FAST_COMMIT = \
    0x1, 0x2, 0x4, 0x8, 0x10, 0x20
FLAG_ESCAPE, FLAG_SAME_UUID, FLAG_DELETED, FLAG_LAST_TAG = 1, 2, 4, 8
MAX_JOURNAL_BLOCKS = 1 << 20      # journal blocks read for headers (4 GiB at 4 KiB)
MAX_TRANSACTIONS = 1 << 16
MAX_TAGS = 1 << 18                # logged blocks over all transactions
MAX_REVOKED = 1 << 18
READ_CHUNK = 1 << 20


@dataclass
class Tag:
    fs_block: int
    journal_block: int
    flags: int
    descriptor: int = 0
    overwritten: bool = False


@dataclass
class Transaction:
    sequence: int
    order: int                                   # the sequence relative to the log's start (negative: older)
    descriptors: list = field(default_factory=list)
    tags: list = field(default_factory=list)
    revoked: list = field(default_factory=list)
    revoke_blocks: list = field(default_factory=list)
    commit_block: int | None = None
    commit_ns: int | None = None
    intact: bool = False
    pending: bool = False                        # still in the log: replayed on the next mount


class Journal:
    """A jbd2 journal read from a stream of its blocks (the journal inode's data)."""

    def __init__(self, fh, notes: list | None = None, superblock_at: int = 0):
        """`fh`: the journal's blocks, block 0 first. `superblock_at`: the byte where the jbd2 superblock is: 0 in a
        journal inode; on an external journal device the block after its ext superblock, its block numbers counting
        from the device's start (s_first and s_maxlen are the device's)."""
        self.fh = fh
        self.notes = notes if notes is not None else []
        fh.seek(superblock_at)
        sb = fh.read(1024)
        if len(sb) < 0x60:
            raise ValueError("the journal superblock is cut short")
        magic, kind, _ = struct.unpack_from(">III", sb, 0)
        if magic != MAGIC or kind not in (SB_V1, SB_V2):
            raise ValueError("no jbd2 superblock at the journal's start")
        (self.block_size, self.maxlen, self.first, self.sequence, self.start) = struct.unpack_from(">IIIII", sb, 0xC)
        self.incompat = struct.unpack_from(">I", sb, 0x28)[0] if kind == SB_V2 else 0
        fast = struct.unpack_from(">I", sb, 0x54)[0] if self.incompat & INCOMPAT_FAST_COMMIT else 0
        if not 1024 <= self.block_size <= 65536 or self.block_size & (self.block_size - 1):
            raise ValueError(f"journal block size {self.block_size} is not a power of two from 1024 to 65536")
        if not 1 <= self.first < self.maxlen:
            raise ValueError(f"journal first block {self.first} and length {self.maxlen} do not fit together")
        self.last = self.maxlen - fast if 0 < fast < self.maxlen - self.first else self.maxlen
        if self.last - self.first > MAX_JOURNAL_BLOCKS:
            self.notes.append(f"the journal has {self.last - self.first} blocks: the first {MAX_JOURNAL_BLOCKS} are "
                              f"read")
            self.last = self.first + MAX_JOURNAL_BLOCKS
        self.csum = bool(self.incompat & (INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3))
        self.wide = bool(self.incompat & INCOMPAT_64BIT)
        if self.incompat & INCOMPAT_CSUM_V3:
            self.tag_size = 16
        else:
            self.tag_size = 8 + (2 if self.incompat & INCOMPAT_CSUM_V2 else 0) + (4 if self.wide else 0)

    @classmethod
    def open(cls, fs, notes: list):
        """The volume's journal, or None (with a note) when it has none, it is on another device, or it is not
        readable."""
        try:
            journal = fs.journal
        except Exception as exc:
            notes.append(f"no journal read: {exc}")
            return None
        try:
            return cls(journal.fh, notes)
        except (ValueError, OSError, EOFError) as exc:
            notes.append(f"no journal read: {exc}")
            return None

    def block(self, number: int) -> bytes:
        self.fh.seek(number * self.block_size)
        return self.fh.read(self.block_size)

    def after(self, number: int, count: int = 1) -> int:
        """The journal block `count` blocks after `number`, wrapping round the ring."""
        ring = self.last - self.first
        return self.first + (number - self.first + count) % ring

    def logged(self, tag: Tag) -> bytes:
        """The journal's copy of a logged block, with the magic an escaped block had put back."""
        data = self.block(tag.journal_block)
        if tag.flags & FLAG_ESCAPE and len(data) >= 4:
            data = struct.pack(">I", MAGIC) + data[4:]
        return data

    # -- the walk ------------------------------------------------------------------------------------------------

    def _headers(self, log=None):
        """{journal block: (type, sequence, commit time)}. No block's bytes are kept: a journal whose every block is
        a header would otherwise be held in memory whole; descriptors and revokes are read again when parsed."""
        found = {}
        bs = self.block_size
        per = max(1, READ_CHUNK // bs)
        for start in range(self.first, self.last, per):
            n = min(per, self.last - start)
            self.fh.seek(start * bs)
            data = self.fh.read(n * bs)
            if log and (start - self.first) % (per * 64) == 0 and start > self.first:
                log(f"{start - self.first} of {self.last - self.first} journal blocks read")
            for i in range(len(data) // bs):
                magic, kind, seq = struct.unpack_from(">III", data, i * bs)
                if magic != MAGIC or kind not in (DESCRIPTOR, COMMIT, REVOKE):
                    continue
                ns = None
                if kind == COMMIT:
                    seconds, nanos = struct.unpack_from(">QI", data, i * bs + 0x30)
                    ns = seconds * 1_000_000_000 + min(nanos, 999_999_999) if seconds else None
                found[start + i] = (kind, seq, ns)
            if len(data) < n * bs:
                self.notes.append(f"the journal ends at block {start + len(data) // bs}, before its stated length")
                break
        return found

    def _tags(self, number: int, block: bytes) -> list[Tag]:
        end = len(block) - (4 if self.csum else 0)
        at, out, position = 12, [], number
        while at + self.tag_size <= end and len(out) < len(block):
            if self.incompat & INCOMPAT_CSUM_V3:
                low, flags, high, _ = struct.unpack_from(">IIII", block, at)
            else:
                low, flags = struct.unpack_from(">I2xH", block, at)
                high = struct.unpack_from(">I", block, at + 8)[0] if self.wide else 0
            position = self.after(position)
            out.append(Tag(low | (high << 32 if self.wide else 0), position, flags, number))
            at += self.tag_size + (0 if flags & FLAG_SAME_UUID else 16)
            if flags & FLAG_LAST_TAG:
                break
        return out

    def _revoked(self, block: bytes) -> list[int]:
        if len(block) < 16:
            return []
        count = min(struct.unpack_from(">I", block, 12)[0], len(block) - (4 if self.csum else 0))
        size = 8 if self.wide else 4
        return [struct.unpack_from(">Q" if self.wide else ">I", block, at)[0]
                for at in range(16, count - size + 1, size)]

    def transactions(self, log=None) -> list[Transaction]:
        """Every transaction the journal still holds, oldest first (by sequence, counted from the log's start so a
        sequence that wrapped past 2**32 still sorts after the ones before it)."""
        headers = self._headers(log)
        positions = sorted(headers)
        txs: dict[int, Transaction] = {}
        tags_total = revoked_total = 0
        for number in positions:
            kind, seq, ns = headers[number]
            tx = txs.get(seq)
            if tx is None:
                if len(txs) >= MAX_TRANSACTIONS:
                    self.notes.append(f"more than {MAX_TRANSACTIONS} transactions: the rest are not read")
                    break
                order = (seq - self.sequence) & 0xFFFFFFFF
                tx = txs[seq] = Transaction(seq, order - (1 << 32) if order >= 1 << 31 else order)
            if kind == DESCRIPTOR:
                tx.descriptors.append(number)
                tags = self._tags(number, self.block(number)) if tags_total < MAX_TAGS else []
                if tags_total + len(tags) > MAX_TAGS:
                    self.notes.append(f"more than {MAX_TAGS} logged blocks: the rest are not read")
                    tags = tags[:max(0, MAX_TAGS - tags_total)]
                tags_total += len(tags)
                for tag in tags:
                    tag.overwritten = tag.journal_block in headers
                tx.tags.extend(tags)
            elif kind == REVOKE:
                records = self._revoked(self.block(number))[:max(0, MAX_REVOKED - revoked_total)] \
                    if revoked_total < MAX_REVOKED else []
                revoked_total += len(records)
                tx.revoke_blocks.append(number)
                tx.revoked.extend(records)
            elif tx.commit_block is None:
                tx.commit_block, tx.commit_ns = number, ns
        ring = self.last - self.first
        index = {n: i for i, n in enumerate(positions)}
        seqs = [headers[n][1] for n in positions]
        budget = 1 << 22                         # header steps for the intact check, over all transactions
        for tx in txs.values():
            tx.pending = bool(self.start) and tx.order >= 0
            if tx.commit_block is None or not tx.descriptors and not tx.revoked:
                continue
            c, ok = index[tx.commit_block], True
            by_descriptor: dict[int, list[Tag]] = {}
            for t in tx.tags:
                by_descriptor.setdefault(t.descriptor, []).append(t)
            for d in tx.descriptors + tx.revoke_blocks:
                span = (tx.commit_block - d) % ring
                if any(not 0 < (t.journal_block - d) % ring < span for t in by_descriptor.get(d, ())):
                    ok = False
                k = (index[d] + 1) % len(positions)
                while ok and k != c:
                    budget -= 1
                    if seqs[k] != tx.sequence or budget <= 0:
                        ok = False
                    k = (k + 1) % len(positions)
                if not ok:
                    break
            if budget <= 0:
                self.notes.append("too many journal headers to check every transaction: the rest are not intact")
            tx.intact = ok and not any(t.overwritten for t in tx.tags)
        return sorted(txs.values(), key=lambda t: t.order)


# -- what the logged blocks were -------------------------------------------------------------------------------------

OTHER = "other (data, indirect block or unrecognised)"
FILE_BLOCKS = {"directory", "extent tree block", "xattr block", OTHER}      # what a block given to a file can be


def logged_blocks(journal: Journal, layout, transactions: list[Transaction], log=None):
    """For every block a transaction logged: (transaction, tag, what the block is, its group, and the decoded copy):
    for an inode-table block, [(inode number, decoded inode)] for its slots that hold one; for a directory block, its
    entries (extdeleted.dir_entries); else None."""
    from . import extdeleted

    done = 0
    for tx in transactions:
        for tag in tx.tags:
            done += 1
            if log and done % 10000 == 0:
                log(f"{done} logged blocks read")
            data = journal.logged(tag)
            kind, group, first = layout.classify(tag.fs_block)
            decoded = None
            if kind == "inode table":
                decoded = []
                size = layout.inode_size
                for i in range(len(data) // size):
                    number = first + i
                    if number > layout.inodes_count:
                        break
                    raw = data[i * size:(i + 1) * size]
                    if raw.strip(b"\0"):
                        decoded.append((number, extdeleted.decode_inode(raw, size)))
            elif not kind:
                if tag.fs_block >= layout.block_count:
                    kind = "outside the volume"
                elif (entries := extdeleted.dir_entries(data, layout.inodes_count, layout.filetype)):
                    kind, decoded = "directory", entries
                elif extdeleted.extent_header(data) is not None:
                    kind = "extent tree block"
                elif data[:4] == struct.pack("<I", extdeleted.XATTR_MAGIC):
                    kind = "xattr block"
                else:
                    kind = OTHER
            yield tx, tag, kind, group, decoded


INODE_FIELDS = ("kind", "permissions", "uid", "gid", "size", "links", "flags", "generation", "atime", "ctime",
                "mtime", "crtime", "dtime")


def inode_diff(then: dict, now: dict | None, time_text) -> list[str]:
    """`field then -> now` for each field that differs, the extents included (extdeleted.extents_text)."""
    from . import extdeleted

    def show(name, value):
        if value is None:
            return "-"
        if name in ("atime", "ctime", "mtime", "crtime"):
            return time_text(value)
        if name == "dtime":
            return time_text(value * 1_000_000_000)
        return f"{value:#x}" if name == "flags" else value

    out = []
    for name in INODE_FIELDS:
        a, b = then.get(name), (now or {}).get(name)
        if a != b:
            out.append(f"{name} {show(name, a)} -> {show(name, b)}")
    a = extdeleted.extents_text(extdeleted.extents(then))
    b = extdeleted.extents_text(extdeleted.extents(now)) if now else ""
    if a != b:
        out.append(f"extents {a or 'none'} -> {b or 'none'}")
    return out
