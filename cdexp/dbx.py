"""Outlook Express 5 and 6 message folders (.dbx): the messages and newsgroup headers each folder file holds, and
those deleted from it whose records are still in the file.

Layout, as read off the CFReDS Hacking Case's files (Mr. Evil's Inbox, Deleted Items and alt.2600.* newsgroups) and
checked against them: a file starts with CF AD 12 FE and the folder's class ID ({6F74FDC5-...}: messages;
{6F74FDC6-...}: Folders.dbx, the folder list). After the 0x24BC-byte header, every object starts with its own file
offset.

- An index record: offset, body length, a 16-bit zero, the number of entries, a change counter, then 4-byte entries
  (a property ID, 0x80 set when the 24-bit value is the property itself, else an offset into the data that follows the
  entries). Properties read: 0x00 message number, 0x01 flags, 0x02 created (FILETIME), 0x04 the message's first
  block, 0x05 original subject, 0x07 Message-ID, 0x08 subject, 0x09 sender, 0x0B Xref (newsgroups), 0x0D sender name,
  0x0E sender address, 0x11 size, 0x12 received (FILETIME), 0x13 recipient name, 0x14 recipient address, 0x1A
  account.
- A message block: offset, 0x200, the length of its data (16 bits) and a zero, the next block's offset, then the
  data: the message's RFC 822 text, block by block.
- A freed object (on the file's free list) has its length plus 0x14 in place of the 16-bit zero and entry count, and
  free-list links over the 4 bytes at 0x0C (a message block: its next block; then a link at 0x10, over the first 4
  bytes of data) or 0x10 (an index record: its second entry). Outlook Express rewrites a record whenever its flags
  change and frees the old copy, so most freed records are older versions of live ones. A freed record whose
  Message-ID no live record has is a message deleted or moved from the folder: it is listed, marked deleted, its body
  rebuilt from its freed blocks less the 4 bytes lost at the start of each. Freed blocks that no record names any more
  (it was overwritten, or their message's first block was) are listed as text of their own. In the CFReDS files every
  freed object of a text block's size that no record names reads as an index record (23), so none is taken for text.

Written for this project from the bytes. The forensics wiki's "Outlook Express database (dbx)" page (the file's
signature and class IDs) was the starting point; it points to libdbx (the ol2mbox project on SourceForge) and the
FILE-FORMAT notes in its package, which were not read for this. Every field above was confirmed on the files.
"""

from __future__ import annotations

import re
import struct

from . import ansi, bounded, codepages
from . import mailstore, mbox

MAGIC = bytes.fromhex("cfad12fe")
MESSAGES = bytes.fromhex("c5fd746f66e3d1119a4e00c04fa309d4")
FOLDERS = bytes.fromhex("c6fd746f66e3d1119a4e00c04fa309d4")
HEADER = 0x24BC
BLOCK = 0x200
MAX_DBX = 512 << 20
MAX_RECORD = 64 << 10
MAX_RECORDS = 200_000
MAX_BLOCKS = MAX_DBX // (16 + BLOCK) + 1     # message blocks indexed: as many whole ones as the largest file read holds
SPARE_BLOCKS = 64               # blocks one message's walk may take past twice what its size needs, as some are short
MAX_FIELD = 16 << 10            # characters of a record's text field kept (a header line is under 1,000)
MAX_ENTRIES = 64
FILETIME_EPOCH = 116_444_736_000_000_000
HEADERS = {"original_subject": 0x05, "subject": 0x08, "sender": 0x09, "sender_name": 0x0D, "recipient_name": 0x13}     # which can have encoded words (RFC 2047)
TEXT_FIELDS = {0x05: "original_subject", 0x07: "message_id", 0x08: "subject", 0x09: "sender", 0x0A: "answered_to",
               0x0B: "xref", 0x0D: "sender_name", 0x0E: "sender_address", 0x13: "recipient_name",
               0x14: "recipient_address", 0x1A: "account"}
TIME_FIELDS = {0x02: "created", 0x06: "saved", 0x12: "received"}


def _u32(data: bytes, at: int) -> int:
    return int.from_bytes(data[at:at + 4], "little")


def _record(data: bytes, at: int) -> tuple[dict, bool] | None:
    """The properties of the index record at `at`, and whether it is freed; None if none is there."""
    body = _u32(data, at + 4)
    if not 0 < body <= MAX_RECORD or at + 12 + body > len(data) or data[at + 12] != 0x80:
        return None
    if data[at + 8:at + 10] == b"\0\0" and 1 <= data[at + 10] <= MAX_ENTRIES:
        freed, count, start = False, data[at + 10], at + 12
        cells = [data[start + 4 * i:start + 4 * i + 4] for i in range(count)]
    elif _u32(data, at + 8) == body + 0x14:
        # Freed: the entry count was overwritten, and the second entry by a free-list link. The entries are read in
        # rising order from the third; the data starts where that order breaks.
        freed, cells = True, [data[at + 12:at + 16]]
        # A real entry has a known ID above the last, and an offset into the data above the last offset: the data
        # area's first bytes, read as entries, do not keep both up for long.
        pos, last, last_offset = at + 20, 0, -1
        while pos + 4 <= at + 12 + body and len(cells) < MAX_ENTRIES:
            ident, direct = data[pos] & 0x7F, bool(data[pos] & 0x80)
            offset = int.from_bytes(data[pos + 1:pos + 4], "little")
            if ident <= last or ident > 0x30 or not direct and (offset <= last_offset or offset >= body):
                break
            cells.append(data[pos:pos + 4])
            last, pos = ident, pos + 4
            if not direct:
                last_offset = offset
        # A freed block of message text has the same three words, and its next block's offset can end in 0x80 as well.
        # A record keeps its times and texts in its data, so an entry of its points there; text does not read as one.
        if body == BLOCK - 4 and all(cell[0] & 0x80 for cell in cells):
            return None
    else:
        return None
    end = at + 12 + body
    base = at + 12 + 4 * len(cells) + (4 if freed else 0)
    props: dict = {}
    for cell in cells:
        ident, direct, value = cell[0] & 0x7F, bool(cell[0] & 0x80), int.from_bytes(cell[1:4], "little")
        if direct:
            props[ident] = value
        elif base + value < end:
            props[ident] = ("at", base + value, end)
    return props, freed


class _Texts:
    """The text fields of a file's records. Records can lie inside one another and name the same text, or places a
    byte apart in it: each place is read once and shared, and all that is read is counted against the size of the
    file, which fields that do not overlap (all that Outlook Express writes) cannot reach."""

    def __init__(self, data: bytes):
        self.data, self.left = data, len(data) + (1 << 20)
        self.kept: dict = {}
        self.decoded: dict = {}
        self.cut, self.refused = 0, 0

    def words(self, ref) -> str | None:
        """A header's text with its encoded words decoded, each place once, as get() reads it."""
        text = self.get(ref)
        if not text or "=?" not in text:
            return text
        if ref not in self.decoded:
            self.decoded[ref] = codepages.words(text)
        return self.decoded[ref]

    def get(self, ref) -> str | None:
        if not isinstance(ref, tuple):
            return None
        if ref in self.kept:
            return self.kept[ref]
        if self.left <= 0:
            self.refused += 1
            return None
        _, at, end = ref
        stop = self.data.find(b"\0", at, end)
        stop = stop if stop >= 0 else end
        self.cut += stop - at > MAX_FIELD
        stop = min(stop, at + MAX_FIELD)
        self.left -= stop - at + 100                    # 100: about what an empty one takes in memory
        text = self.kept[ref] = ansi.text(self.data[at:stop]) or None
        return text


def _time(data: bytes, ref) -> int | None:
    if not isinstance(ref, tuple) or ref[1] + 8 > ref[2]:
        return None
    value = int.from_bytes(data[ref[1]:ref[1] + 8], "little")
    return (value - FILETIME_EPOCH) * 100 if 0 < value < 0x7FFFFFFFFFFFFFFF else None


def _chain(data: bytes, start: int, size: int | None, limit: int | None = None) -> tuple[bytes, bool, int, bool]:
    """A message's text from its first block: (text, whether it came from freed blocks, which lose 4 bytes each, the
    work it took, and whether it stops before its last block: a block it names is not there, or `limit`). Each block
    walked costs its header and its data, so empty blocks are not free; the walk stops when that reaches `limit`, or
    when the text has its `size`, or past twice the blocks that needs: whatever `limit` a caller has left, a chain of
    empty blocks adds nothing to the text, and each is remembered here (the commit security review of c5772c9d)."""
    out, seen, at, freed = [], set(), start, None
    limit = 2 * mbox.MAX_MESSAGE if limit is None else limit
    wanted = min(size or mbox.MAX_MESSAGE, mbox.MAX_MESSAGE)
    most_blocks = 2 * (wanted // BLOCK + 1) + SPARE_BLOCKS
    # (the text's length apart from the work: with the headers counted against the size, a message of more than 16 KB,
    # or one a little over a block's end, lost its last blocks, 2026-12-23)
    total = have = 0
    while 0 < at and at + 16 <= len(data) and at not in seen and _u32(data, at) == at and total < limit and have < wanted \
            and len(seen) < most_blocks:
        seen.add(at)
        if _u32(data, at + 4) == BLOCK and freed is not True:
            freed = False
            length = min(int.from_bytes(data[at + 8:at + 10], "little"), BLOCK)
            piece = data[at + 16:at + 16 + length]
        # a freed text block only: its length is the block less the 4 bytes lost. Any freed object of another size
        # passed, and the 508 bytes after it were shown as the message's text (the engineering review's D-440)
        elif _u32(data, at + 4) == BLOCK - 4 and _u32(data, at + 8) == BLOCK - 4 + 0x14 and freed is not False:
            freed = True
            piece = data[at + 20:at + 16 + BLOCK]
        else:
            break
        out.append(piece)
        total += 16 + len(piece)
        have += len(piece)
        at = _u32(data, at + 12)
    text = b"".join(out)
    return (text[:size] if size else text), bool(freed), total, at != 0 and (not size or have < size)


def _starts(blocks: dict, pointed: set) -> list[int]:
    """Where the text that no index record points to begins, of `blocks` ({block: the next one}): the blocks no other
    leads to, and one of each ring of blocks that lead to each other, which would hide what they hold."""
    following, seen = set(blocks.values()), set()

    def walk(at) -> None:
        while at in blocks and at not in seen:
            seen.add(at)
            at = blocks[at]

    starts = [at for at in sorted(blocks) if at not in following and at not in pointed]
    for at in (*pointed, *starts):
        walk(at)
    for at in sorted(blocks):
        if at not in seen:
            starts.append(at)
            walk(at)
    return starts


HEADER_LINE = re.compile(rb"[!-9;-~]+:")


def _first_line(text: bytes) -> bytes:
    """A freed message's text whose first line has lost its header's name ("To: " is just 4 bytes) and headers follow:
    that line under a name of its own, as every header would be taken for the message's body otherwise."""
    end = text.find(b"\n", 0, 4096)
    if end < 0 or HEADER_LINE.match(text) or not HEADER_LINE.match(text, end + 1):
        return text
    return b"X-First-Line-Cut: " + text


FREED = "its text is from freed blocks, which lose 4 bytes of each 512"
FREED_TEXT = ("text in freed blocks that no index record points to: a message deleted from this folder, or the rest of one "
              "whose first blocks were used again; 4 bytes are lost at the start of each 512, and what is after the "
              "message's end in its last block can be older")
END_LINES = 5       # a news article's recorded size counts the server's last line (".") and an empty one, not kept


def _cut(text: bytes, size: int | None, broken: bool) -> str | None:
    """Why a message's text is not all of it: the blocks stop early, or give less than the size its record has."""
    of = f"{len(text)} of its {size}" if size else f"the first {len(text)}"
    if broken:
        return f"only {of} bytes are read: the block after them is not in the file any more, or was not reached"
    if size and len(text) < size - END_LINES:
        return f"only {of} bytes are in the file"
    return None


def read(data: bytes, folder: str, bodies: bool = False) -> tuple[list[dict], list[str]]:
    """The messages of a .dbx message folder (live, then deleted ones whose records remain), and notes."""
    notes = []
    if not data.startswith(MAGIC):
        return [], ["not an Outlook Express .dbx file"]
    if data[4:20] == FOLDERS:
        return [], ["the folder list (Folders.dbx): no messages in it"]
    if data[4:20] != MESSAGES:
        return [], ["an Outlook Express .dbx file of an unknown kind (not a message folder)"]
    if len(data) > MAX_DBX:
        notes.append(f"{len(data)} bytes: only the first {MAX_DBX} read")
        data = data[:MAX_DBX]
    live, freed, more_blocks = [], [], 0
    blocks, freed_blocks = bounded.Table(MAX_BLOCKS), bounded.Table(MAX_BLOCKS)        # the limit is for both together
    for at in range(HEADER, len(data) - 16, 4):
        if _u32(data, at) != at:
            continue
        if _u32(data, at + 4) == BLOCK and _u32(data, at + 8) <= BLOCK:
            following_at = _u32(data, at + 12)      # a live message block, and the next one
            if not _u32(data, at + 8) and not following_at:
                continue                            # empty, and leads nowhere: it gives no text
            more_blocks += not blocks.put(at, following_at, others=len(freed_blocks))
            continue
        found = _record(data, at)
        if found is None:
            if _u32(data, at + 4) == BLOCK - 4 and _u32(data, at + 8) == BLOCK - 4 + 0x14:      # freed message text
                more_blocks += not freed_blocks.put(at, _u32(data, at + 12), others=len(blocks))
            continue
        (freed if found[1] else live).append((at, found[0]))
        if len(live) + len(freed) >= MAX_RECORDS:
            notes.append(f"{MAX_RECORDS} index records read, the most of a file: nothing after byte {at} is looked at, so "
                         f"a message text listed as one no index record points to may have its record there")
            break
    if more_blocks:
        notes.append(f"{more_blocks} message block(s) past the first {MAX_BLOCKS} not looked at for message text that "
                     f"no index record points to")
    texts = _Texts(data)
    known = {texts.get(props.get(0x07)) for _, props in live} - {None}
    gone: dict = {}
    for at, props in freed:
        key = texts.get(props.get(0x07)) or (props.get(0x00), texts.get(props.get(0x08)))
        if key in known:
            continue                        # an older copy of a record still live
        # a pointer at the text is a positive offset: a copy with 0 shadowed a later one that had the body (D-440)
        points = lambda p: isinstance(p.get(0x04), int) and p[0x04] > 0   # noqa: E731
        if key not in gone or not points(gone[key][1]) and points(props):
            gone[key] = (at, props)         # one copy each, one that points at the text if any does
    deleted = list(gone.values())
    out = []
    # The text rebuilt and parsed over the whole file is bounded: crafted records can all name one large chain.
    work = {"budget": 2 * len(data) + (1 << 20), "skipped": 0, "empty": 0}
    for number, (at, props) in enumerate(live + deleted, 1):
        try:
            out.append(_row(data, folder, at, props, bodies, number > len(live), work, texts))
        except Exception as exc:
            notes.append(f"record at {at:#x}: not read ({type(exc).__name__})")
    # Message text no record points to: the first blocks of chains, not another block's next nor a record's message
    pointed = {start for _, props in live + freed if isinstance(start := props.get(0x04), int)}
    in_freed = 0
    for at in (*_starts(blocks, pointed), *_starts(freed_blocks, pointed)):
        if work["budget"] <= 0:
            work["skipped"] += 1
            continue
        text, from_freed, cost, broken = _chain(data, at, None, work["budget"])
        work["budget"] -= cost
        if from_freed:
            text = text.rstrip(b"\0")
        if text:
            lost = _cut(text, None, broken)
            row = mbox.message(b"From - dbx\n" + (_first_line(text) if from_freed else text), folder, None, at, bodies,
                               lost="; ".join(filter(None, [lost, FREED if from_freed else None])) or None,
                               everywhere=from_freed)
            row.update(orphan=True, orphan_basis="no index record points to it", note="; ".join(filter(None, [
                FREED_TEXT if from_freed else
                "message text no index record points to (its record was deleted or overwritten)", row.get("note")])))
            in_freed += from_freed
            out.append(row)
        elif broken and cost:
            work["empty"] += 1
    if work["empty"]:
        notes.append(f"{work['empty']} chain(s) of message blocks that no index record points to not followed to their "
                     f"end: every block looked at was empty, so a message's text may come after them")
    if texts.cut:
        notes.append(f"{texts.cut} text field(s) longer than {MAX_FIELD} characters cut there")
    if texts.refused:
        notes.append(f"{texts.refused} text field(s) of index records not read: records inside one another name more "
                     f"text than the file holds, so some rows have no subject, sender or Message-ID, and a deleted "
                     f"row may be an older copy of a live one")
    if deleted:
        notes.append(f"{len(deleted)} message(s) deleted or moved from this folder, from index records still in the "
                     f"file (marked orphan)")
    if work["skipped"]:
        notes.append(f"{work['skipped']} message(s) listed without their text: the text parsed for this file reached "
                     f"twice its size (records naming the same blocks again and again); the last one read may be cut short")
    unpointed = sum(1 for r in out if (r.get("note") or "").startswith("message text no index record"))
    if unpointed:
        notes.append(f"{unpointed} message text(s) no index record points to (marked orphan)")
    if in_freed:
        notes.append(f"{in_freed} text(s) in freed blocks that no index record points to: messages deleted from this "
                     "folder, or what is left of them (marked orphan)")
    return out, notes


def _row(data: bytes, folder: str, at: int, props: dict, bodies: bool, deleted: bool, work: dict,
         texts: _Texts) -> dict:
    fields = {name: texts.get(props.get(ident)) for ident, name in TEXT_FIELDS.items() if name not in HEADERS}
    for name in HEADERS:
        fields[name] = texts.words(props.get(HEADERS[name]))
    times = {name: _time(data, props.get(ident)) for ident, name in TIME_FIELDS.items()}
    size = props.get(0x11) if isinstance(props.get(0x11), int) else None
    start = props.get(0x04) if isinstance(props.get(0x04), int) else None
    notes = []
    row = lost = None
    if start and work["budget"] <= 0:
        work["skipped"] += 1
    elif start:
        text, from_freed, cost, broken = _chain(data, start, size, work["budget"])
        work["budget"] -= cost
        if text:
            lost = _cut(text, None if from_freed else size, broken)
            row = mbox.message(b"From - dbx\n" + text, folder, props.get(0x00), at, bodies,
                               lost="; ".join(filter(None, [lost, FREED if from_freed else None])) or None,
                               everywhere=from_freed)
            if from_freed:
                notes.append("its text is from freed blocks: 4 bytes are lost at the start of each 512")
        elif broken and cost:       # its blocks lead on, and none looked at has text: not a message without one
            lost = "the message: cut short: every block of its text looked at is empty, and the rest were not reached"
    if row is None:
        if lost is None:
            notes.append("no message text in the file (a newsgroup header whose body was not downloaded, or a body "
                         "since removed)")
        sender = fields["sender_name"] or fields["sender"]
        row = {"folder": folder, "identifier": props.get(0x00), "subject": fields["subject"], "sender": sender,
               "header_from": fields["sender"], "header_to": None, "header_cc": None, "header_date": None,
               "header_date_utc": None, "header_message_id": fields["message_id"],
               "recipients": [{"name": fields["recipient_name"], "address": fields["recipient_address"],
                               "type": "to"}] if fields["recipient_address"] or fields["recipient_name"] else [],
               "attachments": [], "body_format": None, "body_length": 0, "body_preview": None, "body": None,
               "offset": at, "conversation_topic": None, "cut_short": lost}
        if fields["xref"] and times["created"]:
            # A news article's Date, where its text was never downloaded: Outlook Express's index holds it as
            # "created" (and "received"). In the CFReDS Hacking Case's newsgroup folders, all 18 articles whose text
            # the file does hold have both index times equal to their own Date header to the second, though they
            # were posted days before they were read (the MCP server's round r1205, item 9: these rows' date was null)
            seconds = times["created"] // 1_000_000_000
            try:        # a crafted time past year 9999 does not stop the row (the commit review of c6cf1b19)
                row["header_date_utc"] = bounded.utc(seconds).strftime(
                    "%Y-%m-%dT%H:%M:%SZ")
                notes.append("date: the article's Date as Outlook Express's index keeps it (its text, and so its "
                             "own Date header, is not in the file)")
            except (ValueError, OverflowError, OSError):
                notes.append("date: the time Outlook Express's index keeps for it is out of range, so not given")
    if deleted:
        notes.insert(0, "deleted or moved from this folder: only a freed index record is left")
    if fields["xref"]:
        notes.append(f"Xref {fields['xref'][:200]}")
        if not row.get("newsgroups"):           # "server group:number group2:number": a news post's groups
            groups = [part.split(":", 1)[0] for part in fields["xref"].split()[1:] if ":" in part]
            row["newsgroups"] = ", ".join(groups[:64]) or None
    old = row.get("note")
    row.update(orphan=deleted, delivered=times["received"], submitted=times["created"] or row.get("submitted"),
               created=times["created"], modified=times["saved"],
               note="; ".join(([old] if old else []) + notes) or None)
    row["subject"] = row.get("subject") or fields["subject"]
    return row
