"""Outlook Express .dbx folders (cdexp/dbx.py; `cdexp mail`). The files are built here to the layout read off the
CFReDS Hacking Case's (docs/research-log.md); the real check was Mr. Evil's Inbox, Deleted Items and alt.2600.*."""

import random
import struct

import pytest

from cdexp import dbx

FT = 127_373_000_000_000_000        # a FILETIME in August 2004


def _record(at, number, cells_data, freed=False):
    """An index record at `at`: entries (id, direct, value or bytes) and their data."""
    cells, data = [struct.pack("<I", 0x80 | number << 8)], b""
    for ident, value in cells_data:
        if isinstance(value, int):
            cells.append(struct.pack("<I", 0x80 | ident | value << 8))
        else:
            cells.append(struct.pack("<I", ident | len(data) << 8))
            data += value
    body = b"".join(cells) + data
    if freed:                          # the count overwritten by length + 0x14, the second entry by a link
        head = struct.pack("<III", at, len(body), len(body) + 0x14)
        body = body[:4] + struct.pack("<I", 0) + body[4:]
        return head + body
    return struct.pack("<IIHBB", at, len(body), 0, len(cells), 1) + body


def _blocks(at, text, freed=False):
    """A message's text in 0x200-byte blocks from `at`: live (offset, 0x200, length, next) or freed."""
    out, pieces = b"", [text[i:i + dbx.BLOCK] for i in range(0, len(text), dbx.BLOCK)]
    for n, piece in enumerate(pieces):
        here = at + len(out)
        following = here + 16 + dbx.BLOCK if n + 1 < len(pieces) else 0
        if freed:
            block = struct.pack("<IIII", here, 0x1FC, 0x210, following) + struct.pack("<I", 0) + piece[4:]
        else:
            block = struct.pack("<IIII", here, dbx.BLOCK, len(piece), following) + piece
        out += block.ljust(16 + dbx.BLOCK, b"\0")
    return out


def _file(parts, kind=dbx.MESSAGES):
    """A .dbx whose objects `parts` (offset, bytes) sit at their offsets after the header."""
    size = max(at + len(b) for at, b in parts)
    data = bytearray(dbx.MAGIC + kind + bytes(size - 20))
    for at, b in parts:
        data[at:at + len(b)] = b
    return bytes(data)


TEXT = (b"From: \"spy\" <spy@x.example>\r\nTo: evil@x.example\r\nSubject: plans\r\nMessage-ID: <1@x>\r\n\r\n"
        + b"the plan is on. " * 60 + b"\r\n")
GONE = b"From: a@x.example\r\nSubject: old news\r\nMessage-ID: <2@x>\r\n\r\n" + b"gone but here. " * 40


def _folder():
    live_blocks, gone_blocks, lone = 0x3000, 0x4000, 0x5000
    created = struct.pack("<Q", FT)
    return _file([
        (0x2600, _record(0x2600, 7, [(0x02, created), (0x04, live_blocks), (0x07, b"<1@x>\0"), (0x08, b"plans\0"),
                                     (0x11, len(TEXT)), (0x12, created)])),
        (0x2700, _record(0x2700, 7, [(0x02, created), (0x04, live_blocks), (0x07, b"<1@x>\0"), (0x08, b"plans\0")],
                         freed=True)),                       # an older copy of the live one: not listed again
        (0x2800, _record(0x2800, 8, [(0x02, created), (0x04, gone_blocks), (0x07, b"<2@x>\0"),
                                     (0x08, b"old news\0"), (0x11, len(GONE))], freed=True)),
        (0x2900, _record(0x2900, 9, [(0x02, created), (0x07, b"<3@x>\0"), (0x08, b"headers only\0"),
                                     (0x0B, b"news.example alt.test:9\0")])),
        (0x2A00, _record(0x2A00, 10, [(0x02, created), (0x07, b"<4@x>\0"), (0x08, b"mail, text gone\0")])),
        (live_blocks, _blocks(live_blocks, TEXT)), (gone_blocks, _blocks(gone_blocks, GONE, freed=True)),
        (lone, _blocks(lone, b"Subject: no record\r\n\r\nstill here\r\n"))])


def test_live_deleted_headers_only_and_unpointed_messages():
    rows, notes = dbx.read(_folder(), "alt.test", bodies=True)
    by_subject = {r["subject"]: r for r in rows}
    assert set(by_subject) == {"plans", "old news", "headers only", "no record", "mail, text gone"}
    live = by_subject["plans"]
    assert not live["orphan"] and live["identifier"] == 7 and live["body"].startswith("the plan is on.")
    assert live["delivered"] == (FT - dbx.FILETIME_EPOCH) * 100 and live["sender"] == "spy"
    gone = by_subject["old news"]
    assert gone["orphan"] and gone["note"].startswith("deleted or moved from this folder")
    assert "4 bytes are lost" in gone["note"] and "but here" in gone["body"]
    news = by_subject["headers only"]
    assert news["body_format"] is None and "not downloaded" in news["note"] and "Xref news.example" in news["note"]
    # The cdexp MCP server's round 26: Outlook Express stores mix news and mail; a news post's Xref names its groups
    assert news["newsgroups"] == "alt.test" and not live.get("newsgroups")
    # its date, where its text was never downloaded: from the index, and said so (the MCP server's round r1205)
    import datetime
    expected = datetime.datetime.fromtimestamp((FT - dbx.FILETIME_EPOCH) // 10_000_000, datetime.timezone.utc)
    assert news["header_date_utc"] == expected.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert "Outlook Express's index keeps it" in news["note"]
    assert by_subject["mail, text gone"]["header_date_utc"] is None     # a mail message's Date: never from the index
    assert by_subject["no record"]["orphan"] and by_subject["no record"]["body"] == "still here"
    assert by_subject["no record"]["orphan_basis"] == "no index record points to it"     # the MCP server's r1217
    assert any("1 message(s) deleted" in n for n in notes) and any("1 message text(s)" in n for n in notes)


def test_a_news_articles_index_time_out_of_range_does_not_lose_the_row():
    """The commit review of c6cf1b19: an index time past year 9999 made the date's conversion raise."""
    far = struct.pack("<Q", 0x7FFFFFFFFFFFFFF0)                       # under _time's bound, far past year 9999
    data = _file([(0x2600, _record(0x2600, 9, [(0x02, far), (0x07, b"<3@x>\0"), (0x08, b"far\0"),
                                                (0x0B, b"news.example alt.test:9\0")]))])
    rows, _ = dbx.read(data, "alt.test", bodies=False)
    assert [r["subject"] for r in rows] == ["far"] and rows[0]["header_date_utc"] is None
    assert "out of range" in rows[0]["note"]


def test_the_folder_list_and_other_files():
    assert dbx.read(_file([(0x2600, b"x" * 16)], kind=dbx.FOLDERS), "Folders")[1] == [
        "the folder list (Folders.dbx): no messages in it"]
    assert dbx.read(b"PK\x03\x04", "x") == ([], ["not an Outlook Express .dbx file"])


@pytest.mark.parametrize("seed", range(4))
def test_damaged_files_do_not_raise(seed):
    data = bytearray(_folder())
    rnd = random.Random(seed)
    for _ in range(200):
        at = rnd.randrange(dbx.HEADER, len(data) - 4)
        data[at:at + 4] = rnd.randbytes(4)
    dbx.read(bytes(data), "x")
    loop = bytearray(_folder())
    struct.pack_into("<I", loop, 0x3000 + 12, 0x3000)            # a block whose next is itself
    dbx.read(bytes(loop), "x")


def test_records_naming_one_chain_are_bounded():
    """Security review: thousands of records naming one large chain each rebuilt and parsed it again (and a size
    that differs in each defeated a cache of the text)."""
    blocks = 0x8000
    text = b"Subject: big\r\n\r\n" + b"z" * 40_000
    created = struct.pack("<Q", FT)
    parts, at = [(blocks, _blocks(blocks, text))], 0x2600
    for n in range(40):
        record = _record(at, n, [(0x02, created), (0x04, blocks), (0x07, f"<{n}@x>\0".encode()),
                                 (0x08, b"big\0"), (0x11, len(text) - n)])
        parts.append((at, record))
        at += (len(record) + 3) & ~3
    data = _file(parts)
    rows, notes = dbx.read(data, "x")
    with_text = sum(1 for r in rows if r["body_format"])
    assert len(rows) == 40 and with_text * len(text) <= 2 * len(data) + (1 << 20) + len(text)
    assert with_text < 40 and any("listed without their text" in n for n in notes)


def test_empty_blocks_are_charged_to_the_budget():
    """Security review: a chain of blocks holding no data cost a walk but nothing against the budget."""
    blocks, n = 0x3000, 400
    chain = b"".join(struct.pack("<IIII", blocks + i * 16, dbx.BLOCK, 0, blocks + (i + 1) * 16 if i + 1 < n else 0)
                     for i in range(n))
    text, freed, cost, _ = dbx._chain(_file([(blocks, chain)]), blocks, None)
    assert text == b"" and cost == 16 * n
    assert dbx._chain(_file([(blocks, chain)]), blocks, None, limit=160)[2] <= 160 + 16


def test_a_small_freed_object_is_not_text_and_a_zero_pointer_does_not_shadow_the_body():
    """The engineering review's D-440 (2026-12-15): _chain took any freed object as a freed text block and returned
    the 508 bytes after it as the message's text; and read's dedup counted a text pointer of 0 as pointing at the
    text, so a freed copy with 0 shadowed a later one that had the body."""
    small = 0x3000
    obj = struct.pack("<IIII", small, 0x20, 0x34, 0) + b"unrelated bytes here".ljust(0x20, b"\0") + b"Z" * 600
    assert dbx._chain(_file([(small, obj)]), small, None)[0] == b""
    gone_blocks, created = 0x4000, struct.pack("<Q", FT)
    data = _file([
        (0x2600, _record(0x2600, 8, [(0x02, created), (0x04, 0), (0x07, b"<2@x>\0"), (0x08, b"old news\0")],
                         freed=True)),
        (0x2800, _record(0x2800, 8, [(0x02, created), (0x04, gone_blocks), (0x07, b"<2@x>\0"),
                                     (0x08, b"old news\0"), (0x11, len(GONE))], freed=True)),
        (gone_blocks, _blocks(gone_blocks, GONE, freed=True))])
    (row,) = [r for r in dbx.read(data, "x", bodies=True)[0] if r["subject"] == "old news"]
    assert "but here" in (row["body"] or "")


@pytest.mark.parametrize("words", [b"plain text of the message. ", b"\x82\xb1\x82\xb1\x83\x93\x83\x93\x84\xa2\x84\xa2"])
def test_a_freed_text_block_is_not_a_deleted_message_of_its_own(words):
    """A freed block of text whose next block's offset ends in 0x80 has the look of a freed index record: it gave a
    deleted message that never was, with "no message text". A freed record of exactly that size is still listed."""
    middle = 0x4080 - 528                               # so the third block starts at 0x4080
    start = middle - 528
    text = b"Subject: gone\r\nMessage-ID: <2@x>\r\n\r\n" + words * 120
    gone = _record(0x2800, 8, [(0x02, struct.pack("<Q", FT)), (0x04, start), (0x07, b"<2@x>\0"),
                               (0x11, len(text))], freed=True)
    same_size = _record(0x2A00, 9, [(0x01, 1), (0x02, struct.pack("<Q", FT)), (0x07, b"<3@x>\0"),
                                    (0x08, b"s" * 473 + b"\0")], freed=True)
    assert dbx._u32(same_size, 4) == dbx.BLOCK - 4
    data = _file([(0x2800, gone), (0x2A00, same_size), (start, _blocks(start, text, freed=True))])
    assert dbx._u32(data, middle + 12) == 0x4080 and dbx._u32(data, middle + 8) == dbx.BLOCK - 4 + 0x14
    rows, notes = dbx.read(data, "x.dbx")
    if words[0] & 0x80:                                 # text that does read as entries, none that points into the data
        assert data[middle + 20:middle + 32] == words
    assert [(row["identifier"], row["orphan"]) for row in rows] == [(8, True), (9, True)]
    assert rows[1]["subject"].startswith("s" * 400) and any(note.startswith("2 message(s) deleted") for note in notes)


def test_message_text_after_many_empty_blocks_is_still_found(monkeypatch):
    """After 200,000 blocks no more were looked at for text no record points to, and nothing said so: 3 MB of empty
    blocks hid a deleted message. Empty ones that lead nowhere no longer count, and what is past the limit is said."""
    monkeypatch.setattr(dbx, "MAX_BLOCKS", 5)
    at = 0x4000
    empty = b"".join(struct.pack("<IIII", a, dbx.BLOCK, 0, 0) for a in range(0x3000, 0x3000 + 16 * 20, 16))
    text = _blocks(at, TEXT)                                                              # 2 blocks
    rows, notes = dbx.read(_file([(0x3000, empty), (at, text)]), "Inbox")
    assert [r["subject"] for r in rows] == ["plans"] and not any("not looked at" in n for n in notes)
    leading = b"".join(struct.pack("<IIII", a, dbx.BLOCK, 0, 0x3000) for a in range(0x3000, 0x3000 + 16 * 20, 16))
    rows, notes = dbx.read(_file([(0x3000, leading), (at, text)]), "Inbox")
    assert any(n.startswith("18 message block(s) past the first 5 not looked at") for n in notes)
    monkeypatch.undo()
    assert dbx.MAX_BLOCKS * (16 + dbx.BLOCK) >= dbx.MAX_DBX               # every whole block of the largest file


def _nested(count, spread):
    """`count` records one after another, each running on over all of them to one 12,000-character text its subject
    and sender name, `spread` bytes further into it for each record."""
    size, base = 12 + 4 * 3, 0x3000
    text = base + count * size
    out = b""
    for i in range(count):
        at = base + i * size
        start = text + i * spread - (at + size)
        out += struct.pack("<IIHBB", at, text + 12000 - at - 12, 0, 3, 0) + struct.pack(
            "<III", 0x80 | i << 8, 0x08 | start << 8, 0x09 | start << 8)
    return _file([(base, out + b"A" * 12000)])


def test_records_inside_one_another_share_or_are_charged_for_their_text():
    """Each record had its own copy of a text that many name: an 840 KB file took 1.4 GB."""
    rows, notes = dbx.read(_nested(500, 0), "x")
    assert len(rows) == 500 and all(r["subject"] == "A" * 12000 for r in rows) and notes == []
    assert len({id(r["subject"]) for r in rows}) == 1
    data = _nested(500, 1)
    rows, notes = dbx.read(data, "x")                                    # each a byte further: none can be shared
    assert len(rows) == 500 and sum(len(r["subject"] or "") for r in rows) < len(data) + (1 << 20) + 12000
    assert any("not read: records inside one another" in n for n in notes)


def test_a_field_past_its_limit_is_cut_and_said():
    data = _file([(0x2600, _record(0x2600, 1, [(0x08, b"s" * (dbx.MAX_FIELD + 5) + b"\0")]))])
    rows, notes = dbx.read(data, "x")
    assert rows[0]["subject"] == "s" * dbx.MAX_FIELD and any("1 text field(s) longer than" in n for n in notes)


@pytest.mark.parametrize("length", [2107, 17239, 48725, 200_000])
def test_a_long_message_is_read_to_its_end(length):
    """The walk counted each block's 16-byte header against the message's size, so a longer message lost its last blocks
    (found on the Hacking Case's newsgroup folders, 2026-12-23: 47,616 of 48,725 bytes)."""
    head = b"Subject: long\r\n\r\n"
    text = head + b"".join(b"%07d\n" % i for i in range(length // 8 + 1))[:length - len(head)]
    record = _record(0x2600, 1, [(0x04, 0x3000), (0x07, b"<l@x>\0"), (0x11, len(text))])
    data = _file([(0x2600, record), (0x3000, _blocks(0x3000, text))])
    assert dbx._chain(data, 0x3000, len(text))[0] == text
    (row,), _ = dbx.read(data, "long", bodies=True)
    assert row["body"].endswith(text[-5:].decode().strip())


def test_a_long_chain_of_empty_blocks_stops_by_the_message_s_size_not_the_caller_s_limit(monkeypatch):
    """The commit security review of c5772c9d: such a chain adds nothing to the text, so the walk went on to the caller's
    limit, each block remembered (a 16 MB file: a million blocks for a message of 600 bytes)."""
    n, first = 20_000, 0x3000
    chain = b"".join(struct.pack("<IIII", first + i * 16, dbx.BLOCK, 0, first + (i + 1) * 16) for i in range(n))
    chain += _blocks(first + n * 16, b"Subject: far\r\n\r\nthe text")
    record = _record(0x2600, 1, [(0x04, first), (0x07, b"<l@x>\0"), (0x11, 600)])
    data = _file([(0x2600, record), (first, chain)])
    text, _, cost, broken = dbx._chain(data, first, 600, limit=1 << 40)
    assert text == b"" and broken and cost <= 16 * (2 * 2 + dbx.SPARE_BLOCKS)
    (row, *more), notes = dbx.read(data, "Inbox")
    assert row["cut_short"].startswith("the message: cut short: every block of its text looked at is empty")
    assert "no message text in the file" not in (row["note"] or "")
    alone = dbx.read(_file([(first, chain)]), "Inbox")         # no record: its limit is that of a message of no known size
    assert [r["subject"] for r in alone[0]] == ["far"]
    monkeypatch.setattr(dbx.mbox, "MAX_MESSAGE", 100_000)
    alone = dbx.read(_file([(first, chain)]), "Inbox")
    assert alone[0] == [] and any(n.startswith("1 chain(s) of message blocks") for n in alone[1])
    monkeypatch.undo()
    # some empty blocks among a message's own are passed over; where the walk stops first, what it gives is not whole
    text, _, _, broken = dbx._chain(data, first + (n - 60) * 16, None)
    assert text.endswith(b"the text") and not broken
    some = _blocks(0x3000, b"Subject: s\r\n\r\n" + b"x" * 498)          # one full block, made to lead to empty ones
    some = some[:12] + struct.pack("<I", 0x8000) + some[16:]
    long = b"".join(struct.pack("<IIII", 0x8000 + i * 16, dbx.BLOCK, 0, 0x8000 + (i + 1) * 16) for i in range(500))
    row = dbx.read(_file([(0x2600, _record(0x2600, 1, [(0x04, 0x3000), (0x07, b"<l@x>\0"), (0x11, 2000)])),
                          (0x3000, some), (0x8000, long)]), "Inbox")[0][0]
    assert "cut short: only 512 of its 2000 bytes are read" in row["cut_short"]


def test_freed_text_whose_record_is_overwritten_too_is_listed():
    """A deleted message was found only by its freed index record. With that overwritten as well, its text was passed
    over and nothing said that it is there."""
    live = _record(0x2600, 7, [(0x04, 0x3000), (0x07, b"<1@x>\0"), (0x08, b"plans\0"), (0x11, len(TEXT))])
    held = _record(0x2800, 8, [(0x04, 0x4000), (0x07, b"<2@x>\0"), (0x11, len(GONE))], freed=True)
    lost = b"To: friend@x.example\r\nSubject: burn this\r\n\r\n" + b"the third message. " * 40
    parts = [(0x2600, live), (0x2800, held), (0x3000, _blocks(0x3000, TEXT)), (0x4000, _blocks(0x4000, GONE, freed=True)),
             (0x5000, _blocks(0x5000, lost, freed=True))]
    rows, notes = dbx.read(_file(parts), "Inbox", bodies=True)
    assert [(r["subject"], r["orphan"]) for r in rows] == [("plans", False), ("old news", True), ("burn this", True)]
    row = rows[2]
    assert row["orphan_basis"] == "no index record points to it" and row["offset"] == 0x5000
    assert row["note"].startswith("text in freed blocks that no index record points to") and "4 bytes" in row["cut_short"]
    assert row["body"].startswith("the third message. ") and not row["body"].endswith("\0")
    assert [n for n in notes if n.startswith("1 text(s) in freed blocks")]
    # its first block used again as well: what is left is still given
    rest = _file([*parts[:-1], (0x5000 + 528, _blocks(0x5000, lost, freed=True)[528:])])
    rows, _ = dbx.read(rest, "Inbox", bodies=True)
    assert len(rows) == 3 and rows[2]["subject"] is None and "third message" in rows[2]["body"]


@pytest.mark.parametrize("freed", [False, True])
def test_blocks_that_lead_to_each_other_do_not_hide_their_text(freed):
    """No block of a ring is a first one, so a ring made by changing one offset hid the text in it."""
    data = bytearray(_file([(0x5000, _blocks(0x5000, TEXT, freed=freed))]))
    last = 0x5000 + 528 * (len(TEXT) // dbx.BLOCK)
    assert dbx._u32(data, last) == last and dbx._u32(data, last + 12) == 0
    data[last + 12:last + 16] = struct.pack("<I", 0x5000)
    rows, _ = dbx.read(bytes(data), "Inbox")
    assert [r["subject"] for r in rows] == ["plans"]


def test_freed_blocks_count_against_the_limit_of_blocks(monkeypatch):
    monkeypatch.setattr(dbx, "MAX_BLOCKS", 1)
    _, notes = dbx.read(_file([(0x5000, _blocks(0x5000, GONE, freed=True))]), "Inbox")
    assert any(n.startswith("1 message block(s) past the first 1 not looked at") for n in notes)
