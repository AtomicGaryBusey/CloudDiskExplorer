"""Messages in a PST or OST's unused space (cdexp/pstcarve.py; `cdexp mail`). Property blocks are built here as
[MS-PST] lays them out; the real check was the Data Leakage PC's OST (version 36), where the store's unused space
holds four sent and received messages that no folder points to (docs/research-log.md)."""

import os
import random
import struct
from pathlib import Path
import zlib

import pytest

from cdexp import mailstore, ops, pstcarve

FT = 130716123838556228                  # 2015-03-23T19:26:23.855Z
NS = (FT - pstcarve.FILETIME_EPOCH) * 100
DN = "/o=ExchangeLabs/ou=Exchange Administrative Group (FYDIBOHF23SPDLT)/cn=Recipients/cn=25fb3f-iaman"


def property_block(props: dict) -> bytes:
    """A heap-on-node holding a property context ([MS-PST] 2.3.1 to 2.3.3): {id: (type, value)}."""
    allocations, records = [], []

    def alloc(data: bytes) -> int:
        allocations.append(data)
        return (len(allocations) + 2) << 5                  # HIDs 1 and 2 are the BTH header and its records

    for ident, (kind, value) in sorted(props.items()):
        if kind in pstcarve.FIXED_INLINE:
            stored = value
        elif kind == pstcarve.PT_TIME:
            stored = alloc(struct.pack("<Q", value))
        elif kind == pstcarve.PT_STRING:
            stored = alloc(value.encode("utf-16-le"))
        elif kind == "subnode":
            kind, stored = pstcarve.PT_STRING, 0x2B          # a NID: the value is in a subnode
        else:
            stored = alloc(value)
        records.append(struct.pack("<HHI", ident, kind, stored))
    items = [struct.pack("<BBBBI", pstcarve.BTH_SIGNATURE, 2, 6, 0, 2 << 5), b"".join(records)] + allocations
    body, offsets = b"", [12]
    for item in items:
        body += item
        offsets.append(12 + len(body))
    page_map = 12 + len(body)
    header = struct.pack("<HBBI", page_map, pstcarve.HN_SIGNATURE, pstcarve.PC_SIGNATURE, 1 << 5) + bytes(4)
    return header + body + struct.pack(f"<HH{len(offsets)}H", len(items), 0, *offsets)


def message(subject, sent, cls="IPM.Note", body=None, **more):
    props = {0x001A: (pstcarve.PT_STRING, cls), 0x0037: (pstcarve.PT_STRING, "\x01\x00" + subject),
             0x0C1A: (pstcarve.PT_STRING, "iaman"), 0x0C1F: (pstcarve.PT_STRING, DN),
             0x0E04: (pstcarve.PT_STRING, "spy"), 0x0039: (pstcarve.PT_TIME, sent), 0x3007: (pstcarve.PT_TIME, sent)}
    if body is not None:
        props[0x1000] = (pstcarve.PT_STRING, body) if body != "subnode" else ("subnode", None)
    props.update(more)
    return property_block(props)


def store(*blocks) -> bytes:
    """A store's bytes: an OST version 36 header, then each block at a 64-byte boundary (compressed or as is)."""
    out = bytearray(b"!BDN" + bytes(4) + b"SO" + struct.pack("<H", 36) + bytes(0x200 - 12) + bytes(0x400))
    for data, compressed in blocks:
        out += bytes(-len(out) % 64)
        out += zlib.compress(data) if compressed else data
    return bytes(out + bytes(64))


def test_property_blocks_compressed_and_stored_are_read():
    data = store((message("It's me", FT, body="subnode"), True),
                 (message("Watch out!", FT + 10**9, body="USB device may be easily detected."), False),
                 (message("Calendar", FT, cls="IPM.Configuration.Calendar"), True))
    notes = []
    found = pstcarve.read(data, notes)
    assert [(m["subject"], m["how"]) for m in found] == [("It's me", "compressed"), ("Watch out!", "as stored")]
    assert found[0]["submitted"] == NS and found[0]["sender_email"] == DN and found[0]["display_to"] == "spy"
    assert found[0]["body"] is None and found[0]["subnodes"] == ["body"]
    assert found[1]["body"] == "USB device may be easily detected."
    assert any("1 property block(s) of Outlook's hidden items" in n for n in notes)


def test_only_messages_no_live_one_accounts_for_are_kept_once():
    live = [{"subject": "Hello", "created": NS, "submitted": NS}]
    carved = [{"offset": 1, "subject": "Hello", "created": NS, "submitted": NS},          # a copy of a live one
              {"offset": 2, "subject": "It's me", "created": NS, "submitted": None},
              {"offset": 3, "subject": "It's me", "created": NS, "submitted": None, "sender": "iaman"},
              {"offset": 4, "subject": "Hello", "created": NS - 1, "submitted": NS - 1}]  # another message
    kept = pstcarve.unaccounted(carved, live)
    assert [m["offset"] for m in kept] == [3, 4]         # the fuller copy of "It's me"; "Hello" sent earlier too


def test_recovered_messages_reach_mail_with_their_sender_resolved(monkeypatch):
    import types

    data = store((message("It's me", FT, body="subnode"), True))
    received = {"folder": "/Inbox", "subject": "RE: It's me", "created": NS + 10**9, "submitted": NS + 10**9,
                "sender": "spy", "sender_address": "s@x", "recipients": [
                    {"name": "iaman", "address": "iaman@x", "type": "to", "exchange_dn": DN}]}
    row = {"path": "/Users/informant/AppData/Local/Microsoft/Outlook/a.ost", "deleted": 0}
    monkeypatch.setattr(ops, "_artifact_files", lambda session, opts, default, wanted: ({(row["path"], 0): row}, []))
    monkeypatch.setattr(ops, "_read_capped", lambda session, row, limit: data)
    monkeypatch.setattr(mailstore, "read", lambda data, bodies=False: ({}, [dict(received)], []))
    no_msf = types.SimpleNamespace(db=types.SimpleNamespace(execute=lambda query, *params: []))
    result = ops.run_mail(types.SimpleNamespace(index=no_msf, case_insensitive=True), types.SimpleNamespace(path=None),
                          lambda m: None)
    rows = list(result.rows)
    recovered = next(r for r in rows if r["folder"] == "(unused space)")
    assert recovered["orphan"] and recovered["subject"] == "It's me"
    assert (recovered["from"], recovered["to"]) == ("iaman <iaman@x>", "spy")     # the DN put as its SMTP address
    assert recovered["submitted"].startswith("2015-03-23T19:26:23") and "not recovered: body" in recovered["note"]
    assert any("1 message(s) recovered from the store's unused space" in n for n in result.notes)


def test_a_store_with_high_encryption_is_not_scanned():
    data = bytearray(store((message("x", FT), False)))
    data[0x201] = 2
    notes = []
    assert pstcarve.read(bytes(data), notes) == [] and "high encryption" in notes[0]


def test_a_pst_with_compressible_encryption_is_decoded_block_by_block():
    """Outlook's own PST (version 23) encodes its blocks' data with [MS-PST] 5.1's compressible encryption
    (bCryptMethod 1): each block is decoded where its encoded signature is found, never the whole file."""
    data = bytearray(b"!BDN" + bytes(4) + b"SM" + struct.pack("<H", 23) + bytes(0x200 - 12) + bytes(0x400))
    data[0x201] = 1
    for block in (message("Encoded", FT, body="Deliver the storage devices."), message("Plain", FT)):
        data += bytes(-len(data) % 64)
        data += block.translate(pstcarve.ENCODE_COMPRESSIBLE) if "Encoded".encode("utf-16-le") in block else block
    notes = []
    found = pstcarve.read(bytes(data + bytes(64)), notes)
    assert [(m["subject"], m["how"], m["body"]) for m in found] == [("Encoded", "decoded",
                                                                     "Deliver the storage devices.")]
    assert notes == []                    # the block stored as it is in an encoded store is not one of its blocks
    assert bytes(range(256)).translate(pstcarve.ENCODE_COMPRESSIBLE).translate(pstcarve.DECODE_COMPRESSIBLE) \
        == bytes(range(256))


REAL_V23 = Path(os.environ.get("CDEXP_PST_V23", Path.home() / ".local/share/cdexp-research/pst-v23/cdexp-v23.pst"))


@pytest.mark.skipif(not REAL_V23.is_file(), reason="the real version 23 PST is not here (CDEXP_PST_V23): it holds "
                                                   "an account's address, so it is kept out of the repository")
def test_a_real_outlook_pst_its_live_messages_and_the_four_deleted():
    """A PST Outlook (Microsoft 365, Windows 11) made on 2026-12-13: 20 made-up messages, 3, 7, 11 and 15 deleted for
    good. libpff lists the 16 live ones (none, before the mailstore fix of the same day), and the unused space gives
    all 20 back, the deleted four among them."""
    from cdexp import mailstore

    data = REAL_V23.read_bytes()
    _store, live, notes = mailstore.read(data)
    assert sorted(int(m["subject"].rsplit(" ", 1)[1]) for m in live) == [n for n in range(1, 21)
                                                                          if n not in (3, 7, 11, 15)]
    assert notes == []
    carved = pstcarve.read(data, [])
    assert {int(m["subject"].rsplit(" ", 1)[1]) for m in carved} == set(range(1, 21))
    deleted = next(m for m in carved if m["subject"] == "cdexp test message 7")
    assert deleted["how"] == "decoded" and b"CDEXPV23-7" in deleted["html"]     # Outlook kept its body as HTML
    # version 23's node map: a live message's block is tied to its folder and recipient; the deleted ones' node
    # entries are in no node page left (this small PST kept no older copy of them)
    live = next(m for m in carved if m["subject"] == "cdexp test message 1")
    assert live["folder"] == "cdexp test" and len(live["recipients"]) == 1
    assert deleted["node"] is None and deleted["folder"] is None


@pytest.mark.parametrize("seed", range(40))
def test_damaged_blocks_do_not_raise(seed):
    rnd = random.Random(seed)
    block = bytearray(message("It's me", FT, body="text " * 20))
    for _ in range(rnd.randrange(1, 12)):
        block[rnd.randrange(len(block))] = rnd.randrange(256)
    pstcarve.read(store((bytes(block), seed % 2 == 0), (bytes(block[:rnd.randrange(4, len(block))]), False)), [])


def test_a_heap_whose_page_map_lies_is_refused():
    block = bytearray(message("x", FT))
    struct.pack_into("<H", block, 0, len(block) + 100)        # the page map past the block
    with pytest.raises(ValueError):
        pstcarve.Heap(bytes(block))
    block = bytearray(message("x", FT))
    map_at = struct.unpack_from("<H", block, 0)[0]
    struct.pack_into("<H", block, map_at, 0xFFFF)              # more allocations than the block holds
    with pytest.raises(ValueError):
        pstcarve.Heap(bytes(block))


def test_a_block_whose_first_bytes_look_like_a_signature_is_still_found():
    """A block of 48,364 bytes to its page map starts EC BC: the two bytes before it, with its first two, look like
    a block's signature too; the search must not let that match hide the real one."""
    pad = 0
    while True:
        block = message("It's me", FT, body="x" * pad)
        if struct.unpack_from("<H", block, 0)[0] >= 0xBCEC:
            break
        pad += 1
    assert block[:2] == b"\xec\xbc"
    assert [m["subject"] for m in pstcarve.read(store((block, False)), [])] == ["It's me"]


def test_index_levels_and_leaf_records_are_capped(monkeypatch):
    """The commit security review of 1282a71: an index level listing one HID thousands of times, and leaf records
    past the cap, were expanded before being cut."""
    records = struct.pack("<HI", 0, 3 << 5) * 3000                     # index records, all pointing at HID 3
    leaves = struct.pack("<HHI", 0x0037, pstcarve.PT_INT32, 1) * 4500  # more than MAX_PROPERTIES
    items = [struct.pack("<BBBBI", pstcarve.BTH_SIGNATURE, 2, 6, 1, 2 << 5), records, leaves]
    body, offsets = b"", [12]
    for item in items:
        body += item
        offsets.append(12 + len(body))
    block = struct.pack("<HBBI", 12 + len(body), pstcarve.HN_SIGNATURE, pstcarve.PC_SIGNATURE, 1 << 5) + bytes(4)
    block += body + struct.pack(f"<HH{len(offsets)}H", len(items), 0, *offsets)
    seen = []
    real = pstcarve._records
    monkeypatch.setattr(pstcarve, "_records", lambda heap, hid, size: seen.append(hid) or real(heap, hid, size))
    pstcarve.properties(pstcarve.Heap(block))
    assert seen == [3 << 5]                                            # the repeated HID read once


def test_a_failed_inflation_counts_what_it_inflated(monkeypatch):
    """A stream that inflates a lot and then fails counts toward the budget (the same review): the second attempt
    is refused once the first, failed, one has used it up."""
    good = zlib.compress(b"\x10\x00\xec\xbc" + bytes(300_000), 9)
    bad = bytearray(good)
    bad[-6] ^= 0xFF                                                    # damaged near its end
    stream = bytes(bad) + bytes(-len(bad) % 64)
    data = b"!BDN" + bytes(60) + stream * 3
    monkeypatch.setattr(pstcarve, "MAX_TOTAL_INFLATED", 100_000)
    notes = []
    assert list(pstcarve.blocks(data, notes)) == []
    assert any("budget" in n for n in notes)


def test_input_is_fed_in_slices_not_copied_whole(monkeypatch):
    """The commit security review of 2d52263: each step re-fed the whole remaining input (a fresh copy, up to
    1 MiB). Input now goes in slices of INPUT_STEP from a window of MAX_COMPRESSED."""
    fed = []
    real = zlib.decompressobj

    class Watch:
        def __init__(self):
            self.engine = real()

        def decompress(self, source, limit):
            fed.append(len(source))
            return self.engine.decompress(source, limit)

        def __getattr__(self, name):
            return getattr(self.engine, name)

    monkeypatch.setattr(pstcarve.zlib, "decompressobj", Watch)
    block = message("It's me", FT, body="x" * 20_000)
    import os
    noise = os.urandom(200_000)                                        # input past the stream, never fed whole
    found = list(pstcarve.blocks(store((block, True)) + noise, []))
    # random bytes hold an uncompressed candidate (two signature bytes at a 64-byte boundary) about once in 60 runs
    # of this size; read() reports no message from one (none in 400 such runs), so only the compressed one counts
    assert [how for _, how, _ in found if how == "compressed"] == ["compressed"]
    assert fed and max(fed) <= pstcarve.INPUT_STEP


# -- a deleted message's subnodes, through a stale node B-tree page (OST version 36) --------------------------------

def heap_block(client: int, items: list[bytes]) -> bytes:
    """A heap-on-node of `client` (0xBC, 0x7C) whose allocations are `items` (HIDs 1, 2, ...); the user root is HID 1."""
    body, offsets = b"", [12]
    for item in items:
        body += item
        offsets.append(12 + len(body))
    header = struct.pack("<HBBI", 12 + len(body), pstcarve.HN_SIGNATURE, client, 1 << 5) + bytes(4)
    return header + body + struct.pack(f"<HH{len(offsets)}H", len(items), 0, *offsets)


def recipient_table(rows: list[tuple[str, str, int]]) -> bytes:
    """A table context of (display name, SMTP address, recipient type) rows: three 4-byte columns, then the
    cell-existence bitmap."""
    strings, matrix = [], b""
    for name, smtp, kind in rows:
        hids = []
        for text in (name, smtp):
            strings.append(text.encode("utf-16-le"))
            hids.append((2 + len(strings)) << 5)                   # HIDs 1 and 2 are TCINFO and the rows
        matrix += struct.pack("<III", hids[0], hids[1], kind) + bytes([0xE0])   # all three present
    columns = [(0x3001, pstcarve.PT_STRING, 0, 0), (0x39FE, pstcarve.PT_STRING, 4, 1), (0x0C15, pstcarve.PT_INT32, 8, 2)]
    info = struct.pack("<BB4HIII", 0x7C, len(columns), 12, 12, 12, 13, 0, 2 << 5, 0)
    info += b"".join(struct.pack("<IHBB", kind | ident << 16, offset, 4, bit) for ident, kind, offset, bit in columns)
    return heap_block(0x7C, [info, matrix] + strings)


def sl_block(entries: list[tuple[int, int]]) -> bytes:
    return struct.pack("<BBHI", 0x02, 0, len(entries), 0) + b"".join(struct.pack("<QQQ", nid, bid, 0)
                                                                     for nid, bid in entries)


def node_page(entries: list[tuple[int, int, int, int]]) -> bytes:
    page = bytearray(4096)
    for i, (nid, bid_data, bid_sub, parent) in enumerate(entries):
        struct.pack_into("<QQQI", page, 32 * i, nid, bid_data, bid_sub, parent)
    struct.pack_into("<HHBB", page, 4056, len(entries), 126, 32, 0)
    page[4072] = page[4073] = 0x81
    return bytes(page)


def ost4k(blocks: list[tuple[int, bytes, bool]], pages: list[bytes]) -> bytes:
    """An OST version 36: a header, node pages at 4 KiB boundaries, then each block in 512-byte steps with its
    footer (stored size, signature, CRC, BID, 2, inflated size, 0); compressed with zlib where asked."""
    out = bytearray(b"!BDN" + bytes(4) + b"SO" + struct.pack("<H", 36) + bytes(4096 - 12))
    for page in pages:
        out += page
    for bid, data, compressed in blocks:
        stored = zlib.compress(data) if compressed else data
        size = (len(stored) + 24 + 511) // 512 * 512
        out += stored + bytes(size - len(stored) - 24) + struct.pack("<HHIQHHI", len(stored), 0, 0, bid, 2,
                                                                         len(data), 0)
    return bytes(out + bytes(512))


HTML = b"<html><body><p>Use links below, <b>here</b>.</p></body></html>"


def deleted_message(*, with_sl=True):
    props = {0x001A: (pstcarve.PT_STRING, "IPM.Note"), 0x0037: (pstcarve.PT_STRING, "\x01\x00It's me"),
             0x0C1A: (pstcarve.PT_STRING, "iaman"), 0x0039: (pstcarve.PT_TIME, FT), 0x3007: (pstcarve.PT_TIME, FT),
             0x1013: ("subnode", None)}                              # its HTML body in a subnode
    msg = property_block(props).replace(struct.pack("<HHI", 0x1013, pstcarve.PT_STRING, 0x2B),
                                         struct.pack("<HHI", 0x1013, pstcarve.PT_BINARY, 0x847F))
    blocks = [(0x4B70, msg, True), (0x4A40, HTML, False),
              (0x4AE8, recipient_table([("spy", "spy@example.org", 1)]), True)]
    if with_sl:
        blocks.append((0x4B36, sl_block([(0x692, 0x4AE8), (0x847F, 0x4A40)]), False))
    return ost4k(blocks, [node_page([(0x2015E4, 0x4B70, 0x4B36, 0x21C2)])])


def test_a_deleted_messages_body_and_recipients_come_through_a_stale_node_page():
    found = [m for m in pstcarve.read(deleted_message(), []) if m["subject"] == "It's me"]
    assert len(found) == 1
    m = found[0]
    assert (m["node"], m["parent"], m["missing"]) == (0x2015E4, 0x21C2, [])
    assert m["html"] == HTML
    (out,) = pstcarve.as_messages([m], bodies=True, folders={0x21C2: "/Top/Sent Items"})
    assert out["recipients"] == [{"name": "spy", "address": "spy@example.org", "type": "to"}]
    assert out["body_format"] == "html" and "Use links below" in out["body"]
    assert "in /Top/Sent Items when the stale node entry" in out["note"] and "not recovered" not in out["note"]


def test_an_overwritten_subnode_block_is_named():
    (m,) = [m for m in pstcarve.read(deleted_message(with_sl=False), []) if m["subject"] == "It's me"]
    (out,) = pstcarve.as_messages([m])
    assert out["recipients"] == [] and out["body"] is None
    assert "not recovered: its subnode block (overwritten)" in out["note"]


def node_page_23(entries: list[tuple[int, int, int, int]]) -> bytes:
    """A version 23 node B-tree leaf page: 512 bytes, 15 entries of 32 at most, ptype 0x81 twice at 496."""
    page = bytearray(512)
    for i, (nid, bid_data, bid_sub, parent) in enumerate(entries):
        struct.pack_into("<QQQI", page, 32 * i, nid, bid_data, bid_sub, parent)
    struct.pack_into("<BBBB", page, 488, len(entries), 15, 32, 0)
    page[496] = page[497] = 0x81
    return bytes(page)


def encode_cyclic(data: bytes, bid: int) -> bytes:
    """pstcarve.decode_cyclic's inverse, step by step: what Outlook writes under high encryption."""
    inverse = lambda table: bytes(table.index(b) for b in range(256))           # noqa: E731
    h1, h2 = inverse(pstcarve.CYCLIC_HIGH1), inverse(pstcarve.CYCLIC_HIGH2)
    key = bid & 0xFFFFFFFF
    salt = ((key >> 16) ^ key) & 0xFFFF
    out = bytearray()
    for byte in data:
        low, high = salt & 0xFF, (salt >> 8) & 0xFF
        z = h2[(pstcarve.ENCODE_COMPRESSIBLE[(byte + low) & 0xFF] + high) & 0xFF]
        out.append((h1[(z - high) & 0xFF] - low) & 0xFF)
        salt = (salt + 1) & 0xFFFF
    return bytes(out)


def pst23(blocks: list[tuple[int, bytes]], pages: list[bytes], crypt: int = 1) -> bytes:
    """A PST version 23 with compressible encryption: a header, node pages at 512-byte boundaries, then each block
    padded to 64 bytes with its trailer (cb, wSig: its offset and BID folded, CRC, BID); a data block's bytes encoded,
    an internal block's (BID bit 2) not ([MS-PST] 2.2.2.8)."""
    out = bytearray(b"!BDN" + bytes(4) + b"SM" + struct.pack("<H", 23) + bytes(0x200 - 12) + bytes(0x200))
    out[0x201] = crypt
    for page in pages:
        out += page
    for bid, data in blocks:
        start = len(out)
        stored = data if bid & 2 else data.translate(pstcarve.ENCODE_COMPRESSIBLE) if crypt == 1 else \
            encode_cyclic(data, bid)
        total = (len(stored) + 16 + 63) // 64 * 64
        mixed = start ^ bid
        out += stored + bytes(total - len(stored) - 16) + struct.pack("<HHIQ", len(stored),
                                                                        ((mixed >> 16) ^ mixed) & 0xFFFF, 0, bid)
    return bytes(out + bytes(64))


def test_a_version_23_pst_s_node_map_reaches_a_message_s_recipients_and_body():
    """Version 23's own layout ([MS-PST]): 512-byte node pages and 16-byte block trailers. A message block found in
    the unused space is tied to its node entry, and through its subnode block (internal, not encoded) to its
    recipients and HTML body (data blocks, encoded)."""
    props = {0x001A: (pstcarve.PT_STRING, "IPM.Note"), 0x0037: (pstcarve.PT_STRING, "\x01\x00It's me"),
             0x0039: (pstcarve.PT_TIME, FT), 0x3007: (pstcarve.PT_TIME, FT), 0x1013: ("subnode", None)}
    msg = property_block(props).replace(struct.pack("<HHI", 0x1013, pstcarve.PT_STRING, 0x2B),
                                         struct.pack("<HHI", 0x1013, pstcarve.PT_BINARY, 0x847F))
    data = pst23([(0x4B70, msg), (0x4A40, HTML), (0x4AE8, recipient_table([("spy", "spy@example.org", 1)])),
                  (0x4B36, sl_block([(0x692, 0x4AE8), (0x847F, 0x4A40)]))],
                 [node_page_23([(0x2015E4, 0x4B70, 0x4B36, 0x21C2)])])
    (m,) = [m for m in pstcarve.read(data, []) if m["subject"] == "It's me"]
    assert (m["how"], m["node"], m["parent"], m["missing"]) == ("decoded", 0x2015E4, 0x21C2, [])
    assert m["html"] == HTML
    (out,) = pstcarve.as_messages([m], bodies=True)
    assert out["recipients"] == [{"name": "spy", "address": "spy@example.org", "type": "to"}]
    # a trailer whose wSig is not its offset's and BID's is not a block: the message's node is not reached
    broken = bytearray(data)
    at = broken.index(struct.pack("<Q", 0x4B70), 0x600) - 8    # past the node page: the message block's trailer
    broken[at + 2] ^= 0xFF
    (m,) = [m for m in pstcarve.read(bytes(broken), []) if m["subject"] == "It's me"]
    assert m["node"] is None


@pytest.mark.parametrize("seed", range(30))
def test_damaged_maps_do_not_raise(seed):
    rnd = random.Random(seed)
    data = bytearray(deleted_message())
    for _ in range(rnd.randrange(1, 40)):
        data[rnd.randrange(16, len(data))] = rnd.randrange(256)
    for m in pstcarve.read(bytes(data), []):
        pstcarve.as_messages([m])


def test_values_read_through_subnodes_are_bounded_in_all(monkeypatch):
    monkeypatch.setattr(pstcarve, "MAX_TOTAL_VALUES", 10)
    (m,) = [m for m in pstcarve.read(deleted_message(), []) if m["subject"] == "It's me"]
    assert m["html"] is None                      # the budget was spent before the body could be read


def test_a_cycle_of_subnode_blocks_ends(monkeypatch):
    """The commit security review of be3aa0e: an SI block naming itself was read again and again."""
    cyclic = struct.pack("<BBHI", 0x02, 1, 2, 0) + struct.pack("<QQ", 1, 0x10) + struct.pack("<QQ", 2, 0x10)
    store = pstcarve.Store(ost4k([(0x10, cyclic, False)], []), [])
    read = []
    real = store.block
    monkeypatch.setattr(store, "block", lambda bid: read.append(bid) or real(bid))
    assert store.subnodes(0x10) == {} and read == [0x10]


def test_table_cells_are_capped_and_charged(monkeypatch):
    heap = pstcarve.Heap(recipient_table([("a", "a@x", 1)] * 50))
    monkeypatch.setattr(pstcarve, "MAX_CELLS", 6)
    assert len(pstcarve.table(heap)) == 2                          # three cells a row
    monkeypatch.setattr(pstcarve, "MAX_CELLS", 65536)
    spent = []
    assert len(pstcarve.table(heap, charge=lambda n: spent.append(n) or len(spent) < 5)) == 2
    doubled = bytearray(recipient_table([("a", "a@x", 1)]))
    info_at = struct.unpack_from("<H", doubled, 12)[0]           # TCINFO is the first allocation, at offset 12
    struct.pack_into("<HBB", doubled, 12 + 22 + 8 + 4, 0, 4, 0)  # the second column described as the first
    with pytest.raises(ValueError, match="twice"):
        pstcarve.table(pstcarve.Heap(bytes(doubled)))


def test_the_indexes_are_capped(monkeypatch):
    monkeypatch.setattr(pstcarve, "MAX_BLOCKS", 1)
    notes = []
    store = pstcarve.Store(deleted_message(), notes)
    assert len(store.blocks) == 1 and any("blocks: the rest" in n for n in notes)


def test_a_block_cut_short_is_not_recovered():
    """The zlib truncation audit (2026-10-24): a compressed block whose stream was cut short, lost its Adler-32, or
    inflated to less than its footer says was returned as the block."""
    data = bytes(range(256)) * 8
    stream = zlib.compress(data)
    for raw, inflated, ok in ((stream, len(data), True), (stream[:-4], len(data), False),
                              (stream[: len(stream) // 2], len(data), False), (stream, len(data) + 100, False)):
        found = pstcarve.Store(raw, [])                                 # not an OST: no blocks found, set by hand
        found.blocks[4] = (0, len(raw), inflated)
        assert (found.block(4) == data) if ok else found.block(4) is None


def test_a_pst_with_high_encryption_is_decoded_block_by_block_through_its_map():
    """Outlook's high encryption ([MS-PST] 5.2, bCryptMethod 2): each data block's bytes keyed by its BID, so its
    blocks are taken from the block map (known by their trailers) and decoded there; the message, its recipients and
    its body come back as under compressible encryption."""
    assert pstcarve.decode_cyclic(encode_cyclic(bytes(range(256)) * 3, 0xABCD1234), 0xABCD1234) == \
        bytes(range(256)) * 3
    props = {0x001A: (pstcarve.PT_STRING, "IPM.Note"), 0x0037: (pstcarve.PT_STRING, "\x01\x00It's me"),
             0x0039: (pstcarve.PT_TIME, FT), 0x3007: (pstcarve.PT_TIME, FT), 0x1013: ("subnode", None)}
    msg = property_block(props).replace(struct.pack("<HHI", 0x1013, pstcarve.PT_STRING, 0x2B),
                                         struct.pack("<HHI", 0x1013, pstcarve.PT_BINARY, 0x847F))
    data = pst23([(0x4B70, msg), (0x4A40, HTML), (0x4AE8, recipient_table([("spy", "spy@example.org", 1)])),
                  (0x4B36, sl_block([(0x692, 0x4AE8), (0x847F, 0x4A40)]))],
                 [node_page_23([(0x2015E4, 0x4B70, 0x4B36, 0x21C2)])], crypt=2)
    assert b"spy@example.org".decode().encode("utf-16-le") not in data          # stored encoded
    notes = []
    (m,) = [m for m in pstcarve.read(data, notes) if m["subject"] == "It's me"]
    assert (m["how"], m["node"], m["missing"]) == ("decoded", 0x2015E4, []) and m["html"] == HTML
    (out,) = pstcarve.as_messages([m], bodies=True)
    assert out["recipients"] == [{"name": "spy", "address": "spy@example.org", "type": "to"}]
    assert not any("encrypted" in n for n in notes)
    # bounded as the other scans are (the commit security review of e6af7dc4): the bytes decoded count against the
    # budget, and the scan stops at it, said

    budget = pstcarve.MAX_TOTAL_INFLATED
    try:
        pstcarve.MAX_TOTAL_INFLATED = 100
        notes = []
        assert [m for m in pstcarve.read(data, notes) if m["subject"] == "It's me"] == []
        assert any("budget of bytes decoded" in n for n in notes)
    finally:
        pstcarve.MAX_TOTAL_INFLATED = budget


def test_carved_messages_with_odd_senders_or_no_times_are_neither_lost_nor_merged():
    """The engineering review's D-415 (2026-12-15): a sender address of another property kind (bytes) made
    as_messages raise; carved messages with the same subject and no times were merged into one row; and a carved
    message with no creation time was hidden by any live message with its subject and none either. A time matches
    only when it is there."""
    from cdexp import pstcarve

    (real,) = [m for m in pstcarve.read(deleted_message(), []) if m["subject"] == "It's me"]
    (row,) = pstcarve.as_messages([dict(real, sender_email=b"/o=x", sender_smtp=b"x@y")])
    assert row["sender"] is None or isinstance(row["sender"], (str, list, dict))
    a = {"subject": "Hi", "created": None, "submitted": None, "offset": 100}
    b = {"subject": "Hi", "created": None, "submitted": None, "offset": 900}
    assert [m["offset"] for m in pstcarve.unaccounted([a, b], [])] == [100, 900]
    live = [{"subject": "Hi", "created": None, "submitted": None}]
    assert [m["offset"] for m in pstcarve.unaccounted([a], live)] == [100]
    timed = {"subject": "Hi", "created": 5, "submitted": None, "offset": 300}
    assert pstcarve.unaccounted([timed], [{"subject": "Hi", "created": 5, "submitted": None}]) == []


def _shared_value_store(messages, properties, last):
    """`messages` messages whose `properties` properties all name one value of 4 blocks and then the block `last`."""
    base = {0x001A: (pstcarve.PT_STRING, "IPM.Note"), 0x0039: (pstcarve.PT_TIME, FT)}
    base.update({0x7000 + i: (pstcarve.PT_INT32, 0x847F) for i in range(properties)})
    blocks = [(0x10000 + 4 * k, bytes(4000)) for k in range(4)]
    names = [0x10000 + 4 * k for k in range(4)] + [last]
    blocks.append((0x20002, bytes([1, 1]) + struct.pack("<HI", 5, 16001) + struct.pack("<5Q", *names)))
    for i in range(messages):
        raw = property_block({**base, 0x0037: (pstcarve.PT_STRING, f"m{i}")})
        blocks.append((0x30000 + 4 * i, raw.replace(struct.pack("<HI", pstcarve.PT_INT32, 0x847F),
                                                    struct.pack("<HI", pstcarve.PT_BINARY, 0x847F))))
    blocks.append((0x20006, sl_block([(0x847F, 0x20002)])))
    entries = [(0x2015E4 + 32 * i, 0x30000 + 4 * i, 0x20006, 0x21C2) for i in range(messages)]
    return pst23(blocks, [node_page_23(entries)])


def test_a_value_with_a_missing_block_is_not_read_again_for_each_property(monkeypatch):
    """A value whose last block is gone was read whole, and dropped, for each property naming it, and never counted:
    15 messages of 200 properties took 23 s, and more made it run without end."""
    calls = []
    real = pstcarve.Store.block
    monkeypatch.setattr(pstcarve.Store, "block", lambda self, bid: calls.append(bid) or real(self, bid))
    notes = []
    found = pstcarve.read(_shared_value_store(3, 40, 0xDEAD0), notes)
    assert len(found) == 3 and not any("not read: past" in n for n in notes)
    assert calls.count(0x20002) == 1 and not calls.count(0x10000)
    # and one whose last block is there but cannot be read: tried once, and counted
    monkeypatch.setattr(pstcarve.Store, "block", lambda self, bid: None if bid == 0x1000C else
                        calls.append(bid) or real(self, bid))
    calls.clear()
    stores = []
    init = pstcarve.Store.__init__
    monkeypatch.setattr(pstcarve.Store, "__init__", lambda self, *a: stores.append(self) or init(self, *a))
    assert len(pstcarve.read(_shared_value_store(3, 40, 0x10000), [])) == 3
    assert calls.count(0x10000) == 1 and stores[0].values >= 12000


def test_a_spent_budget_of_values_is_said(monkeypatch):
    """A message whose body was not read for the budget said "not recovered", as an overwritten one does."""
    notes = []
    pstcarve.read(_shared_value_store(2, 40, 0x10000), notes)
    assert not any("may be in the file" in n for n in notes)
    monkeypatch.setattr(pstcarve, "MAX_TOTAL_VALUES", 50_000)
    pstcarve.read(_shared_value_store(2, 40, 0x10000), notes)
    assert any("not read: past the most read of a store" in n and "may be in the file" in n for n in notes)
