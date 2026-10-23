"""Outlook messages in a PST or OST's unused space: the property blocks of messages that were deleted, or of older
copies, which the store no longer points to but has not overwritten.

Every data block a store keeps is looked for, wherever it is: Outlook 2013's OST (version 36, 4 KiB pages) keeps
most blocks zlib-compressed, each starting on a 64-byte boundary; other blocks are kept as they are. A block that
is a heap-on-node ([MS-PST] 2.3.1: the page map offset, signature 0xEC) holding a property context (client signature
0xBC) is decoded: its BTH of properties ([MS-PST] 2.3.2, 2.3.3), each value in the heap or, for a value too large
for it, in a subnode this block alone cannot reach (named, not read). A message is a property context with a message
class (PR_MESSAGE_CLASS, `IPM.Note`, ...). The caller sets aside those the store's live messages account for.

The layout of version 36's 4 KiB pages and compressed blocks is libpff's (Joachim Metz's "Personal Folder File
(PFF) format", libyal); the heap, BTH and property context are Microsoft's [MS-PST]. A store whose blocks are
encrypted ([MS-PST] bCryptMethod 1 or 2, usual in a PST) is not scanned here: its raw blocks would need decoding
first, and a note says so.
"""

from __future__ import annotations

import re
import struct
import zlib

MAX_STORE = 2 << 30
MAX_INFLATED = 128 << 10        # bytes a compressed block may inflate to (a heap's page map offset is 16 bits)
MAX_COMPRESSED = 72 << 10       # bytes of input a compressed block is read from
INPUT_STEP = 4 << 10            # bytes of input fed at a time
MAX_INFLATE_ATTEMPTS = 500_000  # zlib headers tried
INFLATE_STEP = 4 << 10          # bytes inflated at a time: at most this much of a failing attempt goes uncounted
MAX_TOTAL_INFLATED = 512 << 20  # bytes inflated and fed in all
MAX_RAW_BLOCKS = 500_000        # uncompressed heap-on-node candidates looked at
MAX_LEVELS = 8                  # BTH index levels followed
MAX_PROPERTIES = 4096
MAX_TEXT = 1 << 20              # characters of a string value kept
FILETIME_EPOCH = 116_444_736_000_000_000

ZLIB_HEADER = re.compile(rb"\x78[\x01\x5e\x9c\xda]")
RAW_PC = re.compile(rb"(?s)(?=..\xec\xbc)")  # a heap-on-node holding a property context, as stored (overlapping)
HN_SIGNATURE, PC_SIGNATURE, BTH_SIGNATURE = 0xEC, 0xBC, 0xB5
PT_INT16, PT_INT32, PT_BOOL, PT_INT64, PT_TIME = 0x02, 0x03, 0x0B, 0x14, 0x40
PT_STRING, PT_STRING8, PT_BINARY = 0x1F, 0x1E, 0x102
FIXED_INLINE = {PT_INT16: 2, PT_INT32: 4, PT_BOOL: 1, 0x04: 4, 0x0A: 4}   # values kept in the record itself

# The properties of a message read here ([MS-OXPROPS] ids)
MESSAGE = {0x001A: "message_class", 0x0037: "subject", 0x0070: "conversation_topic", 0x0C1A: "sender",
           0x0C1F: "sender_email", 0x5D01: "sender_smtp", 0x0042: "sent_representing", 0x5D02: "sent_representing_smtp",
           0x0E04: "display_to", 0x0E03: "display_cc", 0x0E02: "display_bcc", 0x0039: "submitted", 0x0E06: "delivered",
           0x3007: "created", 0x3008: "modified", 0x1000: "body", 0x1035: "internet_message_id", 0x0E08: "size"}


# Outlook's own hidden items (configuration, navigation links, rules), not mail a person wrote or received
HIDDEN_CLASSES = ("IPM.CONFIGURATION.", "IPM.MICROSOFT.", "IPM.EXTENDEDRULE.", "IPM.MESSAGEMANAGER",
                  "IPM.RULEORGANIZER", "IPM.AGGREGATION")


def _u16(data, at):
    return struct.unpack_from("<H", data, at)[0]


def _u32(data, at):
    return struct.unpack_from("<I", data, at)[0]


class Heap:
    """A heap-on-node in one block: its allocations by HID ([MS-PST] 2.3.1)."""

    def __init__(self, block: bytes):
        if len(block) < 12 or block[2] != HN_SIGNATURE:
            raise ValueError("not a heap-on-node")
        self.block = block
        self.client = block[3]
        self.user_root = _u32(block, 4)
        map_at = _u16(block, 0)
        if map_at + 4 > len(block):
            raise ValueError("its page map is past the block")
        count = _u16(block, map_at)
        if map_at + 4 + 2 * (count + 1) > len(block):
            raise ValueError("its page map's offsets are past the block")
        self.offsets = struct.unpack_from(f"<{count + 1}H", block, map_at + 4)
        if any(b < a for a, b in zip(self.offsets, self.offsets[1:])) or self.offsets[-1] > map_at:
            raise ValueError("its allocations are out of order")

    def get(self, hid: int) -> bytes | None:
        """An allocation of this block, or None (a HID of another block, or a NID: a subnode)."""
        if hid & 0x1F or hid >> 16:
            return None
        index = (hid >> 5) & 0x7FF
        if not 1 <= index < len(self.offsets):
            return None
        return self.block[self.offsets[index - 1]:self.offsets[index]]


def _records(heap: Heap, hid: int, size: int, depth: int = 0):
    """The BTH's leaf records under `hid`, through its index levels (each record `size` bytes)."""
    raw = heap.get(hid)
    if raw is None:
        return
    for at in range(0, len(raw) - size + 1, size):
        yield raw[at:at + size]


def properties(heap: Heap) -> dict:
    """{property id: (type, value or None, where)} of a property context: where is "heap" or "subnode" (a value kept
    in a subnode, which this block alone cannot reach)."""
    header = heap.get(heap.user_root)
    if header is None or len(header) < 8 or header[0] != BTH_SIGNATURE:
        raise ValueError("no BTH header")
    key_size, entry_size, levels, root = header[1], header[2], header[3], _u32(header, 4)
    if key_size != 2 or entry_size != 6 or levels > MAX_LEVELS:
        raise ValueError("not a property context's BTH")
    hids = [root]
    for _ in range(levels):         # index levels: (key, HID of the next level) records, each HID once, capped
        nxt: dict = {}
        for hid in hids:
            raw = heap.get(hid) or b""
            for at in range(0, len(raw) - 5, 6):
                nxt.setdefault(_u32(raw, at + 2), None)
                if len(nxt) >= MAX_PROPERTIES:
                    break
            if len(nxt) >= MAX_PROPERTIES:
                break
        hids = list(nxt)
    found, visited = {}, 0
    for hid in hids:
        if visited >= MAX_PROPERTIES:
            break
        for record in _records(heap, hid, 8):
            visited += 1            # every leaf record visited counts, kept or not
            if visited > MAX_PROPERTIES:
                break
            ident, kind, value = struct.unpack("<HHI", record)
            if kind in FIXED_INLINE:
                found[ident] = (kind, value & ((1 << (8 * FIXED_INLINE[kind])) - 1), "heap")
                continue
            data = heap.get(value)
            if data is None:
                found[ident] = (kind, None, "subnode" if value & 0x1F else "another block")
                continue
            found[ident] = (kind, _decode(kind, data), "heap")
    return found


def _decode(kind: int, data: bytes):
    if kind in (PT_INT64,) and len(data) >= 8:
        return struct.unpack_from("<q", data)[0]
    if kind == PT_TIME and len(data) >= 8:
        value = struct.unpack_from("<Q", data)[0]
        return (value - FILETIME_EPOCH) * 100 if FILETIME_EPOCH < value < 0x7FFFFFFFFFFFFFFF else None
    if kind == PT_STRING:
        return data[:2 * MAX_TEXT].decode("utf-16-le", "replace")
    if kind == PT_STRING8:
        return data[:MAX_TEXT].decode("cp1252", "replace")
    return data[:MAX_TEXT]


def _subject(text):
    """A subject as [MS-PST] keeps it: a leading U+0001 and a character giving the prefix's length ("RE: ")."""
    if isinstance(text, str) and len(text) >= 2 and text[0] == "\x01":
        return text[2:]
    return text


def blocks(data: bytes, notes: list):
    """(offset, how, block) of every heap-on-node block found: inflated from zlib at 64-byte boundaries, or as it is."""
    attempts = inflated = raw = 0
    view = memoryview(data)
    for match in ZLIB_HEADER.finditer(data):
        at = match.start()
        if at % 64:
            continue
        if attempts >= MAX_INFLATE_ATTEMPTS or inflated >= MAX_TOTAL_INFLATED:
            notes.append("the unused-space scan stopped at its budget of compressed blocks: the rest was not looked at")
            break
        attempts += 1
        engine, out = zlib.decompressobj(), bytearray()
        pos, end, pending = at, min(at + MAX_COMPRESSED, len(data)), b""
        try:            # small input slices of a view, small output steps, each counted before the next can fail
            while not engine.eof:
                if pending:
                    source = pending
                elif pos < end:
                    source = view[pos:min(pos + INPUT_STEP, end)]
                    pos += len(source)
                else:
                    break
                step = engine.decompress(source, INFLATE_STEP)
                pending = engine.unconsumed_tail          # at most INPUT_STEP bytes
                out += step
                inflated += len(step) + len(source) - len(pending)
                if len(out) >= MAX_INFLATED or inflated >= MAX_TOTAL_INFLATED or \
                        (len(out) >= 3 and out[2] != HN_SIGNATURE):
                    break
        except zlib.error:
            continue
        if not engine.eof or len(out) < 12 or out[2] != HN_SIGNATURE:
            continue
        yield at, "compressed", bytes(out)
    for match in RAW_PC.finditer(data):
        at = match.start()
        if at % 64 or at + 12 > len(data):
            continue
        raw += 1
        if raw > MAX_RAW_BLOCKS:
            notes.append("the unused-space scan stopped at its budget of uncompressed blocks")
            break
        end = _u16(data, at)
        if end < 12:
            continue
        count = _u16(data, at + end) if at + end + 2 <= len(data) else 0
        yield at, "as stored", data[at:at + end + 4 + 2 * (count + 1)]


def read(data: bytes, notes: list) -> list[dict]:
    """The messages whose property blocks are in the store's bytes, live or not (the caller compares)."""
    if data[:4] != b"!BDN":
        return []
    if len(data) > 0x201 and data[0x201] not in (0,) and _u16(data, 10) >= 23:
        notes.append(f"the store's blocks are encrypted (bCryptMethod {data[0x201]}): its unused space is not scanned")
        return []
    found, hidden = [], 0
    for at, how, block in blocks(data, notes):
        try:
            heap = Heap(block)
            if heap.client != PC_SIGNATURE:
                continue
            props = properties(heap)
        except (ValueError, struct.error):
            continue
        message_class = props.get(0x001A, (None, None, None))[1]
        if not isinstance(message_class, str) or not message_class.upper().startswith("IPM."):
            continue
        if message_class.upper().startswith(HIDDEN_CLASSES):
            hidden += 1
            continue
        row = {"offset": at, "how": how, "subnodes": sorted(MESSAGE.get(i, f"0x{i:04X}") for i, (_, v, where)
                                                              in props.items() if v is None and i in MESSAGE)}
        for ident, name in MESSAGE.items():
            value = props.get(ident, (None, None, None))[1]
            row[name] = _subject(value) if name == "subject" else value
        found.append(row)
    if hidden:
        notes.append(f"{hidden} property block(s) of Outlook's hidden items (configuration, navigation links, rules) "
                     f"in the store's bytes are not listed")
    return found


def as_messages(carved: list[dict], bodies: bool = False) -> list[dict]:
    """Carved messages in the shape mailstore gives live ones."""
    out = []
    for m in carved:
        email, smtp = m.get("sender_email"), m.get("sender_smtp") or m.get("sent_representing_smtp")
        body = m.get("body") if isinstance(m.get("body"), str) else None
        missing = [name for name in m.get("subnodes") or [] if name in ("body", "display_to", "subject")]
        if body is None and "body" not in missing:
            missing.append("body")
        out.append({"folder": "(unused space)", "orphan": True, "identifier": None, "subject": m.get("subject"),
                    "sender": m.get("sender") or m.get("sent_representing"), "sender_address": smtp or email,
                    "sender_exchange_dn": email if email and email != smtp and email.startswith("/") else None,
                    "display_to": m.get("display_to"), "display_cc": m.get("display_cc"), "recipients": [],
                    "delivered": m.get("delivered"), "submitted": m.get("submitted"), "created": m.get("created"),
                    "modified": m.get("modified"), "conversation_topic": m.get("conversation_topic"),
                    "attachments": [], "body_format": "plain" if body is not None else None,
                    "body_length": len(body) if body is not None else None,
                    "body_preview": " ".join(body[:480].split())[:120] or None if body is not None else None,
                    "body": body if bodies else None,
                    "note": f"recovered from the store's unused space: the block at offset {m['offset']} "
                            f"({m['how']}), which no folder points to (a message deleted, or an older copy of one); "
                            f"{m.get('message_class')}" + (f"; not in this block: {', '.join(missing)}" if missing
                                                           else "")})
    return out


def unaccounted(carved: list[dict], live: list[dict]) -> list[dict]:
    """The carved messages no live message accounts for (by subject and creation or submit time), each once (the
    copy with the most properties)."""
    def key_of(m):
        return (m.get("subject") or "", m.get("created"), m.get("submitted"))
    live_keys = set()
    for m in live:
        live_keys.add((m.get("subject") or "", m.get("created")))
        live_keys.add((m.get("subject") or "", m.get("submitted")))
    best: dict = {}
    for m in carved:
        if (m.get("subject") or "", m.get("created")) in live_keys or \
                (m.get("subject") or "", m.get("submitted")) in live_keys and m.get("submitted") is not None:
            continue
        key = key_of(m)
        filled = sum(v is not None for v in m.values())
        if key not in best or filled > best[key][0]:
            best[key] = (filled, m)
    return [m for _, m in sorted(best.values(), key=lambda fm: fm[1]["offset"])]
