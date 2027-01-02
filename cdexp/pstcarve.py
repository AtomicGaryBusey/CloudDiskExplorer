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

from . import ansi, codepages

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
# [MS-PST] 5.1, NDB_CRYPT_PERMUTE ("compressible encryption", bCryptMethod 1, a PST's usual): each byte of a data
# block replaced through a fixed table. Its decoding table (mpbbCrypt's third 256 bytes; the same as libpff's
# libpff_encryption_compressible), applied with bytes.translate. The file's own pages and block trailers are not
# encoded, only blocks' data.
DECODE_COMPRESSIBLE = (
    b"\x47\xf1\xb4\xe6\x0b\x6a\x72\x48\x85\x4e\x9e\xeb\xe2\xf8\x94\x53"
    b"\xe0\xbb\xa0\x02\xe8\x5a\x09\xab\xdb\xe3\xba\xc6\x7c\xc3\x10\xdd"
    b"\x39\x05\x96\x30\xf5\x37\x60\x82\x8c\xc9\x13\x4a\x6b\x1d\xf3\xfb"
    b"\x8f\x26\x97\xca\x91\x17\x01\xc4\x32\x2d\x6e\x31\x95\xff\xd9\x23"
    b"\xd1\x00\x5e\x79\xdc\x44\x3b\x1a\x28\xc5\x61\x57\x20\x90\x3d\x83"
    b"\xb9\x43\xbe\x67\xd2\x46\x42\x76\xc0\x6d\x5b\x7e\xb2\x0f\x16\x29"
    b"\x3c\xa9\x03\x54\x0d\xda\x5d\xdf\xf6\xb7\xc7\x62\xcd\x8d\x06\xd3"
    b"\x69\x5c\x86\xd6\x14\xf7\xa5\x66\x75\xac\xb1\xe9\x45\x21\x70\x0c"
    b"\x87\x9f\x74\xa4\x22\x4c\x6f\xbf\x1f\x56\xaa\x2e\xb3\x78\x33\x50"
    b"\xb0\xa3\x92\xbc\xcf\x19\x1c\xa7\x63\xcb\x1e\x4d\x3e\x4b\x1b\x9b"
    b"\x4f\xe7\xf0\xee\xad\x3a\xb5\x59\x04\xea\x40\x55\x25\x51\xe5\x7a"
    b"\x89\x38\x68\x52\x7b\xfc\x27\xae\xd7\xbd\xfa\x07\xf4\xcc\x8e\x5f"
    b"\xef\x35\x9c\x84\x2b\x15\xd5\x77\x34\x49\xb6\x12\x0a\x7f\x71\x88"
    b"\xfd\x9d\x18\x41\x7d\x93\xd8\x58\x2c\xce\xfe\x24\xaf\xde\xb8\x36"
    b"\xc8\xa1\x80\xa6\x99\x98\xa8\x2f\x0e\x81\x65\x73\xe4\xc2\xa2\x8a"
    b"\xd4\xe1\x11\xd0\x08\x8b\x2a\xf2\xed\x9a\x64\x3f\xc1\x6c\xf9\xec")
ENCODE_COMPRESSIBLE = bytes(DECODE_COMPRESSIBLE.index(b) for b in range(256))
# [MS-PST] 5.2, NDB_CRYPT_CYCLIC ("high encryption", bCryptMethod 2): a block's data decoded byte by byte through the
# three tables, with a 16-bit salt made from the block's BID (its low 32 bits) that rises by one each byte; the
# tables and the order they are applied in are as libpff applies them (libpff_encryption.c, high1 and high2)
CYCLIC_HIGH1 = (
    b"\x41\x36\x13\x62\xa8\x21\x6e\xbb\xf4\x16\xcc\x04\x7f\x64\xe8\x5d"
    b"\x1e\xf2\xcb\x2a\x74\xc5\x5e\x35\xd2\x95\x47\x9e\x96\x2d\x9a\x88"
    b"\x4c\x7d\x84\x3f\xdb\xac\x31\xb6\x48\x5f\xf6\xc4\xd8\x39\x8b\xe7"
    b"\x23\x3b\x38\x8e\xc8\xc1\xdf\x25\xb1\x20\xa5\x46\x60\x4e\x9c\xfb"
    b"\xaa\xd3\x56\x51\x45\x7c\x55\x00\x07\xc9\x2b\x9d\x85\x9b\x09\xa0"
    b"\x8f\xad\xb3\x0f\x63\xab\x89\x4b\xd7\xa7\x15\x5a\x71\x66\x42\xbf"
    b"\x26\x4a\x6b\x98\xfa\xea\x77\x53\xb2\x70\x05\x2c\xfd\x59\x3a\x86"
    b"\x7e\xce\x06\xeb\x82\x78\x57\xc7\x8d\x43\xaf\xb4\x1c\xd4\x5b\xcd"
    b"\xe2\xe9\x27\x4f\xc3\x08\x72\x80\xcf\xb0\xef\xf5\x28\x6d\xbe\x30"
    b"\x4d\x34\x92\xd5\x0e\x3c\x22\x32\xe5\xe4\xf9\x9f\xc2\xd1\x0a\x81"
    b"\x12\xe1\xee\x91\x83\x76\xe3\x97\xe6\x61\x8a\x17\x79\xa4\xb7\xdc"
    b"\x90\x7a\x5c\x8c\x02\xa6\xca\x69\xde\x50\x1a\x11\x93\xb9\x52\x87"
    b"\x58\xfc\xed\x1d\x37\x49\x1b\x6a\xe0\x29\x33\x99\xbd\x6c\xd9\x94"
    b"\xf3\x40\x54\x6f\xf0\xc6\x73\xb8\xd6\x3e\x65\x18\x44\x1f\xdd\x67"
    b"\x10\xf1\x0c\x19\xec\xae\x03\xa1\x14\x7b\xa9\x0b\xff\xf8\xa3\xc0"
    b"\xa2\x01\xf7\x2e\xbc\x24\x68\x75\x0d\xfe\xba\x2f\xb5\xd0\xda\x3d")
CYCLIC_HIGH2 = (
    b"\x14\x53\x0f\x56\xb3\xc8\x7a\x9c\xeb\x65\x48\x17\x16\x15\x9f\x02"
    b"\xcc\x54\x7c\x83\x00\x0d\x0c\x0b\xa2\x62\xa8\x76\xdb\xd9\xed\xc7"
    b"\xc5\xa4\xdc\xac\x85\x74\xd6\xd0\xa7\x9b\xae\x9a\x96\x71\x66\xc3"
    b"\x63\x99\xb8\xdd\x73\x92\x8e\x84\x7d\xa5\x5e\xd1\x5d\x93\xb1\x57"
    b"\x51\x50\x80\x89\x52\x94\x4f\x4e\x0a\x6b\xbc\x8d\x7f\x6e\x47\x46"
    b"\x41\x40\x44\x01\x11\xcb\x03\x3f\xf7\xf4\xe1\xa9\x8f\x3c\x3a\xf9"
    b"\xfb\xf0\x19\x30\x82\x09\x2e\xc9\x9d\xa0\x86\x49\xee\x6f\x4d\x6d"
    b"\xc4\x2d\x81\x34\x25\x87\x1b\x88\xaa\xfc\x06\xa1\x12\x38\xfd\x4c"
    b"\x42\x72\x64\x13\x37\x24\x6a\x75\x77\x43\xff\xe6\xb4\x4b\x36\x5c"
    b"\xe4\xd8\x35\x3d\x45\xb9\x2c\xec\xb7\x31\x2b\x29\x07\x68\xa3\x0e"
    b"\x69\x7b\x18\x9e\x21\x39\xbe\x28\x1a\x5b\x78\xf5\x23\xca\x2a\xb0"
    b"\xaf\x3e\xfe\x04\x8c\xe7\xe5\x98\x32\x95\xd3\xf6\x4a\xe8\xa6\xea"
    b"\xe9\xf3\xd5\x2f\x70\x20\xf2\x1f\x05\x67\xad\x55\x10\xce\xcd\xe3"
    b"\x27\x3b\xda\xba\xd7\xc2\x26\xd4\x91\x1d\xd2\x1c\x22\x33\xf8\xfa"
    b"\xf1\x5a\xef\xcf\x90\xb6\x8b\xb5\xbd\xc0\xbf\x08\x97\x1e\x6c\xe2"
    b"\x61\xe0\xc6\xc1\x59\xab\xbb\x58\xde\x5f\xdf\x60\x79\x7e\xb2\x8a")


def decode_cyclic(data: bytes, bid: int) -> bytes:
    """A block's data under high encryption, decoded with its BID's low 32 bits as the key."""
    key = bid & 0xFFFFFFFF
    salt = ((key >> 16) ^ key) & 0xFFFF
    out = bytearray(len(data))
    for i, byte in enumerate(data):
        low, high = salt & 0xFF, (salt >> 8) & 0xFF
        byte = CYCLIC_HIGH1[(byte + low) & 0xFF]
        byte = CYCLIC_HIGH2[(byte + high) & 0xFF]
        byte = DECODE_COMPRESSIBLE[(byte - high) & 0xFF]
        out[i] = (byte - low) & 0xFF
        salt = (salt + 1) & 0xFFFF
    return bytes(out)

# an encoded heap-on-node holding a property context: its signature bytes as they are stored once encoded
RAW_PC_ENCODED = re.compile(b"(?s)(?=.." + re.escape(bytes([ENCODE_COMPRESSIBLE[HN_SIGNATURE],
                                                             ENCODE_COMPRESSIBLE[PC_SIGNATURE]])) + b")")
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


def properties(heap: Heap, subnode=None) -> dict:
    """{property id: (type, value or None, where)} of a property context: where is "heap" or "subnode" (a value kept
    in a subnode: read through `subnode(nid)` when given, else None)."""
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
    found, visited, held = {}, 0, {}            # held: the bytes of texts in a code page, which another property names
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
            if data is None and value & 0x1F and subnode is not None:
                data = subnode(value)
                if data is not None:
                    found[ident] = (kind, _decode(kind, data), "subnode")
                    held[ident] = data if kind == PT_STRING8 else None
                    continue
            if data is None:
                found[ident] = (kind, None, "subnode" if value & 0x1F else "another block")
                continue
            found[ident] = (kind, _decode(kind, data), "heap")
            held[ident] = data if kind == PT_STRING8 else None
    page = codepages.number(_page(found, PR_MESSAGE_CODEPAGE)) or codepages.number(_page(found, PR_INTERNET_CPID))
    for ident, data in held.items():
        if page and data is not None:
            found[ident] = (PT_STRING8, codepages.text(data[:MAX_TEXT], page), found[ident][2])
    return found


def _page(found: dict, ident: int) -> int | None:
    value = found.get(ident, (None, None))[1]
    return value if isinstance(value, int) else None


def _decode(kind: int, data: bytes):
    if kind in (PT_INT64,) and len(data) >= 8:
        return struct.unpack_from("<q", data)[0]
    if kind == PT_TIME and len(data) >= 8:
        value = struct.unpack_from("<Q", data)[0]
        return (value - FILETIME_EPOCH) * 100 if FILETIME_EPOCH < value < 0x7FFFFFFFFFFFFFFF else None
    if kind == PT_STRING:
        return data[:2 * MAX_TEXT].decode("utf-16-le", "replace")
    if kind == PT_STRING8:
        return ansi.text(data[:MAX_TEXT])
    return data[:MAX_TEXT]


def _subject(text):
    """A subject as [MS-PST] keeps it: a leading U+0001 and a character giving the prefix's length ("RE: ")."""
    if isinstance(text, str) and len(text) >= 2 and text[0] == "\x01":
        return text[2:]
    return text


# -- the store's own maps, live and stale: which block a BID names, which node a block is (OST version 36) --------

FOOTER = struct.Struct("<HHIQHHI")     # a 4 KiB OST block's last 24 bytes: size, signature, CRC, BID, 2, inflated, 0
TRAILER_23 = struct.Struct("<HHIQ")     # a version 23 block's last 16 bytes ([MS-PST] 2.2.2.8.1): cb, wSig, CRC, BID
NODE_ENTRY = struct.Struct("<QQQI")    # a node B-tree leaf entry: nid, bidData, bidSub, nidParent
MAX_VALUE = 16 << 20                   # bytes of a value read from a subnode
MAX_TOTAL_VALUES = 256 << 20           # and in all, for every recovered message
MAX_SUBNODES = 4096
MAX_ROWS = 4096
MAX_CELLS = 65536                      # cells of one table read
MAX_BLOCKS = 1_000_000                 # blocks indexed by their footers
MAX_NODE_ENTRIES = 1_000_000           # node B-tree leaf entries indexed
NID_RECIPIENTS, NID_ATTACHMENTS = 0x692, 0x671
PR_INTERNET_CPID, PR_MESSAGE_CODEPAGE = 0x3FDE, 0x3FFD
PR_BODY, PR_HTML, PR_RTF_COMPRESSED, PR_DISPLAY_NAME = 0x1000, 0x1013, 0x1009, 0x3001


class Store:
    """A 4 KiB OST's blocks by BID, found by their footers wherever they are (in use or not), and its node B-tree's
    leaf entries, from every copy of every node page the file still holds: what libpff's format document describes
    for Outlook 2013's OST (version 36). A deleted message's own node entry is gone from the live tree, but older
    copies of the page that held it often remain."""

    def __init__(self, data: bytes, notes: list):
        self.data, self.notes = data, notes
        self.blocks: dict = {}         # bid -> (start, stored size, inflated size)
        self.at: dict = {}             # start -> bid
        self.nodes: dict = {}          # bidData -> (nid, bidSub, parent nid)
        self.by_nid: dict = {}         # nid (32 bits) -> bidData
        self.inflated = 0
        self.values = 0                # bytes read through subnodes, against MAX_TOTAL_VALUES
        self.failed: set = set()       # the BIDs of values that could not be read: never tried twice
        self.refused = 0               # blocks and values not read because a budget was spent
        self.version = _u16(data, 10) if len(data) >= 12 else 0
        self.crypt = data[0x201] if self.version == 23 and len(data) > 0x201 else 0
        self.encoded = self.crypt == 1
        if self.version == 23:
            self._index_23(data, notes)
            return
        if self.version != 36:
            return
        for end in range(1024, len(data) + 1, 512):
            size, _, _, bid, two, inflated, zero = FOOTER.unpack_from(data, end - 24)
            if two != 2 or zero or not size or size + 24 > 65536 or inflated > 65536:
                continue
            start = end - (size + 24 + 511) // 512 * 512
            if start >= 0:
                if len(self.blocks) >= MAX_BLOCKS:
                    notes.append(f"more than {MAX_BLOCKS} blocks: the rest are not indexed")
                    break
                self.blocks.setdefault(bid, (start, size, inflated))
                self.at.setdefault(start, bid)
        for page in range(0, len(data) - 4096 + 1, 512):
            if data[page + 4072] != 0x81 or data[page + 4073] != 0x81:
                continue
            count, most, size, level = struct.unpack_from("<HHBB", data, page + 4056)
            if level or size != 32 or count > most or count * size > 4056:
                continue
            if len(self.nodes) + len(self.by_nid) >= 2 * MAX_NODE_ENTRIES:
                notes.append(f"more than {MAX_NODE_ENTRIES} node entries: the rest are not indexed")
                break
            for i in range(count):
                nid, bid_data, bid_sub, parent = NODE_ENTRY.unpack_from(data, page + 32 * i)
                self.nodes.setdefault(bid_data, (nid & 0xFFFFFFFF, bid_sub, parent))
                self.by_nid.setdefault(nid & 0xFFFFFFFF, bid_data)

    def _index_23(self, data: bytes, notes: list) -> None:
        """A version 23 PST ([MS-PST] 2.2.2.7, 2.2.2.8): blocks of up to 8 KiB padded to 64 bytes, each ending in a
        16-byte trailer whose wSig is the block's offset and BID folded together (so a block is known by where it is,
        in use or not); node B-tree pages of 512 bytes (ptype 0x81), 15 leaf entries of 32 bytes at most."""
        for end in range(64, len(data) + 1, 64):
            size, sig, _, bid = TRAILER_23.unpack_from(data, end - 16)
            if not size or size + 16 > 8192:
                continue
            start = end - (size + 16 + 63) // 64 * 64
            mixed = start ^ bid
            if start < 0 or sig != ((mixed >> 16) ^ mixed) & 0xFFFF:
                continue
            if len(self.blocks) >= MAX_BLOCKS:
                notes.append(f"more than {MAX_BLOCKS} blocks: the rest are not indexed")
                break
            self.blocks.setdefault(bid, (start, size, size))
            self.at.setdefault(start, bid)
        for page in range(0, len(data) - 512 + 1, 512):
            if data[page + 496] != 0x81 or data[page + 497] != 0x81:
                continue
            count, most, size, level = struct.unpack_from("<BBBB", data, page + 488)
            if level or size != 32 or count > most or count * size > 488:
                continue
            if len(self.nodes) + len(self.by_nid) >= 2 * MAX_NODE_ENTRIES:
                notes.append(f"more than {MAX_NODE_ENTRIES} node entries: the rest are not indexed")
                break
            for i in range(count):
                nid, bid_data, bid_sub, parent = NODE_ENTRY.unpack_from(data, page + 32 * i)
                self.nodes.setdefault(bid_data, (nid & 0xFFFFFFFF, bid_sub, parent))
                self.by_nid.setdefault(nid & 0xFFFFFFFF, bid_data)

    def charge(self, size: int) -> bool:
        """Count `size` bytes read against MAX_TOTAL_VALUES; False once it is spent."""
        self.values += size
        return self.values <= MAX_TOTAL_VALUES

    def block(self, bid: int) -> bytes | None:
        """A block's data, inflated when it is compressed (bounded)."""
        found = self.blocks.get(bid)
        if found is None:
            return None
        start, size, inflated = found
        raw = self.data[start:start + size]
        if inflated == size:
            # a data block of an encoded PST is decoded; an internal one (XBLOCK, SLBLOCK: BID bit 2) never is
            if bid & 2 or not self.crypt:
                return raw
            if self.crypt == 2:
                # decoded byte by byte: counted against the bytes inflated, so a crafted store's thousands of
                # blocks cannot make it work without end (the commit security review of e6af7dc4)
                if self.inflated + len(raw) > MAX_TOTAL_INFLATED:
                    self.refused += 1
                    return None
                self.inflated += len(raw)
                return decode_cyclic(raw, bid)
            return raw.translate(DECODE_COMPRESSIBLE) if self.crypt == 1 else raw
        if self.inflated > MAX_TOTAL_INFLATED:
            self.refused += 1
            return None
        engine = zlib.decompressobj()
        try:
            out = engine.decompress(raw, inflated)
        except zlib.error:
            return None
        self.inflated += len(out)
        # the zlib truncation audit (2026-10-24): a stream cut short, or short of the size its footer gives, is not
        # recovered (it was returned as the block)
        return out if engine.eof and len(out) == inflated else None

    def value(self, bid: int) -> bytes | None:
        """A data block, or the blocks an XBLOCK lists, joined (one level; [MS-PST] 2.2.2.8.3.2). All that is read
        for it is counted, a value that then turns out not to be whole too."""
        if bid in self.failed:
            return None
        if self.values >= MAX_TOTAL_VALUES:
            self.refused += 1
            return None
        block = self.block(bid)
        if block is None or not bid & 2 or len(block) < 8 or block[0] != 0x01:
            self.values += len(block or b"")
            return block
        count, total = _u16(block, 2), _u32(block, 4)
        bids = struct.unpack_from(f"<{min(count, (len(block) - 8) // 8)}Q", block, 8)
        if not self.blocks.keys() >= set(bids):     # one is not in the file: none is read, as the value is not whole
            self.values += len(block)
            self.failed.add(bid)
            return None
        out = bytearray()
        for each in bids:
            part = self.block(each)
            spent = self.values + len(out) >= MAX_TOTAL_VALUES
            if part is None or len(out) >= MAX_VALUE or spent:
                self.refused += spent
                self.values += len(block) + len(out)
                self.failed.add(bid)
                return None
            out += part
        self.values += len(out)
        return bytes(out[:min(total, MAX_VALUE)])

    def subnodes(self, bid_sub: int) -> dict:
        """{nid (32 bits): (bidData, bidSub)} of a subnode B-tree (SL and SI blocks, [MS-PST] 2.2.2.8.3.3)."""
        found: dict = {}
        stack, seen = [bid_sub], set()
        while stack and len(found) < MAX_SUBNODES and len(seen) < MAX_SUBNODES:
            bid = stack.pop()
            if bid in seen:                 # a cycle of SI blocks
                continue
            seen.add(bid)
            block = self.block(bid)
            if block is None or len(block) < 8 or block[0] != 0x02:
                continue
            level, count = block[1], _u16(block, 2)
            size = 24 if level == 0 else 16
            for i in range(min(count, (len(block) - 8) // size)):
                nid, bid = struct.unpack_from("<QQ", block, 8 + size * i)
                if level == 0:
                    found[nid & 0xFFFFFFFF] = (bid, struct.unpack_from("<Q", block, 8 + size * i + 16)[0])
                elif len(stack) < MAX_SUBNODES:
                    stack.append(bid)
        return found


def table(heap: Heap, subnode=None, charge=None) -> list[dict]:
    """A table context's rows ([MS-PST] 2.3.4): {property id: value} each, its variable values from the heap or
    through `subnode(nid)`; MAX_CELLS cells at most, each value's bytes counted by `charge(size)` (False: stop)."""
    info = heap.get(heap.user_root)
    if info is None or len(info) < 22 or info[0] != 0x7C:
        raise ValueError("not a table context")
    columns = info[1]
    ends = struct.unpack_from("<4H", info, 2)
    rows_at = _u32(info, 14)
    described = []
    places = set()
    for i in range(columns):
        at = 22 + 8 * i
        if at + 8 > len(info):
            break
        tag, offset, size, bit = struct.unpack_from("<IHBB", info, at)
        if (offset, bit) in places:         # one cell described twice: not a table Outlook writes
            raise ValueError("a column described twice")
        places.add((offset, bit))
        described.append((tag >> 16, tag & 0xFFFF, offset, size, bit))
    matrix = heap.get(rows_at) if not rows_at & 0x1F else (subnode(rows_at) if subnode else None)
    if not matrix:
        return []
    width = ends[3]                 # rgib[TCI_bm]: where the cell-existence bitmap ends, so the row's size
    if width <= 0 or ends[2] > width:
        return []
    rows, cells = [], 0
    for at in range(0, min(len(matrix), width * MAX_ROWS) - width + 1, width):
        cells += len(described)
        if cells > MAX_CELLS:
            break
        row, present = {}, matrix[at + ends[2]:at + width]          # the bitmap: from rgib[TCI_1b]
        for ident, kind, offset, size, bit in described:
            if bit // 8 >= len(present) or not present[bit // 8] & (0x80 >> (bit % 8)) or offset + size > width:
                continue
            raw = matrix[at + offset:at + offset + size]
            if kind in FIXED_INLINE or kind in (PT_INT64, PT_TIME) and size == 8:
                number = int.from_bytes(raw, "little")
                row[ident] = _decode(kind, raw) if kind == PT_TIME else number
                continue
            hnid = int.from_bytes(raw[:4], "little")
            data = heap.get(hnid) if not hnid & 0x1F else (subnode(hnid) if subnode else None)
            if data is not None:
                if charge is not None and not charge(len(data)):
                    return rows
                row[ident] = _decode(kind, data)
        rows.append(row)
    return rows


def reader(store: Store, bid_sub: int):
    """subnode(nid) over a node's subnode B-tree: the value's bytes, or None."""
    tree = store.subnodes(bid_sub) if bid_sub else {}

    def subnode(nid):
        found = tree.get(nid & 0xFFFFFFFF)
        return store.value(found[0]) if found else None
    return tree, subnode


def node_parts(store: Store, bid: int) -> dict:
    """What a message's node still leads to: its body, recipients, attachments and folder, as far as the blocks are
    there. {} when no node entry names the block."""
    node = store.nodes.get(bid)
    if node is None:
        return {}
    nid, bid_sub, parent = node
    parts: dict = {"nid": nid, "parent": parent, "missing": []}
    if bid_sub and bid_sub not in store.blocks:
        parts["missing"].append("its subnode block (overwritten)")
        return parts
    tree, subnode = reader(store, bid_sub)
    parts["subnode"] = subnode
    for which, nid_table, key in (("recipients", NID_RECIPIENTS, "recipients"),
                                  ("attachments", NID_ATTACHMENTS, "attachments")):
        entry = tree.get(nid_table)
        if entry is None:
            continue
        data = store.value(entry[0])
        if data is None:
            parts["missing"].append(f"its {which} table's block")
            continue
        try:
            heap = Heap(data)
            inner = reader(store, entry[1])[1] if entry[1] else subnode
            parts[key] = table(heap, inner, store.charge)
        except (ValueError, struct.error):
            parts["missing"].append(f"its {which} table (damaged)")
    folder_bid = store.by_nid.get(parent)
    folder = store.block(folder_bid) if folder_bid is not None else None
    if folder is not None:
        try:
            name = properties(Heap(folder)).get(PR_DISPLAY_NAME, (None, None, None))[1]
            parts["folder"] = name if isinstance(name, str) else None
        except (ValueError, struct.error):
            pass
    return parts


def blocks(data: bytes, notes: list, encoded: bool = False):
    """(offset, how, block) of every heap-on-node block found: inflated from zlib at 64-byte boundaries, or as it is;
    `encoded` (a version 23 PST with compressible encryption): uncompressed blocks whose data is encoded, each
    decoded on its own (never the whole file: a store is up to 2 GiB)."""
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
    for match in (RAW_PC_ENCODED if encoded else RAW_PC).finditer(data):
        at = match.start()
        if at % 64 or at + 12 > len(data):
            continue
        raw += 1
        if raw > MAX_RAW_BLOCKS:
            notes.append("the unused-space scan stopped at its budget of uncompressed blocks")
            break
        head = data[at:at + 2].translate(DECODE_COMPRESSIBLE) if encoded else data[at:at + 2]
        end = _u16(head, 0)
        if end < 12 or at + end + 2 > len(data):
            continue
        tail = data[at + end:at + end + 2]
        count = _u16(tail.translate(DECODE_COMPRESSIBLE) if encoded else tail, 0)
        block = data[at:at + end + 4 + 2 * (count + 1)]
        yield at, "decoded" if encoded else "as stored", block.translate(DECODE_COMPRESSIBLE) if encoded else block


def _cyclic_blocks(store: "Store", notes: list):
    """(offset, decoded data) of each data block of a high-encrypted store's map that decodes to a heap-on-node
    holding a property context: the candidates the signature scan finds in the other stores. As bounded as that scan:
    MAX_RAW_BLOCKS candidates, and the bytes decoded counted with the bytes inflated (MAX_TOTAL_INFLATED)."""
    looked = 0
    for bid, (start, size, _inflated) in sorted(store.blocks.items(), key=lambda kv: kv[1][0]):
        if bid & 2 or size < 12:
            continue
        looked += 1
        if looked > MAX_RAW_BLOCKS:
            notes.append("the unused-space scan stopped at its budget of uncompressed blocks")
            return
        head = decode_cyclic(store.data[start:start + 4], bid)
        if head[2] == HN_SIGNATURE and head[3] == PC_SIGNATURE:
            block = store.block(bid)
            if block is None:
                if store.inflated + size > MAX_TOTAL_INFLATED:
                    notes.append("the unused-space scan stopped at its budget of bytes decoded: the rest was not "
                                 "looked at")
                    return
                continue
            yield start, block


def read(data: bytes, notes: list) -> list[dict]:
    """The messages whose property blocks are in the store's bytes, live or not (the caller compares)."""
    if data[:4] != b"!BDN":
        return []
    crypt = data[0x201] if len(data) > 0x201 and _u16(data, 10) >= 23 else 0
    if crypt not in (0, 1, 2) or crypt == 2 and _u16(data, 10) != 23:
        notes.append(f"the store's blocks are encrypted (bCryptMethod {crypt}"
                     + (", Outlook's high encryption, read here in a version 23 PST only" if crypt == 2 else "")
                     + "): its unused space is not scanned")
        return []
    found, hidden = [], 0
    store = Store(data, notes)
    # high encryption ([MS-PST] 5.2) is keyed by each block's BID, so its blocks cannot be found by an encoded
    # signature: they are taken from the block map (each known by its trailer, which gives the BID) and decoded
    found_blocks = (blocks(data, notes, encoded=crypt == 1) if crypt != 2 else
                    ((start, "decoded", block) for start, block in _cyclic_blocks(store, notes)))
    for at, how, block in found_blocks:
        try:
            heap = Heap(block)
            if heap.client != PC_SIGNATURE:
                continue
            props = properties(heap)
        except (ValueError, struct.error):
            continue
        parts = node_parts(store, store.at.get(at)) if at in store.at else {}
        if parts.get("subnode"):
            try:
                props = properties(heap, parts["subnode"])
            except (ValueError, struct.error):
                pass
        message_class = props.get(0x001A, (None, None, None))[1]
        if not isinstance(message_class, str) or not message_class.upper().startswith("IPM."):
            continue
        if message_class.upper().startswith(HIDDEN_CLASSES):
            hidden += 1
            continue
        row = {"offset": at, "how": how, "subnodes": sorted(MESSAGE.get(i, f"0x{i:04X}") for i, (_, v, where)
                                                              in props.items() if v is None and i in MESSAGE),
               "node": parts.get("nid"), "parent": parts.get("parent"), "folder": parts.get("folder"), "recipients": parts.get("recipients"),
               "attachments": parts.get("attachments"), "missing": parts.get("missing", []),
               "html": props.get(PR_HTML, (None, None, None))[1], "html_page": _page(props, PR_INTERNET_CPID),
               "rtf": props.get(PR_RTF_COMPRESSED, (None, None, None))[1]}
        for ident, name in MESSAGE.items():
            value = props.get(ident, (None, None, None))[1]
            row[name] = _subject(value) if name == "subject" else value
        found.append(row)
    if store.refused:
        notes.append(f"{store.refused} block(s) of recovered messages' bodies, recipients and attachments not read: past "
                     f"the most read of a store ({MAX_TOTAL_VALUES >> 20} MiB of values, {MAX_TOTAL_INFLATED >> 20} MiB "
                     f"decompressed). What a message then says was not recovered may be in the file")
    if hidden:
        notes.append(f"{hidden} property block(s) of Outlook's hidden items (configuration, navigation links, rules) "
                     f"in the store's bytes are not listed")
    return found


RECIPIENT_TYPES = {1: "to", 2: "cc", 3: "bcc"}


def _recipients(rows) -> list[dict]:
    """A recipient table's rows as mailstore gives them: name, address (SMTP where kept), type, Exchange DN."""
    out = []
    for row in rows or []:
        smtp, email = row.get(0x39FE), row.get(0x3003)
        kind = row.get(0x3002)
        entry = {"name": row.get(0x3001) if isinstance(row.get(0x3001), str) else None,
                 "address": smtp if isinstance(smtp, str) and smtp else email if isinstance(email, str) else None,
                 "type": RECIPIENT_TYPES.get(row.get(0x0C15))}
        if isinstance(email, str) and email != entry["address"] and (kind == "EX" or email.startswith("/")):
            entry["exchange_dn"] = email
        if any(entry.values()):
            out.append(entry)
    return out


def _attachments(rows) -> list[dict]:
    out = []
    for row in rows or []:
        name = next((row[k] for k in (0x3707, 0x3704, 0x3001) if isinstance(row.get(k), str) and row[k]), None)
        size = row.get(0x0E20)
        out.append({"name": name, "size": size if isinstance(size, int) else None})
    return out


def as_messages(carved: list[dict], bodies: bool = False, folders: dict | None = None) -> list[dict]:
    """Carved messages in the shape mailstore gives live ones; `folders` names the live folders by node ID."""
    from . import mailstore

    out = []
    for m in carved:
        # text only: a crafted or damaged property of another kind decodes to bytes, and .startswith("/") on them
        # raised (the engineering review's D-415)
        text_of = lambda v: v if isinstance(v, str) else None   # noqa: E731
        email = text_of(m.get("sender_email"))
        smtp = text_of(m.get("sender_smtp")) or text_of(m.get("sent_representing_smtp"))
        of_charset: list[str] = []
        body = m.get("body") if isinstance(m.get("body"), str) and m.get("body") else None
        form = "plain" if body is not None else None
        if body is None and isinstance(m.get("html"), (bytes, bytearray)) and m["html"]:
            body, form = mailstore.html_text(bytes(m["html"]), m.get("html_page"), of_charset), "html"
        rtf_problem = None
        if body is None and isinstance(m.get("rtf"), (bytes, bytearray)) and m["rtf"]:
            # compressed RTF ([MS-OXRTFCP]), decompressed here: libpff does not for a carved message (rtfcomp)
            from . import rtfcomp
            try:
                body, form = mailstore.rtf_text(rtfcomp.decompress(bytes(m["rtf"])), of_charset), "rtf"
            except rtfcomp.RtfError as exc:
                rtf_problem = str(exc)
        missing = [name for name in m.get("subnodes") or [] if name in ("display_to", "subject")]
        missing += m.get("missing") or []
        if body is None and not any("subnode block" in x for x in missing):
            missing.append("body" + (f" (kept as compressed RTF, not read: {rtf_problem})" if rtf_problem else ""))
        folder = m.get("folder") or (folders or {}).get(m.get("parent"))
        # Its recipients and attachments are known only when its subnodes were read: else none can be claimed
        lost = m.get("node") is None or any("subnode block" in x for x in m.get("missing") or [])
        lost_attachments = lost or any("attachments table" in x for x in m.get("missing") or [])
        # an identifier `mail --message` takes: the offset the message was carved from, so one recovered message's
        # whole body can be read on its own (the MCP server's round r1212: every message on the Data Leakage PC's
        # pages was recovered, with no identifier, and the agents read every body to see one)
        out.append({"folder": "(unused space)", "orphan": True, "orphan_basis": "in the file's unused space", "identifier": f"unused@{m['offset']}",
                    "subject": m.get("subject"),
                    "sender": m.get("sender") or m.get("sent_representing"), "sender_address": smtp or email,
                    "sender_exchange_dn": email if email and email != smtp and email.startswith("/") else None,
                    "display_to": m.get("display_to"), "display_cc": m.get("display_cc"),
                    "internet_message_id": m.get("internet_message_id"),
                    "recipients": _recipients(m.get("recipients")),
                    "delivered": m.get("delivered"), "submitted": m.get("submitted"), "created": m.get("created"),
                    "modified": m.get("modified"), "conversation_topic": m.get("conversation_topic"),
                    "attachments": _attachments(m.get("attachments")), "attachments_unknown": lost_attachments,
                    "body_format": form,
                    "body_length": len(body) if body is not None else None,
                    "body_preview": " ".join(body[:480].split())[:120] or None if body is not None else None,
                    "body": body if bodies else None, **(codepages.GUESS if of_charset else {}),
                    "note": f"recovered from the store's unused space: the block at offset {m['offset']} "
                            f"({m['how']}), which no folder points to (a message deleted, or an older copy of one); "
                            f"{m.get('message_class')}"
                            + (f"; in {folder} when the stale node entry that names it was written" if folder else "")
                            + ("; its recipients, attachments and body from its subnodes, found through a stale copy "
                               "of the node B-tree" if m.get("node") and not m.get("missing") else "")
                            + (f"; not recovered: {', '.join(missing)}" if missing else "")
                            + "".join(f"; {guess}" for guess in of_charset)})
    return out


def unaccounted(carved: list[dict], live: list[dict]) -> list[dict]:
    """The carved messages no live message accounts for (by subject and creation or submit time), each once (the
    copy with the most properties)."""
    # A time matches only when it is there: two messages with no time are not the same message for it. Matched on a
    # missing creation time, a carved message was hidden by any live one of its subject with none; carved ones with
    # neither time were one row (the engineering review's D-415). Those are each kept, by where they were found.
    def key_of(m):
        if m.get("created") is None and m.get("submitted") is None:
            return (m.get("subject") or "", "offset", m.get("offset"))
        return (m.get("subject") or "", m.get("created"), m.get("submitted"))
    live_keys = set()
    for m in live:
        for when in (m.get("created"), m.get("submitted")):
            if when is not None:
                live_keys.add((m.get("subject") or "", when))
    best: dict = {}
    for m in carved:
        if any((m.get("subject") or "", when) in live_keys for when in (m.get("created"), m.get("submitted"))):
            continue
        key = key_of(m)
        filled = sum(v is not None for v in m.values())
        if key not in best or filled > best[key][0]:
            best[key] = (filled, m)
    return [m for _, m in sorted(best.values(), key=lambda fm: fm[1]["offset"])]
