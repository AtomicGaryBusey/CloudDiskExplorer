"""A minimal Windows registry hive writer for tests: keys, values, and transaction logs in both formats.

Written from Maxim Suhanov's "Windows registry file format specification". Its output is checked by two independent
readers (dissect.regf and regipy) in test_registry.py, so the tests do not only agree with this writer.
"""

from __future__ import annotations

import struct

from cdexp.registry import BASE_BLOCK, fold, marvin32

KEY_HIVE_ENTRY, KEY_COMP_NAME, VALUE_COMP_NAME = 0x04, 0x20, 0x01
REG_SZ, REG_BINARY, REG_DWORD = 1, 3, 4


class Key:
    def __init__(self, name: str, written: int = 0):
        self.name, self.written = name, written       # written: FILETIME
        self.subkeys: list[Key] = []
        self.values: list[tuple[str, int, bytes]] = []
        self.list_kind = "li"       # "lf": the subkey list with each name's first four characters as a hint
        self.hint: bytes | None = None   # this key's hint in its parent's lf list (None: its name's, as Windows)
        self.class_name: bytes | None = None      # its class name's bytes (UTF-16)

    def key(self, name: str, written: int = 0) -> "Key":
        child = Key(name, written)
        self.subkeys.append(child)
        return child

    def value(self, name: str, kind: int, data) -> "Key":
        if kind == REG_DWORD:
            data = struct.pack("<I", data & 0xFFFFFFFF)
        elif kind == REG_SZ:
            data = (data + "\0").encode("utf-16-le")
        self.values.append((name, kind, data))
        return self


class _Bins:
    """Cells in one growing hive bins area; offsets are relative to its start, as the format's are."""

    def __init__(self):
        self.data = bytearray(b"hbin" + bytes(28))

    def cell(self, payload: bytes) -> int:
        size = -(-(4 + len(payload)) // 8) * 8
        offset = len(self.data)
        self.data += struct.pack("<i", -size) + payload + bytes(size - 4 - len(payload))
        return offset

    def finish(self) -> bytes:
        size = -(-len(self.data) // 4096) * 4096
        free = size - len(self.data)
        if free:
            self.data += struct.pack("<i", free) + bytes(free - 4)
        struct.pack_into("<II", self.data, 4, 0, size)
        return bytes(self.data)


def _stored(name: str) -> tuple[bytes, bool]:
    """(a name's bytes, whether they are 8-bit characters), as Windows stores it: 8-bit when every one fits."""
    try:
        return name.encode("latin-1"), True
    except UnicodeEncodeError:
        return name.encode("utf-16-le", "surrogatepass"), False


def _data(bins: _Bins, data: bytes) -> int:
    """Where a value's data is written: one cell, or past 16,344 bytes a big-data record and its segments (1.4 on)."""
    if len(data) <= 16344:
        return bins.cell(data)
    parts = [bins.cell(data[i:i + 16344]) for i in range(0, len(data), 16344)]
    return bins.cell(b"db" + struct.pack("<HI", len(parts), bins.cell(struct.pack(f"<{len(parts)}I", *parts))))


def _write_key(bins: _Bins, key: Key, parent: int, root: bool) -> int:
    key.subkeys.sort(key=lambda k: fold(k.name).encode("utf-16-be", "surrogatepass"))     # as Windows keeps its lists
    name, comp = _stored(key.name)
    nk = bytearray(76 + len(name))
    offset = bins.cell(bytes(nk))   # reserve, then fill in once the children's offsets are known
    sub_offsets = [_write_key(bins, child, offset, False) for child in key.subkeys]
    if key.list_kind == "lf":
        entries = b"".join(struct.pack("<I", o) + (child.hint if child.hint is not None
                                                   else child.name.encode("ascii")[:4]).ljust(4, b"\0")
                           for o, child in zip(sub_offsets, key.subkeys))
        subs = bins.cell(b"lf" + struct.pack("<H", len(sub_offsets)) + entries) if sub_offsets else 0xFFFFFFFF
    else:
        subs = bins.cell(b"li" + struct.pack("<H", len(sub_offsets)) + b"".join(struct.pack("<I", o)
                                                                                  for o in sub_offsets)) \
            if sub_offsets else 0xFFFFFFFF
    value_offsets = []
    for vname, kind, data in key.values:
        raw, vcomp = _stored(vname)
        if len(data) <= 4:
            size, where = len(data) | 0x80000000, struct.unpack("<I", data.ljust(4, b"\0"))[0]
        else:
            size, where = len(data), _data(bins, data)
        value_offsets.append(bins.cell(b"vk" + struct.pack("<HIIIHH", len(raw), size, where, kind, VALUE_COMP_NAME * vcomp, 0)
                                       + raw))
    values = bins.cell(b"".join(struct.pack("<I", o) for o in value_offsets)) if value_offsets else 0xFFFFFFFF
    class_at = bins.cell(key.class_name) if key.class_name else 0xFFFFFFFF
    flags = KEY_COMP_NAME * comp | (KEY_HIVE_ENTRY if root else 0)
    struct.pack_into("<2sHQIIIIIIII", nk, 0, b"nk", flags, key.written, 0, parent, len(sub_offsets), 0, subs,
                     0xFFFFFFFF, len(value_offsets), values)
    struct.pack_into("<IIIIIIIHH", nk, 44, 0xFFFFFFFF, class_at, 0, 0, 0, 0, 0, len(name),
                     len(key.class_name or b""))
    nk[76:] = name
    bins.data[offset + 4:offset + 4 + len(nk)] = nk
    return offset


def base_block(seq1: int, seq2: int, root: int, bins_size: int, name: str = "SYSTEM") -> bytes:
    block = bytearray(BASE_BLOCK)
    struct.pack_into("<4sIIQIIIIIII", block, 0, b"regf", seq1, seq2, 0, 1, 5, 0, 1, root, bins_size, 1)
    raw = name.encode("utf-16-le")[:64]
    block[48:48 + len(raw)] = raw
    checksum = 0
    for (word,) in struct.iter_unpack("<I", bytes(block[:508])):
        checksum ^= word
    struct.pack_into("<I", block, 508, {0: 1, 0xFFFFFFFF: 0xFFFFFFFE}.get(checksum, checksum))
    return bytes(block)


def hive(root: Key, seq1: int = 1, seq2: int = 1) -> bytes:
    bins = _Bins()
    offset = _write_key(bins, root, 0xFFFFFFFF, True)
    data = bins.finish()
    return base_block(seq1, seq2, offset, len(data)) + data


def new_log(sequence_from: int, entries: list[list[tuple[int, bytes]]], bins_size: int, damage: int | None = None,
            header_sequence: int | None = None) -> bytes:
    """A .LOG1/.LOG2 in the new format: one HvLE entry per item of `entries` (a list of (offset in the hive bins
    area, 512-byte-aligned page bytes)), numbered from `sequence_from`; `damage` breaks that entry's hash."""
    out = bytearray(base_block(header_sequence or sequence_from, header_sequence or sequence_from, 0, bins_size)[:512])
    for i, pages in enumerate(entries):
        refs = b"".join(struct.pack("<II", offset, len(data)) for offset, data in pages)
        body = refs + b"".join(data for _, data in pages)
        size = -(-(40 + len(body)) // 512) * 512
        body = body.ljust(size - 40, b"\0")
        head = struct.pack("<4sIIIII", b"HvLE", size, 0, sequence_from + i, bins_size, len(pages))
        hash1 = marvin32(body)
        hash2 = marvin32(head + struct.pack("<Q", hash1))
        if damage == sequence_from + i:
            hash1 ^= 1
        out += head + struct.pack("<QQ", hash1, hash2) + body
    return bytes(out)


def old_log(sequence: int, dirty: dict[int, bytes], bins_size: int) -> bytes:
    """A .LOG in the old format: the dirty vector (one bit per 512-byte page of the hive bins area) and those pages."""
    vector = bytearray(bins_size // 4096)
    for page in dirty:
        vector[page // 8] |= 1 << (page % 8)
    head = base_block(sequence, sequence, 0, bins_size)[:512] + b"DIRT" + bytes(vector)
    head = head.ljust(-(-len(head) // 512) * 512, b"\0")
    return head + b"".join(dirty[page] for page in sorted(dirty))
