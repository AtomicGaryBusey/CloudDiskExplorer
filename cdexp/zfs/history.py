"""A ZFS pool's history: every zpool and zfs command run on it, and ZFS's own internal events, as `zpool history -il`
shows them (research backlog Z-1 follow-on; the forensic record of who did what to a pool, when, and from which host).

The MOS object directory's `history` entry names the history object (DMU_OT_SPA_HISTORY). Its bonus
(spa_history_phys_t) gives the length of the records kept from the pool's creation, which are never overwritten
(sh_pool_create_len), the end of the ring that follows them (sh_phys_max_off), and the logical offsets of the ring's
first and last bytes (sh_bof, sh_eof), and how many records were lost to the ring (sh_records_lost). A logical offset
past the creation records maps into the ring modulo its size. Each record is an 8-byte little-endian length, then a
packed name-value list in the writer's native encoding (not the XDR of the labels): its pairs are `history time`,
`history txg`, `history command` (a command as typed) or `history internal str` (an event
ZFS logged; its name is `internal_name`, or in old pools a number, `history internal event`), `history hostname`,
`history who` (the uid), `history zone`, `dsname`, `dsid`. A call made
through libzfs_core rather than typed is `ioctl` (its name), `in_nvl` and `out_nvl` (its arguments and answer, lists
inside the list), `errno` and `elapsed_ns`.

Bounded: at most MAX_RECORDS records of at most MAX_RECORD bytes, from at most dmu.MAX_DATA bytes of the object; a
record that does not parse is said and the walk continues after it, as its length says.

Source: the layout as OpenZFS's spa_history.c and nvpair.c describe it; no code taken.
"""

from __future__ import annotations

import struct

from . import dmu

MAX_RECORDS = 100_000
MAX_RECORD = 1 << 20
MAX_PAIRS = 1 << 14             # in one record, nested lists' included (a snapshot of many datasets names each)
MAX_DEPTH = 8
# nvpair data types (nvpair.h) this reads; others are kept as a note
UINT64, STRING, INT64, UINT32, INT32, BOOLEAN = 8, 9, 7, 6, 5, 1
NVLIST, NVLIST_ARRAY, BOOLEAN_VALUE = 19, 20, 21


class HistoryError(ValueError):
    pass


def native_nvlist(buf: bytes) -> dict:
    """A packed nvlist in native encoding: a 4-byte header (encoding 0, endian 1 little / 0 big), version and flags,
    then pairs, each `size` bytes: size, name length, reserved, element count, type, the name (NUL-ended) padded to 8,
    then the value. A size of 0 ends it. A pair whose value is a list (or an array of them) is followed by that list's
    own pairs, with no header, and its own ending 0; the outer list goes on after it."""
    if len(buf) < 12 or buf[0] != 0:
        raise HistoryError("not a native name-value list")
    return _pairs(buf, 12, "<" if buf[1] == 1 else ">", [MAX_PAIRS], 0)[0]


def _pairs(buf: bytes, at: int, e: str, left: list, depth: int) -> tuple[dict, int]:
    """(the list whose pairs start at `at`, where what follows it starts). `left`: the pairs the record may still
    have, its nested lists' included."""
    out = {}
    while True:
        if at + 4 > len(buf):
            raise HistoryError("a name-value list cut short")
        size, = struct.unpack_from(e + "i", buf, at)
        if size == 0:
            return out, at + 4
        if not left[0]:
            raise HistoryError(f"more than {MAX_PAIRS} pairs in one record")
        left[0] -= 1
        if size < 16 or at + size > len(buf):
            raise HistoryError(f"a pair of {size} bytes at {at}")
        _, name_sz, _reserved, count, kind = struct.unpack_from(e + "ihhii", buf, at)
        if not 1 <= name_sz <= size - 16:
            raise HistoryError(f"a name of {name_sz} bytes in a pair of {size}")
        name = buf[at + 16:at + 16 + name_sz].split(b"\0", 1)[0].decode("utf-8", "replace")
        value_at = at + 16 + ((name_sz + 7) & ~7)
        at = end = at + size
        if kind in (UINT64, INT64) and value_at + 8 <= end:
            out[name] = struct.unpack_from(e + ("Q" if kind == UINT64 else "q"), buf, value_at)[0]
        elif kind in (UINT32, INT32) and value_at + 4 <= end:
            out[name] = struct.unpack_from(e + ("I" if kind == UINT32 else "i"), buf, value_at)[0]
        elif kind == BOOLEAN_VALUE and value_at + 4 <= end:
            out[name] = struct.unpack_from(e + "i", buf, value_at)[0] != 0
        elif kind == STRING:
            out[name] = buf[value_at:end].split(b"\0", 1)[0].decode("utf-8", "replace")
        elif kind == BOOLEAN:
            out[name] = True
        elif kind in (NVLIST, NVLIST_ARRAY):
            if depth >= MAX_DEPTH:
                raise HistoryError(f"name-value lists nested more than {MAX_DEPTH} deep")
            lists = []
            many = 1 if kind == NVLIST else count
            if not 0 <= many <= left[0] + (kind == NVLIST):
                raise HistoryError(f"an array of {many} lists, more than the {MAX_PAIRS} pairs a record may have")
            left[0] -= many if kind == NVLIST_ARRAY else 0          # an empty list has no pair to count it by
            for _ in range(many):
                found, at = _pairs(buf, at, e, left, depth + 1)
                lists.append(found)
            out[name] = lists[0] if kind == NVLIST else lists
        else:
            out[name] = f"(a value of type {kind}, {count} elements: not read)"


def records(mos: dmu.ObjectSet, problems: list | None = None) -> list[dict]:
    """The pool's history records, oldest first."""
    problems = problems if problems is not None else []
    directory = mos.zap(mos.dnode(1))
    obj = directory.get("history")
    if not isinstance(obj, int):
        return []
    node = mos.dnode(obj)
    if len(node.bonus) < 40:
        raise HistoryError("the history object's header is cut short")
    create_len, max_off, bof, eof, lost = struct.unpack_from("<5Q" if mos.order == "little" else ">5Q", node.bonus)
    if not create_len <= max_off <= dmu.MAX_DATA or bof > eof or eof - bof > dmu.MAX_DATA:
        raise HistoryError(f"a history ring of creation {create_len}, end {max_off}, records {bof} to {eof}")
    raw = mos.data(node, max_off)
    ring = max_off - create_len

    def logical(start: int, length: int) -> bytes:
        out = bytearray()
        for off in range(start, start + length):
            phys = off if off < create_len else create_len + (off - create_len) % ring if ring else off
            out.append(raw[phys] if phys < len(raw) else 0)
        return bytes(out)

    if lost:
        problems.append(f"{lost} history records were lost to the ring (overwritten by later ones)")
    out: list[dict] = []
    for start, end in ((0, min(create_len, eof)), (max(bof, create_len), eof)):
        at = start
        while at + 8 <= end and len(out) < MAX_RECORDS:
            length = int.from_bytes(logical(at, 8), "little")
            if not 0 < length <= MAX_RECORD or at + 8 + length > end:
                problems.append(f"a history record of {length} bytes at offset {at}: the rest of this part not read")
                break
            try:
                out.append(native_nvlist(logical(at + 8, length)))
            except HistoryError as exc:
                problems.append(f"a history record at offset {at} not read: {exc}")
            at += 8 + length
    return out
