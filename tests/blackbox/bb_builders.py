"""Inputs the black-box tests build themselves, from public format descriptions only.

- zip archives (Python's zipfile): cdexp opens an archive as volume 0 (cli.md, "Archives"), which is how the
  tests put files of their own making in front of it;
- SQLite databases (Python's sqlite3), with deletions, a -wal and a dropped table;
- a Windows registry hive (regf), written from the published format description (Maxim Suhanov,
  "Windows registry file format specification", github.com/msuhanov/regf), and checked with regipy, an
  independent parser, before it is used;
- CRC-32C (Castagnoli), for editing VHDX headers as MS-VHDX describes them.
"""

from __future__ import annotations

import sqlite3
import struct
import zipfile
from datetime import datetime, timezone
from pathlib import Path

FIXED_ZIP_TIME = (2024, 5, 6, 7, 8, 10)


def make_zip(path: Path, members: dict[str, bytes], compress: bool = False) -> Path:
    """A zip of the given members (name -> bytes), stored unless `compress`."""
    method = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
    with zipfile.ZipFile(path, "w", method) as z:
        for name, data in members.items():
            info = zipfile.ZipInfo(name, FIXED_ZIP_TIME)
            info.compress_type = method
            z.writestr(info, data)
    return path


def make_zip_from_files(path: Path, files: dict[str, Path]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as z:
        for name, src in files.items():
            info = zipfile.ZipInfo(name, FIXED_ZIP_TIME)
            z.writestr(info, Path(src).read_bytes())
    return path


# --------------------------------------------------------------------------------------------- SQLite

def _connect(path: Path) -> sqlite3.Connection:
    c = sqlite3.connect(path, isolation_level=None)
    # This Python's SQLite is built with SECURE_DELETE on, which zeroes freed cells; real-world databases
    # (and SQLite's own default) leave them, and that is what carving is about.
    c.execute("PRAGMA secure_delete=OFF")
    c.execute("PRAGMA auto_vacuum=NONE")
    return c


def db_with_deleted_rows(path: Path, delete: tuple[int, ...] = (3,)) -> dict:
    """people(id, name, note): five rows inserted in id order, then the rows `delete` deleted. SQLite fills a
    page's cell area from its end, so the row inserted last lies next to the page's unallocated space; a row
    inserted earlier becomes a freeblock when deleted (its first four bytes overwritten by the freeblock's
    header, the rest left), and freed neighbours are merged into one freeblock."""
    c = _connect(path)
    c.execute("PRAGMA journal_mode=DELETE")
    c.execute("CREATE TABLE people (id INTEGER PRIMARY KEY, name TEXT, note TEXT)")
    rows = [(i, f"person-{i}", f"DELETED-ROW-MARKER-{i} of person {i}: " + "d" * 40) for i in range(1, 6)]
    c.executemany("INSERT INTO people VALUES (?, ?, ?)", rows)
    c.execute(f"DELETE FROM people WHERE id IN ({','.join(str(i) for i in delete)})")
    c.close()
    return {"live": [r for r in rows if r[0] not in delete], "deleted": [r for r in rows if r[0] in delete]}


def db_with_deleted_row(path: Path) -> dict:
    """The row in the middle (id 3) deleted."""
    return db_with_deleted_rows(path, (3,))


def db_with_wal(path: Path) -> dict:
    """A WAL database copied while open: the main file checkpointed with rows A; the -wal holds a row only it
    has and two versions of one page (an update after it)."""
    import shutil
    c = _connect(path)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA wal_autocheckpoint=0")
    c.execute("CREATE TABLE log (id INTEGER PRIMARY KEY, msg TEXT)")
    c.execute("INSERT INTO log VALUES (1, 'checkpointed row one')")
    c.execute("INSERT INTO log VALUES (2, 'OLD-VALUE-BEFORE-UPDATE')")
    c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    c.execute("INSERT INTO log VALUES (3, 'WAL-ONLY-ROW-MARKER')")
    c.execute("UPDATE log SET msg = 'NEW-VALUE-AFTER-UPDATE' WHERE id = 2")
    # Copy while the connection is open: closing would checkpoint and delete the -wal.
    out = path.with_name("copy-" + path.name)
    shutil.copyfile(path, out)
    shutil.copyfile(str(path) + "-wal", str(out) + "-wal")
    c.close()
    return {"db": out, "wal": Path(str(out) + "-wal")}


def db_only_in_wal(path: Path) -> dict:
    """A WAL database whose every change is in the -wal (never checkpointed), copied while open."""
    import shutil
    c = _connect(path)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA wal_autocheckpoint=0")
    c.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
    for i in range(1, 4):
        c.execute("INSERT INTO notes VALUES (?, ?)", (i, f"WAL-ALONE-ROW-{i}"))
    out = path.with_name("copy-" + path.name)
    shutil.copyfile(path, out)
    shutil.copyfile(str(path) + "-wal", str(out) + "-wal")
    c.close()
    return {"db": out, "wal": Path(str(out) + "-wal")}


def db_with_dropped_table(path: Path) -> list[str]:
    """`gone` (40 rows over several pages) dropped; `keep` stays. Returns the 40 markers."""
    c = _connect(path)
    c.execute("PRAGMA journal_mode=DELETE")
    c.execute("CREATE TABLE keep (id INTEGER PRIMARY KEY, v TEXT)")
    c.execute("INSERT INTO keep VALUES (1, 'kept row')")
    c.execute("CREATE TABLE gone (id INTEGER PRIMARY KEY, payload TEXT)")
    markers = [f"GONE-ROW-{i:02d}" for i in range(40)]
    for i, m in enumerate(markers):
        c.execute("INSERT INTO gone VALUES (?, ?)", (i + 1, m + " " + "p" * 300))
    c.execute("DROP TABLE gone")
    c.close()
    return markers


def db_with_patterned_free_space(path: Path) -> list[tuple]:
    """nums(a, b, c) of small integers, beside a page of patterned bytes made to look like integer records
    (a dropped table's blob). Returns the live rows of nums."""
    c = _connect(path)
    c.execute("PRAGMA journal_mode=DELETE")
    c.execute("CREATE TABLE nums (a INTEGER, b INTEGER, c INTEGER)")
    live = [(1, 2, 3), (4, 5, 6), (7, 8, 9)]
    c.executemany("INSERT INTO nums VALUES (?, ?, ?)", live)
    c.execute("CREATE TABLE junk (x BLOB)")
    # payload length 7, rowid 5, header of 4 bytes: three 8-bit integers, then their values: an integer
    # record's shape, over and over; and a run of counting bytes.
    pattern = b"\x07\x05\x04\x01\x01\x01\x0a\x0b\x0c" * 300 + bytes(range(256)) * 4
    for _ in range(3):
        c.execute("INSERT INTO junk VALUES (?)", (pattern[:3000],))
    c.execute("DROP TABLE junk")
    c.close()
    return live


# ------------------------------------------------------------------------------------- registry (regf)

EPOCH_AS_FILETIME = 116444736000000000


def filetime(dt) -> int:
    """A FILETIME from a datetime, or an int taken as a FILETIME already."""
    if isinstance(dt, int):
        return dt
    return EPOCH_AS_FILETIME + (int(dt.timestamp()) * 10_000_000) + dt.microsecond * 10


REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ, REG_QWORD = 1, 2, 3, 4, 7, 11


class _Cells:
    def __init__(self):
        self.data = bytearray()

    def add(self, payload: bytes) -> int:
        size = 4 + len(payload)
        size += (-size) % 8
        off = 32 + len(self.data)      # offsets count from the hive bins' start; the bin header is 32 bytes
        self.data += struct.pack("<i", -size) + payload + b"\0" * (size - 4 - len(payload))
        return off

    def patch(self, off: int, at: int, fmt: str, *values):
        struct.pack_into(fmt, self.data, off - 32 + 4 + at, *values)


def _lh_hash(name: str) -> int:
    h = 0
    for ch in name.upper():
        h = (h * 37 + ord(ch)) & 0xFFFFFFFF
    return h


def make_hive(path: Path, keys: dict, root_name: str = "ROOT", root_time: datetime | None = None) -> Path:
    """Write a hive. `keys` maps a subkey name of the root to {"time": datetime, "values": [(name, type,
    bytes)], "subkeys": {...}} (nested the same way)."""
    cells = _Cells()
    # Security cell, shared by every key (a self-relative descriptor: owner and group BUILTIN\Administrators).
    sid = struct.pack("<BB6sII", 1, 2, (5).to_bytes(6, "big"), 32, 544)
    sd = struct.pack("<BBHIIII", 1, 0, 0x8000, 20, 20 + len(sid), 0, 0) + sid + sid
    sk = 0          # patched in below: the root key must be the first cell (regipy and others assume it)
    nks: list[int] = []

    def nk(name: str, spec: dict, parent: int, root: bool) -> int:
        nb = name.encode("ascii")
        flags = 0x2C if root else 0x20
        ts = filetime(spec.get("time") or datetime(2020, 1, 1, tzinfo=timezone.utc))
        off = cells.add(b"nk" + struct.pack("<HQIIIIIIIIIIIIIIIHH", flags, ts, 0, parent, 0, 0, 0xFFFFFFFF,
                                           0xFFFFFFFF, 0, 0xFFFFFFFF, sk, 0xFFFFFFFF, 0, 0, 0, 0, 0, len(nb), 0)
                        + nb)
        nks.append(off)
        # values
        vals = spec.get("values", [])
        if vals:
            vk_offs = []
            max_name = max_data = 0
            for vname, vtype, vdata in vals:
                vn = vname.encode("ascii")
                if len(vdata) <= 4:
                    size_field = len(vdata) | 0x80000000
                    data_field = struct.unpack("<I", vdata.ljust(4, b"\0"))[0]
                else:
                    size_field = len(vdata)
                    data_field = cells.add(vdata)
                vk_offs.append(cells.add(b"vk" + struct.pack("<HIIIHH", len(vn), size_field, data_field, vtype,
                                                             1, 0) + vn))
                max_name = max(max_name, len(vn) * 2)
                max_data = max(max_data, len(vdata))
            vlist = cells.add(b"".join(struct.pack("<I", o) for o in vk_offs))
            cells.patch(off, 2 + 34, "<II", len(vals), vlist)   # number of values, values list
            cells.patch(off, 2 + 58, "<II", max_name, max_data)
        subs = spec.get("subkeys", {})
        if subs:
            children = sorted(((n, nk(n, s, off, False)) for n, s in subs.items()), key=lambda t: t[0].upper())
            lh = cells.add(b"lh" + struct.pack("<H", len(children))
                           + b"".join(struct.pack("<II", o, _lh_hash(n)) for n, o in children))
            cells.patch(off, 2 + 18, "<I", len(children))      # number of subkeys
            cells.patch(off, 2 + 26, "<I", lh)                 # subkeys list
            cells.patch(off, 2 + 50, "<I", max(len(n) for n in subs) * 2)
        return off

    # nk layout after the 2-byte signature: flags@0 (2), time@2 (8), access@10, parent@14, subkeys@18,
    # volatile@22, subkeys list@26, volatile list@30, values@34, values list@38, sk@42, class@46,
    # largest subkey name@50, largest class@54, largest value name@58, largest value data@62, workvar@66,
    # name length@70, class length@72, name@74.
    root = nk(root_name, {"time": root_time, "subkeys": keys}, 0, True)
    sk_off = cells.add(b"sk" + struct.pack("<HIIII", 0, 0, 0, 0, len(sd)) + sd)
    cells.patch(sk_off, 2 + 2, "<III", sk_off, sk_off, len(nks))   # flink, blink, reference count
    for o in nks:
        cells.patch(o, 2 + 42, "<I", sk_off)

    body = bytes(cells.data)
    bin_size = 4096 * ((32 + len(body) + 8 + 4095) // 4096)
    free = bin_size - 32 - len(body)
    hbin = (b"hbin" + struct.pack("<IIQQI", 0, bin_size, 0, 0, 0) + body
            + struct.pack("<i", free) + b"\0" * (free - 4))
    assert len(hbin) == bin_size

    base = bytearray(4096)
    ts = filetime(root_time or datetime(2020, 1, 1, tzinfo=timezone.utc))
    struct.pack_into("<4sIIQIIIIIII", base, 0, b"regf", 7, 7, ts, 1, 5, 0, 1, root, bin_size, 1)
    base[48:48 + 12] = "bbhive".encode("utf-16-le")
    x = 0
    for i in range(127):
        x ^= struct.unpack_from("<I", base, i * 4)[0]
    if x == 0:
        x = 1
    elif x == 0xFFFFFFFF:
        x = 0xFFFFFFFE
    struct.pack_into("<I", base, 508, x)
    path.write_bytes(bytes(base) + hbin)
    return path


def _count_keys(keys: dict) -> int:
    return sum(1 + _count_keys(s.get("subkeys", {})) for s in keys.values())


def utf16z(s: str) -> bytes:
    return s.encode("utf-16-le") + b"\0\0"


# --------------------------------------------------------------------------------------------- CRC-32C

def _crc32c_table():
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
        t.append(c)
    return t


_T = _crc32c_table()


def crc32c(data: bytes) -> int:
    c = 0xFFFFFFFF
    for b in data:
        c = _T[(c ^ b) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


def _base_checksum(base: bytearray) -> None:
    x = 0
    for i in range(127):
        x ^= struct.unpack_from("<I", base, i * 4)[0]
    if x == 0:
        x = 1
    elif x == 0xFFFFFFFF:
        x = 0xFFFFFFFE
    struct.pack_into("<I", base, 508, x)


def set_hive_sequences(hive: bytes, primary: int, secondary: int) -> bytes:
    """The hive with its base block's two sequence numbers set (they differ when a write did not finish)."""
    base = bytearray(hive[:4096])
    struct.pack_into("<II", base, 4, primary, secondary)
    _base_checksum(base)
    return bytes(base) + hive[4096:]


def old_format_log(hive: bytes, old: bytes, new: bytes, sequence: int) -> bytes:
    """An old-format (Windows XP to 8) transaction log for `hive` that changes the bytes `old` (found once in
    the hive bins) to `new` (same length). Layout, after the format description: a 512-byte copy of the base
    block (file type 1, a log, both sequence numbers `sequence`), at 512 the dirty vector (`DIRT` and one bit per
    512-byte sector of the hive bins data, least significant bit first), then from the next 512-byte boundary
    one 512-byte page per bit set, in order."""
    assert len(old) == len(new) and hive.count(old) == 1
    at = hive.index(old) - 4096
    assert at >= 0
    bins = bytearray(hive[4096:])
    bins[at:at + len(old)] = new
    first, last = at // 512, (at + len(old) - 1) // 512
    bins_size = struct.unpack_from("<I", hive, 40)[0]
    bitmap = bytearray(bins_size // 512 // 8)
    for s in range(first, last + 1):
        bitmap[s // 8] |= 1 << (s % 8)
    base = bytearray(hive[:512])
    struct.pack_into("<II", base, 4, sequence, sequence)
    struct.pack_into("<I", base, 28, 1)
    _base_checksum(base)
    vector = b"DIRT" + bytes(bitmap)
    vector += b"\0" * ((-len(vector)) % 512)
    pages = b"".join(bytes(bins[s * 512:(s + 1) * 512]) for s in range(first, last + 1))
    return bytes(base) + vector + pages


MARVIN_SEED = 0x82EF4D887A4E55C5


def marvin32(data: bytes, seed: int = MARVIN_SEED) -> int:
    """Marvin32 (as in .NET's Marvin.ComputeHash32), returning the 64-bit pair as the registry stores it."""
    M = 0xFFFFFFFF
    p0, p1 = seed & M, (seed >> 32) & M

    def rotl(x, n):
        return ((x << n) | (x >> (32 - n))) & M

    def block(p0, p1):
        p1 ^= p0
        p0 = rotl(p0, 20)
        p0 = (p0 + p1) & M
        p1 = rotl(p1, 9)
        p1 ^= p0
        p0 = rotl(p0, 27)
        p0 = (p0 + p1) & M
        p1 = rotl(p1, 19)
        return p0, p1

    n = len(data) // 4 * 4
    for i in range(0, n, 4):
        p0 = (p0 + struct.unpack_from("<I", data, i)[0]) & M
        p0, p1 = block(p0, p1)
    rest = data[n:]
    if len(rest) == 0:
        fin = 0x80
    elif len(rest) == 1:
        fin = 0x8000 | rest[0]
    elif len(rest) == 2:
        fin = 0x800000 | struct.unpack("<H", rest)[0]
    else:
        fin = 0x80000000 | (rest[2] << 16) | struct.unpack_from("<H", rest)[0]
    p0 = (p0 + fin) & M
    p0, p1 = block(p0, p1)
    p0, p1 = block(p0, p1)
    return (p1 << 32) | p0


def new_format_log(hive: bytes, changes: list[tuple[bytes, bytes]], first_sequence: int,
                   sequences: list[int] | None = None, damage: int | None = None) -> bytes:
    """A new-format (Windows 8.1 and later) transaction log: a 512-byte base block (file type 6), then one HvLE
    entry per change, each holding the whole 4 KiB hive bin page with that change (and the ones before it)
    applied. Entry layout: `HvLE`, size, flags, sequence number, hive bins data size, dirty page count, hash-1
    (Marvin32 of the entry from offset 40 to its end), hash-2 (Marvin32 of its first 32 bytes), then the dirty
    page references (offset in the hive bins, size) and the pages. `sequences` overrides each entry's sequence
    number; `damage` names an entry whose page gets one byte changed after its hashes are computed."""
    bins = bytearray(hive[4096:])
    bins_size = struct.unpack_from("<I", hive, 40)[0]
    entries = b""
    for i, (old, new) in enumerate(changes):
        at = bins.index(old)
        bins[at:at + len(old)] = new
        page_off = (at // 4096) * 4096
        page = bytes(bins[page_off:page_off + 4096])
        refs = struct.pack("<II", page_off, 4096)
        body = refs + page
        size = 40 + len(body)
        size += (-size) % 512
        body += b"\0" * (size - 40 - len(body))
        seq = sequences[i] if sequences else first_sequence + i
        head = struct.pack("<4sIIIII", b"HvLE", size, 0, seq, bins_size, 1)
        h1 = marvin32(body)
        h2 = marvin32(head + struct.pack("<Q", h1))
        entry = bytearray(head + struct.pack("<QQ", h1, h2) + body)
        if damage == i:
            entry[40 + 8 + 100] ^= 0xFF
        entries += bytes(entry)
    base = bytearray(hive[:512])
    last = (sequences[-1] if sequences else first_sequence + len(changes) - 1) + 1
    struct.pack_into("<II", base, 4, last, last)
    struct.pack_into("<I", base, 28, 6)
    _base_checksum(base)
    return bytes(base) + entries
