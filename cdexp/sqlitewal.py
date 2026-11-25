"""SQLite databases with their write-ahead log applied in memory, as SQLite would on opening them.

A database in WAL mode (header bytes 18 and 19 set to 2) keeps its newest changes in DB-wal until a checkpoint copies
them into the database file, so a copy of the database alone can be older than what the app last saw, and SQLite will
not open such a copy from memory at all. This reads the WAL as the file format document describes
(https://www.sqlite.org/fileformat2.html, "The WAL File Format"):

- a 32-byte header: magic 0x377f0682 (checksums of little-endian words) or 0x377f0683 (big-endian), version 3007000,
  page size, checkpoint sequence, two salts and a checksum of the first 24 bytes;
- frames of a 24-byte header (page number; for a commit frame, the database size in pages after it; the salts;
  a checksum) and one page. Checksums run on from the previous frame's, over the frame header's first 8 bytes and
  the page.

Frames are valid while their salts match the header's and their checksums check; changes are applied up to the last
valid commit frame, as SQLite's recovery does. The evidence is never written: everything happens on copies in memory.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

WAL_HEADER = 32
FRAME_HEADER = 24
MAGIC_LE, MAGIC_BE = 0x377F0682, 0x377F0683
MAX_DATABASE = 256 << 20     # bytes: a larger database is not rebuilt in memory


@dataclass
class WalReport:
    frames: int = 0               # valid frames in the log
    applied: int = 0              # frames up to and including the last commit, applied
    pages: int = 0                # distinct pages they wrote
    notes: list = field(default_factory=list)


def _checksum(data: bytes, big_endian: bool, s0: int = 0, s1: int = 0) -> tuple[int, int]:
    words = struct.unpack(f"{'>' if big_endian else '<'}{len(data) // 4}I", data[:len(data) // 4 * 4])
    for i in range(0, len(words) - 1, 2):
        s0 = (s0 + words[i] + s1) & 0xFFFFFFFF
        s1 = (s1 + words[i + 1] + s0) & 0xFFFFFFFF
    return s0, s1


def apply_wal(database: bytes, wal: bytes) -> tuple[bytes, WalReport]:
    """The database with the WAL's committed frames applied, in rollback-journal mode so it can be opened from memory
    (sqlite3 Connection.deserialize). A WAL that cannot be used leaves the database as it was, with a note."""
    report = WalReport()
    out = bytearray(database)
    if len(out) >= 20 and out[18:20] == b"\x02\x02":
        out[18:20] = b"\x01\x01"      # WAL mode: the copy is a plain database once the log is in it
    if len(wal) < WAL_HEADER:
        if wal:
            report.notes.append(f"the WAL is {len(wal)} bytes, shorter than its header: not applied")
        return bytes(out), report
    magic, version, page_size, _seq, salt1, salt2, c0, c1 = struct.unpack(">8I", wal[:WAL_HEADER])
    if magic not in (MAGIC_LE, MAGIC_BE):
        report.notes.append("the WAL has no WAL magic number: not applied")
        return bytes(out), report
    big = magic == MAGIC_BE
    if page_size == 1:
        page_size = 65536
    if page_size < 512 or page_size > 65536 or page_size & (page_size - 1):
        report.notes.append(f"the WAL names a page size of {page_size}: not applied")
        return bytes(out), report
    if _checksum(wal[:24], big) != (c0, c1):
        report.notes.append("the WAL header's checksum does not check: not applied")
        return bytes(out), report
    db_page_size = struct.unpack(">H", database[16:18])[0] if len(database) >= 18 else page_size
    db_page_size = 65536 if db_page_size == 1 else db_page_size
    if database and db_page_size != page_size:
        report.notes.append(f"the WAL's page size ({page_size}) is not the database's ({db_page_size}): not applied")
        return bytes(out), report
    s0, s1 = c0, c1
    pending: dict[int, bytes] = {}
    committed: dict[int, bytes] = {}
    size_pages = None
    pos = WAL_HEADER
    while pos + FRAME_HEADER + page_size <= len(wal):
        page, commit, f_salt1, f_salt2, f0, f1 = struct.unpack(">6I", wal[pos:pos + FRAME_HEADER])
        if (f_salt1, f_salt2) != (salt1, salt2) or page == 0:
            break      # frames from before the last reset of the log, or the end of what was written
        data = wal[pos + FRAME_HEADER:pos + FRAME_HEADER + page_size]
        s0, s1 = _checksum(wal[pos:pos + 8], big, s0, s1)
        s0, s1 = _checksum(data, big, s0, s1)
        if (s0, s1) != (f0, f1):
            report.notes.append(f"frame {report.frames + 1}'s checksum does not check: the log ends there")
            break
        report.frames += 1
        pending[page] = data
        if commit:
            committed.update(pending)
            pending.clear()
            size_pages = commit
            report.applied = report.frames
        pos += FRAME_HEADER + page_size
    if pending:
        report.notes.append(f"{len(pending)} page(s) after the last commit were not applied (a transaction that did "
                            f"not finish)")
    if not committed:
        return bytes(out), report
    needed = size_pages * page_size if size_pages is not None else 0
    # The database grows only by pages the log supplies (SQLite writes every new page there), so a commit frame
    # claiming more cannot make this allocate what the evidence does not hold (automated security review).
    if size_pages is None or needed > MAX_DATABASE or needed > len(database) + len(committed) * page_size:
        report.notes.append(f"the WAL describes a database of {needed} bytes, more than the database and the log "
                            f"hold or than {MAX_DATABASE >> 20} MiB: not applied")
        return bytes(out), report
    if len(out) < needed:
        out.extend(bytes(needed - len(out)))
    for page, data in committed.items():
        if page <= size_pages:
            out[(page - 1) * page_size:page * page_size] = data
    del out[needed:]
    if len(out) >= 20 and out[18:20] == b"\x02\x02":
        out[18:20] = b"\x01\x01"      # page 1 from the log carries the WAL-mode bytes again
    report.pages = len(committed)
    return bytes(out), report


def open_bytes(database: bytes, wal: bytes = b""):
    """A read-only in-memory sqlite3 connection to `database` with `wal` applied, and the WalReport."""
    import sqlite3

    data, report = apply_wal(database, wal)
    connection = sqlite3.connect(":memory:")
    try:
        try:
            connection.deserialize(data)
        except MemoryError:         # what SQLite raises for no bytes at all (an empty file)
            raise sqlite3.DatabaseError(f"{len(data)} bytes: not a database SQLite can load") from None
        connection.execute("PRAGMA query_only = 1")
    except BaseException:
        connection.close()          # the caller gets no connection to close
        raise
    return connection, report
