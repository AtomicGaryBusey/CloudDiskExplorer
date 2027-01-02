"""Build a local SQLite index of a volume's files, then browse it without touching the network.

Each filesystem has a planner that prefetches its core metadata in a few large parallel batches
(the NTFS $MFT; ext inode tables then directory blocks) before parsing. Without a planner the
index is built by walking directories, which works for any filesystem but is much slower over
the network.
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import secrets
import sqlite3
import stat
import struct
from dataclasses import replace
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

from . import account, bounded, fscrypt, nameencoding, neverread, proclock, textform, unnamed
from .blob import RemoteError, source_version
from .names import escape_component, escape_lone_surrogates
from .disk import Volume
from .files import node_runs
from .unread import IN_PART, NOT_HERE, NO_SHORT_ENTRY, NoAnswer, answered, failed_because, unanswered, unexpected
from .winpath import io_path, sqlite_path, sqlite_uri

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS entries (
    id INTEGER PRIMARY KEY,
    path TEXT NOT NULL,
    parent_path TEXT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,          -- file | dir | symlink | other
    size INTEGER,
    ref INTEGER,                 -- MFT segment or inode number
    deleted INTEGER NOT NULL DEFAULT 0,
    btime INTEGER, mtime INTEGER, ctime INTEGER, atime INTEGER,      -- ns since epoch
    fn_btime INTEGER, fn_mtime INTEGER,                              -- NTFS $FILE_NAME times
    link TEXT,
    streams TEXT,                -- JSON {name: size} of NTFS/ReFS alternate data streams, UDF named streams, HFS+/APFS xattrs
    attributes INTEGER,          -- NTFS $STANDARD_INFORMATION file attributes
    reparse_tag INTEGER,         -- NTFS reparse tag (0 for an Interix symlink)
    ntfs TEXT,                   -- JSON: 8.3 short name, security ID, object ID, EA size, TxF (NTFS only)
    fn_ctime INTEGER, fn_atime INTEGER,                              -- NTFS $FILE_NAME times
    added INTEGER,               -- APFS and HFS+: when the name was put in its directory (date_added), ns since epoch
    exact TEXT                   -- JSON {column: "decimal"}: times and refs past 64 bits, exactly (rounded above)
);
CREATE INDEX IF NOT EXISTS entries_parent ON entries(parent_path);
CREATE INDEX IF NOT EXISTS entries_path ON entries(path);
CREATE INDEX IF NOT EXISTS entries_path_nocase ON entries(path COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS entries_ref ON entries(ref);
-- the few rows with values past 64 bits: whether an index has any (row_factory), and lookup_ref past 2^63
CREATE INDEX IF NOT EXISTS entries_exact ON entries(id) WHERE exact IS NOT NULL;
-- find's `name LIKE` (case-insensitive, as LIKE is): an exact name or a prefix from the index, not a scan of every
-- entry; on the Windows 10 image's 268,816 entries an exact name took 353 ms, now under 1 ms (2026-12-19). Built once
-- when an index made before it is opened (0.2 s there)
CREATE INDEX IF NOT EXISTS entries_name_nocase ON entries(name COLLATE NOCASE);
"""
# entries_ref: an @N path (lookup_ref) scanned the whole table at every call (the engineering review's D-601). It is
# made in an index of an earlier build the first time that index is opened (this script runs at every open), so no
# volume is indexed again for it.

ORPHAN_DIR = "/$Orphan"
LOG_ONLY_DIR = "/$LogOnly"   # ReFS: names only in the metadata log, not yet in the checkpoint the tree is read from
SCHEMA_VERSION = "22"  # 22: times and refs past 64 bits kept exactly (`exact`); 21: damaged NTFS MFT records counted, and what a record held before its damage kept (black-box finding 6); 20: a non-resident NTFS attribute header cut off by its record's end is no longer read as zeros (ntfsfix); 19: FAT 8.3 names lower only A-Z for the DIR_NTRes bits, as Windows does (fatfix); 18: ReFS names only in the metadata log, under /$LogOnly; 17: APFS date_added (added), and APFS times to the nanosecond; 16: APFS inodes with a DIR_STATS_KEY field indexed (apfsfix); 15: HFS+ and APFS extended attributes (and compressed HFS+ files) indexed; 14: UDF named streams indexed; 13: partly recalled deduplicated files marked (dedup_recalled); 12: non-resident reparse points read (Data Deduplication's); 11: XFS directories with blocks larger than a file system block read whole (xfsfix); 10: FAT 8.3 names keep their DIR_NTRes lower case (fatfix); 9: '/' and NUL in names escaped (names.escape_component), FAT refs; 8: ReFS (links, streams)
# Shadow copies (LABEL@vssN) read by this version of vssfix. 2: libvshadow's zero-fill rule, block lists with gaps,
# and forwarded blocks filed as libvshadow files them (CFReDS's NPS 2011 Drug Traffic image, 2026-10-21).
VSS_READER = "2"
# exFAT volumes indexed by this version of _build_exfat. 1: each entry's recorded UTC offsets in the ntfs column;
# 2: deleted directories entered while their clusters are free; 3: each live directory's clusters and how many of them
# the allocation bitmap marks free (`exfat_dir`: what an empty listing read, and a live directory the bitmap disowns);
# 4: a deleted file whose clusters another deleted entry claims too (`shared_with`); 5: a folder with a damaged part is
# listed but for that part, and said (it ended there, or was not listed); 6: clusters in use that nothing listed names
# (unnamed.py) are a problem where a folder can have lost its end.
EXFAT_READER = "6"
# FAT volumes indexed by this version of the walk. 1: deleted entries (0xE5) and deleted directories (fatdeleted.py);
# 2: times kept as the writer's wall clock, not converted through the zone of the machine indexing them; 3: exactly
# (centiseconds had gone through a float); 4: a deleted FAT32 file's first cluster inferred when one candidate alone
# is free and not blank (fatdeleted.narrowed); 5: a live directory listed where a deleted entry met before it names
# the same first cluster (what it held had been left out as a loop); 6: a deleted file whose clusters another deleted
# entry claims too (`shared_with`); 7: a folder with a damaged part is listed but for that part, and said, and the second
# FAT is read where the first is damaged; 8: a long name whose 8.3 entry is lost has no made-up size or time, and says so;
# 9: chains in use that nothing listed names, as exFAT's 6. 10: the attributes (hidden, system, read-only), which were left out.
FAT_READER = "10"
# UDF volumes indexed by this version of udf.py. 1: a deleted identifier whose address was cleared, or whose file entry
# now belongs to another file, is listed by name alone (it had been given that other entry's times).
# 2: such a name's note (`recovery_note`), pointing to udf-history; 3: names after a damaged identifier, live names whose
# file entry is damaged, and identifiers marked as a parent are listed (they were left out unsaid, or ended the listing);
# 4: exact times (they had gone through a float), and the note of a file whose end lies past its extents
UDF_READER = "4"
# JFFS2 volumes indexed by this version of jffs2.py. 1: deleted files whose inode nodes are left are listed with their
# metadata and contents (before, a deleted name was listed alone and such inodes were only counted), each with its
# note (`recovery_note`).
# 2: extended attributes; 3: NAND dumps, a deleted file's missing bytes; 4: names whose folder is not reachable (their
# inodes were said to have no name left); 5: a folder that a deleted one names too is not listed as deleted; 6: as Linux
# 6.8 reads the same volumes (tests/linuxvm): folder times, and deleted files on NOR flash; 7: whole nodes in what a
# damaged one says is its own; 8: what is lost of files that are not deleted
JFFS2_READER = "8"
# QNX volumes indexed by this version of qnxfs.py. 1: deleted files (QNX6's earlier snapshot and inodes marked
# deleted, QNX4's entries not in use) listed, with their notes. 2: files named "." or "..", and a second entry of a name,
# are listed (they were left out). 3: a live folder that a deleted one names too is not listed as deleted. 4: a damaged
# folder is not taken for an empty one. 5: an entry whose inode or long name is damaged is listed, with a note;
# a cleared slot whose name holds a slash too.
QNX_READER = "5"
# UFS volumes indexed by this version of ufs.py. 1: damaged folders are read past the damage, and said; two files of one
# name, and names of deleted files, are listed; 2: a superblock whose numbers cannot be right gives way to its copy
UFS_READER = "2"
# HFS+ and APFS volumes indexed by this version of apple.py. 1: HFS+'s Finder information (com.apple.FinderInfo) and
# when each name was put in its folder; 2: APFS times before 1970; 3: damage in HFS+'s
# catalog is said; 4: HFS+'s hard links that macOS before 10.5 and Linux made (they were listed as empty files), and
# those of folders, as links to where the volume keeps the folder; 5: HFS+ files whose attributes are lost keep their size.
# 6: the resource fork of a file with a decmpfs attribute that is not marked compressed; an APFS link's size; an HFS+ date of 0 is none
# 7: folders whose files are in iCloud or another cloud service are said to be listed in part; 8: a file's flags, its owner and group
APPLE_READER = "8"
# ISO 9660, Joliet and Rock Ridge trees indexed by this version of optical.py. 1: files past the end of an image cut
# short keep their size; 2: volume 0 is the Joliet tree where the Rock Ridge tree has no names of its own;
# 3: what is behind damage is found, and said (isowalk.py); 4: Rock Ridge's access, change and creation times;
# 5: its POSIX mode and owner, and both of these on a damaged disc too.
OPTICAL_READER = "5"
# ext and XFS: the POSIX mode in `attributes` (as the other Unix readers keep it) and the owner and group in the extra
# column as {"uid", "gid"} (the owner's decision of 2026-12-06: setuid files and find --mode); 1 was without them. 3: read as
# Linux 6.8 reads the same volumes (tests/linuxvm): times before 1970 and ext4's past 2038, and what followed it
# 4: what the journal holds that is not in place, among the index's problems (notreplayed.py)
UNIX_READER = "4"
UNIX_WALKED = ("ext", "xfs")
# LABEL@replayed (replayed.py), ext: 2, with its fast commits (extfast.py)
REPLAY_READER = "2"
# LABEL@replayed, XFS (xfsreplay.py): 1, version 5, without what the log had begun and not finished
# 2: the block map updates it had begun are finished. 3: what an entry is comes from its inode
XFS_REPLAY_READER = "3"
# ext, as it lies and replayed. 1: a file whose inode holds nothing is said to be lost, not listed as empty
# 2: what an entry is comes from its inode, not from the folder that names it
# 3: names and link targets that are encrypted (fscrypt) are as Linux shows them without the key, and the entries are said to be encrypted
EXT_READER = "3"
# XFS as it lies. 1, version 5: inodes and folder blocks that fail their checksum, or are not where they say, are said
# 2: what an entry is comes from its inode, not from the folder that names it
XFS_READER = "2"
# Btrfs volumes indexed by this version of btrfs.py. 1: as Linux 6.8 reads the same volumes (tests/linuxvm): times
# before 1970, and what followed it. 2: tree blocks checked, and read from their second copy where the first is damaged
# 3: what the log tree holds that is not in place, among the index's problems (btrfslog.py)
BTRFS_READER = "3"
# F2FS volumes indexed by this version of f2fs.py. 1: as Linux 6.8 reads the same volumes (tests/linuxvm): times before
# 1970, link targets that are not UTF-8, the runs of compressed files, and a note on files synced after the last checkpoint. 2: a
# damaged folder is not taken for an empty one. 3: names of another folder's block are said to be so
# 4: a name whose inode holds nothing is said to be so, and has no times; the second superblock where the first has lost a sector; and
# a folder's places in use that hold no entry are said; 5: each encrypted entry is said to be one
F2FS_READER = "5"
# ReiserFS volumes indexed by this version of reiserfs.py. 1: as Linux 6.8 reads the same volumes (tests/linuxvm): link
# targets that are not UTF-8, items outside their leaf's keys, and a note on a journal still to be replayed. 2: objects no folder names are listed, and what a damaged tree does not
# give is said of the folder and the file
REISERFS_READER = "2"
# EROFS volumes indexed by this version of erofs.py. 1: as Linux 6.8 reads the same volumes (tests/linuxvm): times before
# 1970, and link targets that are not UTF-8. 2: an inode of zeros is said, not taken for something empty
# 3: a packed inode whose end lies beside its index, not rotated: a folder or a link's target could be read from it
EROFS_READER = "3"
# ReiserFS, EROFS and F2FS: 1: names after or beside a damaged one, and files named "." or "..", are listed, each with
# its note (they were left out)
FOLDER_READER = "1"
# The names in zip, CAB and RAR 4 archives that say no character set are read together: 1 had none of it (2027-01-02)
ARCHIVE_READER = "2"
# ReFS volumes indexed by this version of _build_refs. 1: files deleted within the metadata log listed under
# /$LogOnly, deleted, one row per file; 2: a live entry the log deletes, renames or moves after the checkpoint says so
# (recovery_note)
REFS_READER = "2"
MAX_LOG_DELETED = 100_000            # files deleted within the metadata log listed in the index (a crafted log is long)
FOLDER_READ = ("reiserfs", "erofs", "f2fs")
# NTFS volumes with damaged MFT records: 1: what is left around one is listed, with its note, and the entries of a lost
# folder are kept together. 2: the build's warnings are among the index's problems. 3: a deleted file says when another
# deleted one claims its clusters. 4: that one by its record's number, and where not all was compared. 5: what was deleted
# with its folder is listed in it. Indexes that counted no deleted and no damaged record stay as they are
NTFS_READER = "5"
MAX_CLAIMED_RUNS = 2_000_000         # runs of deleted NTFS files compared with each other
MOST_DECODED = 4                     # times that many are looked at: with the sparse ones, and those of no cluster
MAX_FOLDED = 500_000                 # names of folders kept upper-cased (_folder_names)
MAX_SHARED_STREAMS = 64              # streams of one deleted file said to share clusters
MAX_ATTRIBUTE_HISTORY = 256          # earlier extended attributes kept for one entry (JFFS2)
# readers whose entries' notes are indexed (`recovery_note`); ext's and XFS's are LINK_UNREAD
RECOVERY_NOTE_FS = ("ntfs", "refs", "jffs2", "qnx", "udf", "ufs", "hfs", *FOLDER_READ, *UNIX_WALKED)
LINK_UNREAD = "its link target could not be read"
MAX_PATH = 32767     # characters: the Windows limit; longer paths are listed under ORPHAN_DIR (_Names.place)
BATCH = 5000
DIR_RETRY_WAITS = (5, 20)          # seconds before listing a directory again after a remote read failed
MAX_UNREADABLE_KEPT = 1000         # unreadable directories named in the index's meta (all are counted)


_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _ns(value) -> int | None:
    """Convert a datetime (or ns int) to integer nanoseconds since the epoch. A naive datetime (dissect.fat gives FAT's
    local times so: FAT records no zone) is the writer's wall-clock time, kept as if it were UTC, as exFAT's times
    without an offset are; datetime.timestamp() would read it in the zone of the machine running cdexp, so the same
    image gave different times on different machines."""
    if value is None:
        return None
    if isinstance(value, int):
        return value
    try:
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        # Exact: timestamp() * 1e9 goes through a float (0.57 s became 0.569999872)
        delta = value - _EPOCH_UTC
        return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000
    except (ValueError, OverflowError, OSError):
        return None


_INT64 = (-(1 << 63), (1 << 63) - 1)


def _fit_int64(value):
    if isinstance(value, int) and not _INT64[0] <= value <= _INT64[1]:
        return float(value)         # rounded, so that sorting and ranges work; the exact value goes in `exact`
    return value


_COLUMNS = ("path", "parent_path", "name", "kind", "size", "ref", "deleted", "btime", "mtime", "ctime", "atime",
            "fn_btime", "fn_mtime", "link", "streams", "attributes", "reparse_tag", "ntfs", "fn_ctime", "fn_atime",
            "added")
_EXACT_AT = frozenset(i for i in range(len(_COLUMNS)) if 7 <= i <= 12 or i >= 18 or i == 5)


def _exact_of(row: tuple) -> str | None:
    """The `exact` column of a row to insert: its times and ref past SQLite's 64-bit INTEGER, as decimal text."""
    exact = {_COLUMNS[i]: str(v) for i, v in enumerate(row)
             if i in _EXACT_AT and isinstance(v, int) and not _INT64[0] <= v <= _INT64[1]}
    return json.dumps(exact) if exact else None


_WHERE_EXACT: dict = {}     # id(cursor.description) -> (that description, the `exact` column's position or None)


def exact_row(cursor, values):
    """The row factory of an index: sqlite3.Row, with a time or ref past 64 bits given back exactly from `exact`
    (SQLite keeps it as a float, rounded: 9999-12-31T23:59:59 was read as 23:59:58.999986176, and two refs past
    2^63 could read as one). A query that does not select `exact` gets the rounded values."""
    description = cursor.description
    known = _WHERE_EXACT.get(id(description))
    if known is None or known[0] is not description:
        names = [d[0] for d in description]
        known = (description, names.index("exact") if "exact" in names else None,
                 {n: i for i, n in enumerate(names)})
        if len(_WHERE_EXACT) > 256:
            _WHERE_EXACT.clear()
        _WHERE_EXACT[id(description)] = known
    at = known[1]
    if at is not None and values[at] is not None:
        values = list(values)
        for column, text in json.loads(values[at]).items():
            where = known[2].get(column)
            if where is not None:
                values[where] = int(text)
    return sqlite3.Row(cursor, tuple(values))


def ref_paths(db, where: str) -> dict[int, str]:
    """{ref: path} of the entries `where` (an SQL condition) selects, each ref exact: `SELECT ref` alone gives a ref
    past 2^63 (a crafted ReFS object ID) as the column's rounded float."""
    out = {}
    for ref, path, exact in db.execute(f"SELECT ref, path, exact FROM entries WHERE {where}"):
        if isinstance(ref, float) and exact is not None:
            ref = int(json.loads(exact).get("ref", ref))
        out[ref] = path
    return out


def row_factory(db) -> object:
    """exact_row where the index holds a value past 64 bits, else sqlite3.Row (in C: no cost to other volumes)."""
    try:
        found = db.execute("SELECT 1 FROM entries WHERE exact IS NOT NULL LIMIT 1").fetchone()
    except sqlite3.OperationalError:                # an index of an earlier schema, about to be rebuilt
        found = None
    return exact_row if found else sqlite3.Row


def _join(parent: str, name: str) -> str:
    return f"/{name}" if parent == "/" else f"{parent}/{name}"


class _Names:
    """Names as stored: '/' and NUL escaped (names.escape_component), counted so the index build can warn.

    A path longer than MAX_PATH is not stored: a crafted chain of thousands of nested directories would make the
    index grow with the square of its depth (every row holds its full path). Such an entry is listed under
    ORPHAN_DIR by name instead, and counted."""

    def __init__(self):
        self.escaped = 0
        self.too_deep = 0

    def __call__(self, name: str) -> str:
        escaped = escape_component(name)
        if escaped != name:
            self.escaped += 1
        return escaped

    def place(self, parent: str, name: str) -> tuple[str, str]:
        """(path, parent path) for a name in `parent`, moved under ORPHAN_DIR when the path is too long."""
        path = _join(parent, name)
        if len(path) > MAX_PATH:
            self.too_deep += 1
            return _join(ORPHAN_DIR, name), ORPHAN_DIR
        return path, parent

    def report(self, log, info: dict) -> dict:
        if self.escaped:
            log(f"warning: {self.escaped} names contain '/' or NUL, which no file system allows in a name; they are "
                f"shown with \\x2f and \\x00 so they stay in their own directory")
        if self.too_deep:
            log(f"warning: {self.too_deep} entries are nested so deep that their path is over {MAX_PATH} characters; "
                f"they are listed under {ORPHAN_DIR}")
        info.update(escaped_names=self.escaped, too_deep=self.too_deep)
        return info


_NAME_COLUMNS = (0, 1, 2, 13)       # path, parent_path, name, link: escaped in Index._insert


def _upper_one_to_one(text: str) -> str:
    """Each character upper-cased where that gives one character (NTFS's and FAT's own folding is one code unit to
    one), the rest as they are; and never a character outside ASCII to one in it (Python takes ſ to S and ı to I,
    which would let /KEYſ.TXT find keys.txt, another file: our commit security review of 6ec96e3a)."""
    return "".join(u if len(u := c.upper()) == 1 and (c.isascii() or not u.isascii()) else c for c in text)


def _composed(text: str) -> str:
    return unicodedata.normalize("NFC", text)


def _composed_upper(text: str) -> str:
    return _upper_one_to_one(_composed(text))


OF_WINDOWS = ("system32", "ntuser.dat", "winevt", "prefetch", "appdata", "$recycle.bin", "$mft")       # names that only Windows gives


class Index:
    def __init__(self, path: Path, any_thread: bool = False):
        self.path = path
        self.sizes_unknown = 0          # sizes past SQLite's 64-bit INTEGER, stored as its largest value (_insert)
        self.stays = False              # kept beside the index whose place it could not take (_put_or_keep)
        self.kept_before = ""           # build_index gave the index made before, not the new one: why (_before)
        self._folded: dict = {}         # {(folder, length): {upper-cased: names}} for _lookup_folded
        self._folded_held, self._folded_at = 0, -1
        self._named = False             # whether the database has find's own comparison of names
        self.db = sqlite3.connect(sqlite_path(path), check_same_thread=not any_thread)     # a long path on Windows (winpath)
        try:
            self._add_exact()
            self.db.executescript(SCHEMA)
        except BaseException:
            self.db.close()                 # not a usable index (a file that is not one): nothing for a caller to close
            raise

    def _add_exact(self) -> None:
        """An index made before schema 22 has no column `exact`, and SCHEMA's own index on it fails there: the volume
        could not be opened at all, where `complete` should say that it is to be indexed again. The column is added
        empty, so an earlier cdexp still reads the file as before."""
        columns = [row[1] for row in self.db.execute("PRAGMA table_info(entries)")]
        if columns and "exact" not in columns:
            try:
                self.db.execute("ALTER TABLE entries ADD COLUMN exact TEXT")
            except sqlite3.OperationalError as exc:
                if "duplicate column" not in str(exc):      # another process added it since
                    raise

    @property
    def complete(self) -> bool:
        # every reader's version, by the end of its name: one left out of a list here was never found equal, and its
        # volumes were indexed again at each opening
        meta = dict(self.db.execute("SELECT key, value FROM meta WHERE key IN ('complete', 'schema', 'volume', "
                                    "'fs_type', 'corrupt_records', 'deleted_records') OR substr(key, -7) = '_reader'"))
        if meta.get("complete") != "1" or meta.get("schema") != SCHEMA_VERSION:
            return False
        if meta.get("fs_type") == "exfat" and meta.get("exfat_reader") != EXFAT_READER:
            return False   # built before the UTC offsets were indexed: built again (exFAT volumes only)
        if meta.get("fs_type") == "fat" and meta.get("fat_reader") != FAT_READER:
            return False   # built before deleted entries were indexed: built again (FAT volumes only)
        if meta.get("fs_type") == "udf" and meta.get("udf_reader") != UDF_READER:
            return False   # deleted identifiers given another entry's times: built again (UDF volumes only)
        if meta.get("fs_type") == "jffs2" and meta.get("jffs2_reader") != JFFS2_READER:
            return False   # deleted files only counted: built again (JFFS2 volumes only)
        if meta.get("fs_type") == "qnx" and meta.get("qnx_reader") != QNX_READER:
            return False   # deleted files not listed: built again (QNX volumes only)
        if meta.get("fs_type") == "ufs" and meta.get("ufs_reader") != UFS_READER:
            return False   # names after damage left out without a word: built again (UFS volumes only)
        if meta.get("fs_type") == "ntfs" and meta.get("ntfs_reader") != NTFS_READER and \
                (meta.get("corrupt_records", "0") != "0" or meta.get("deleted_records") != "0"):
            return False   # what lies beside a damaged MFT record was left out, or no word of the clusters two deleted
            #                files claim: built again (such volumes only)
        if meta.get("fs_type") in ("hfs", "apfs") and meta.get("apple_reader") != APPLE_READER:
            return False   # no Finder information, or 1969 read as 2554: built again (HFS+ and APFS volumes only)
        if meta.get("fs_type") == "iso9660" and meta.get("optical_reader") != OPTICAL_READER:
            return False   # a cut image's files listed at the size left of them: built again (these discs only)
        if meta.get("fs_type") == "btrfs" and meta.get("btrfs_reader") != BTRFS_READER:
            return False   # tree blocks not checked, or no word of the log tree: built again (Btrfs volumes only)
        if meta.get("fs_type") == "f2fs" and meta.get("f2fs_reader") != F2FS_READER:
            return False   # times before 1970 read 2^64 s late, and others: built again (F2FS volumes only)
        if meta.get("fs_type") == "reiserfs" and meta.get("reiserfs_reader") != REISERFS_READER:
            return False   # link targets not UTF-8 given with their bytes lost: built again (ReiserFS volumes only)
        if meta.get("fs_type") == "erofs" and meta.get("erofs_reader") != EROFS_READER:
            return False   # times before 1970 read 2^64 s late, and link targets: built again (EROFS volumes only)
        if meta.get("fs_type") in UNIX_WALKED and meta.get("unix_reader") != UNIX_READER:
            return False   # built before modes and owners were kept: built again (ext and XFS volumes only)
        if meta.get("fs_type") == "ext" and meta.get("ext_reader") != EXT_READER:
            return False   # types were those the folders give, and links not read for that: built again (ext volumes only)
        if meta.get("fs_type") == "xfs" and not (meta.get("volume") or "").endswith("@replayed") \
                and meta.get("xfs_reader") != XFS_READER:
            return False   # inodes and folders not checked: built again (XFS volumes only)
        if meta.get("fs_type") == "archive" and meta.get("archive_reader") != ARCHIVE_READER:
            return False
        if meta.get("fs_type") == "refs" and meta.get("refs_reader") != REFS_READER:
            return False   # files deleted within the log not listed: built again (ReFS volumes only)
        if meta.get("fs_type") in FOLDER_READ and meta.get("folder_reader") != FOLDER_READER:
            return False   # names beside a damaged one not listed: built again (these volumes only)
        if (meta.get("volume") or "").endswith("@replayed"):        # made by another reading of the journal
            if meta.get("fs_type") == "xfs" and meta.get("xfs_replay_reader") != XFS_REPLAY_READER:
                return False
            if meta.get("fs_type") != "xfs" and meta.get("replay_reader") != REPLAY_READER:
                return False
        # A shadow copy's index from an older VSS reader holds what that reader got wrong: built again
        return "@vss" not in (meta.get("volume") or "") or meta.get("vss_reader") == VSS_READER

    def meta(self) -> dict:
        return dict(self.db.execute("SELECT key, value FROM meta"))

    def build_id(self) -> str | None:
        """What this build of the index is known by (build_of)."""
        return build_of(self.meta())

    def hold(self) -> str | None:
        """build_id, and this build stays the one that is read here until the connection is closed: a new one is put in the
        place of an open index too, between two reads of it (_put, which waits for a read that has not ended)."""
        if not self.db.in_transaction:
            self.db.execute("BEGIN")
        return self.build_id()

    def problems(self) -> list[str]:
        """What the build noted as not read, odd, or not as the system that wrote the volume would show it (the
        reader's problems, and a journal not replayed): `info`, the GUI's volume list and an export's manifest say it,
        `ls` and `find` that there is some."""
        return meta_problems(self.meta())

    def unreadable(self) -> dict:
        """{path: why} of the directories the build could not list (the first MAX_UNREADABLE_KEPT; meta's
        unreadable_dirs counts them all): what they held is missing from the index."""
        row = self.db.execute("SELECT value FROM meta WHERE key = 'unreadable_paths'").fetchone()
        try:
            found = json.loads(row[0]) if row else {}
        except ValueError:
            return {}
        return found if isinstance(found, dict) else {}

    def unread_above(self, path: str) -> tuple[str, str] | None:
        """(directory, why) when `path` is an unreadable directory or under one, else None. Names are compared with
        their case folded, on every file system: Windows paths ignore case, a client's spelling need not be the
        volume's, and a folder flagged that need not be is the safe mistake (the adversarial review of 2026-11-12:
        /WINDOWS/SYSTEM32/drivers under an unread /Windows/System32 was said to be read)."""
        unreadable = self.unreadable()
        if not unreadable:
            return None
        folded = {}
        for name, why in unreadable.items():
            folded.setdefault(name.casefold(), (name, why))
        current = ("/" + path.strip("/") if path.strip("/") else "/").casefold()
        while True:
            if current in folded:
                return folded[current]
            if current == "/":
                return None
            current = current.rsplit("/", 1)[0] or "/"

    def unread_unnamed(self) -> int:
        """How many directories the build could not read are not among the named ones (unreadable()): they could be
        anywhere on the volume."""
        try:
            return max(0, int(self.meta().get("unreadable_dirs") or 0) - len(self.unreadable()))
        except ValueError:
            return 0

    def unanswered(self, paths=None, below: bool = True) -> int:
        """How many folders the disk's source did not answer for when the index was built (not those damaged on the
        disk), of the ones that bear on `paths` (one, or several; None: the whole volume): they hold one of them, or,
        with `below`, lie under one. 0 too for an index that does not know (_Unreadable.report): its `unreadable_dirs`
        are said as ever."""
        meta = self.meta()
        try:
            count, named = int(meta.get("unanswered_dirs") or 0), json.loads(meta.get("unanswered_paths") or "[]")
        except ValueError:
            return 0
        if not count:
            return 0
        wanted = [paths] if isinstance(paths, str) else [p for p in paths or [] if isinstance(p, str)]
        wanted = [("/" + p.replace("\\", "/").strip("/")).rstrip("/").casefold() for p in wanted]
        if not wanted or "" in wanted and below or any("*" in p for p in wanted):
            return count
        folders = [p.rstrip("/").casefold() for p in named]
        return sum(1 for folder in folders if any(
            p == folder or p.startswith(folder + "/") or below and folder.startswith(p + "/") for p in wanted))

    def lookup(self, path: str):
        path = "/" + path.strip("/") if path.strip("/") else "/"
        if any("\ud800" <= c <= "\udfff" for c in path):
            return None  # not storable, so never stored (as lookup_all): it raised UnicodeEncodeError (D-502)
        return self.db.execute(
            "SELECT * FROM entries WHERE path = ? ORDER BY deleted LIMIT 1", (path,)
        ).fetchone()

    def _windows_archive(self) -> bool:
        """Whether this is an archive with files of Windows, which ignores case: a copy can have its paths in any."""
        return self.db.execute(f"SELECT 1 FROM meta WHERE key = 'fs_type' AND value = 'archive' AND EXISTS (SELECT 1 FROM entries WHERE name COLLATE NOCASE "
                               f"IN ({', '.join('?' * len(OF_WINDOWS))}))", OF_WINDOWS).fetchone() is not None

    def lookup_all(self, path: str, case_insensitive: bool = False):
        """All entries at a path (several can share one), those not deleted first. NTFS and FAT match names case-insensitively: a deleted
        one of the exact spelling does not hide the one that is there in another. So it is in an archive of files from Windows, asked or not."""
        path = "/" + path.strip("/") if path.strip("/") else "/"
        if any("\ud800" <= c <= "\udfff" for c in path):
            return []  # not storable, so never stored: such names are kept as \uXXXX text (names.py)
        rows = self.db.execute("SELECT * FROM entries WHERE path = ? ORDER BY deleted, ref", (path,)).fetchall()
        if all(r["deleted"] for r in rows) and (case_insensitive or self._windows_archive()):
            rows = self.db.execute("SELECT * FROM entries WHERE path = ? COLLATE NOCASE ORDER BY deleted, ref",
                                   (path,)).fetchall()
            if not path.isascii() and all(r["deleted"] for r in rows):
                rows = self._lookup_folded(path) or rows
        if not path.isascii() and all(r["deleted"] for r in rows) and self._of_apple():
            rows = self._lookup_folded(path, _composed_upper if case_insensitive else _composed) or rows
        return rows

    def _of_apple(self) -> bool:
        """HFS+ and APFS, also those that tell capitals from small letters, take a composed and a decomposed name for one."""
        return self.db.execute("SELECT 1 FROM meta WHERE key = 'fs_type' AND value IN ('hfs', 'apfs')").fetchone() is not None

    def other_form(self, path: str):
        """An entry whose path differs from one that is not here in capitals or in the form of its accents only, or None: for a message, never to
        be read in its place."""
        if not textform.other_than_ascii(path):
            return None
        return next(iter(self._lookup_folded("/" + path.strip("/"), textform.key)), None)

    def _lookup_folded(self, path: str, fold=None):
        """NOCASE folds ASCII only, so /CAFÉ.TXT never found Café.txt (the engineering review's D-1005). Each name
        compared upper-cased one character to one, as NTFS's upcase table and FAT's long names map them (a character
        whose upper case is longer, as ß, stays as it is), one component at a time: of each folder, only the names of
        the same length are read. Every match is followed and returned, with no cap: a volume's names are its
        writer's, and a cap would let many look-alike folders hide the real one (our commit security review of
        4a5ddb40); each path followed is a distinct entry of the index, so the work is bounded by it.
        With `fold`, by that in place of the capitals, and of each folder all names: their lengths can differ."""
        parents = ["/"]
        for part in path.strip("/").split("/"):
            wanted = (fold or _upper_one_to_one)(part)
            found = []
            for parent in parents:
                found += [parent.rstrip("/") + "/" + name for name in self._folder_names(parent, None if fold else len(part), fold).get(wanted, ())]
            parents = sorted(set(found))
            if not parents:
                return []
        rows = []
        for found_path in parents:
            rows += self.db.execute("SELECT * FROM entries WHERE path = ?", (found_path,)).fetchall()
        return sorted(rows, key=lambda row: (row["deleted"], row["ref"]))   # as the other lookups order them

    def _folder_names(self, parent: str, length: int | None, fold=None) -> dict[str, list]:
        """{upper-cased, or folded: the names} of a folder, of one length or of all. Kept, as a list of commands can ask for thousands of names in one folder,
        each of which read them all: up to MAX_FOLDED names, and until the index is written to."""
        if self._folded_at != self.db.total_changes or self._folded_held > MAX_FOLDED:
            self._folded, self._folded_held, self._folded_at = {}, 0, self.db.total_changes
        if (names := self._folded.get((parent, length, fold))) is None:
            names = self._folded[parent, length, fold] = {}
            for (name,) in self.db.execute("SELECT DISTINCT name FROM entries WHERE parent_path = ? AND (? IS NULL OR length(name) = ?)", (parent, length, length)):
                names.setdefault((fold or _upper_one_to_one)(name), []).append(name)
                self._folded_held += 1
        return names

    def lookup_ref(self, ref: int):
        # past SQLite's 64-bit integers no entry has the ref: not found, never an OverflowError (the engineering
        # review's D-802: @N with N past 2^63-1)
        if not -(1 << 63) <= ref < (1 << 63):
            return self.db.execute("SELECT * FROM entries WHERE exact IS NOT NULL AND json_extract(exact, '$.ref') = ? "
                                   "ORDER BY deleted LIMIT 1", (str(ref),)).fetchone()
        return self.db.execute("SELECT * FROM entries WHERE ref = ? ORDER BY deleted LIMIT 1", (ref,)).fetchone()

    def children(self, path: str, include_deleted: bool = True, limit: int | None = None, offset: int = 0):
        """A directory's entries, directories first; with `limit`, one page of them (the order is total,
        so pages never overlap or skip an entry)."""
        path = "/" + path.strip("/") if path.strip("/") else "/"
        query = "SELECT * FROM entries WHERE parent_path = ?"
        if not include_deleted:
            query += " AND deleted = 0"
        query += " ORDER BY kind != 'dir', name COLLATE NOCASE, id"
        if limit is None:
            return self.db.execute(query, (path,)).fetchall()
        return self.db.execute(query + " LIMIT ? OFFSET ?", (path, limit, offset)).fetchall()

    def child_count(self, path: str, include_deleted: bool = True) -> int:
        """How many entries `children` gives for a directory."""
        path = "/" + path.strip("/") if path.strip("/") else "/"
        query = "SELECT COUNT(*) FROM entries WHERE parent_path = ?"
        if not include_deleted:
            query += " AND deleted = 0"
        return self.db.execute(query, (path,)).fetchone()[0]

    def walk(self, path: str = "/"):
        """Every entry below `path`, each folder's once: a live and a deleted folder at one path both list the
        children at that path, and each was walked, so every child came twice (the engineering review's D-502)."""
        stack, seen = [path], {path}
        while stack:
            current = stack.pop()
            for row in self.children(current):
                yield row
                if row["kind"] == "dir" and row["path"] not in seen:
                    seen.add(row["path"])
                    stack.append(row["path"])

    def find(self, pattern: str, include_deleted: bool = True, only_deleted: bool = False):
        """Entries whose name matches a * and ? pattern, in capitals of any script, and with its accents composed or decomposed."""
        def like(text: str) -> str:
            return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_").replace("*", "%").replace("?", "_")

        query, asked = "SELECT * FROM entries WHERE name LIKE ? ESCAPE '\\'", []
        if textform.other_than_ascii(pattern):
            # a name in ASCII alone matches in another way than LIKE's only where the pattern's key is in ASCII and the pattern is not (ß: ss)
            self.db.create_function("cdexp_named", 2, textform.matches, deterministic=True) if not self._named else None
            self._named = True
            query, asked = query.replace("name LIKE", "(name LIKE") + " OR length(name) != length(CAST(name AS BLOB)) AND cdexp_named(?, name))", [pattern]
            if not pattern.isascii() and (folded := textform.key(pattern)).isascii():
                query, asked = query.replace("(name LIKE", "(name LIKE ? ESCAPE '\\' OR name LIKE"), [like(pattern), pattern]
                pattern = folded
        if only_deleted:
            query += " AND deleted = 1"
        elif not include_deleted:
            query += " AND deleted = 0"
        # a cursor: callers may stop early. By id where two entries share a path, so that every search of one build gives
        # them in one order, and a next page goes on where the last one ended
        return self.db.execute(query + " ORDER BY path, id", (like(pattern), *asked))

    def find_streams(self, pattern: str, include_deleted: bool = True, only_deleted: bool = False):
        """(entry, stream name) for NTFS alternate data streams whose name matches a * and ? pattern."""
        query = "SELECT * FROM entries WHERE streams IS NOT NULL AND streams != '{}'"
        if only_deleted:
            query += " AND deleted = 1"
        elif not include_deleted:
            query += " AND deleted = 0"
        for row in self.db.execute(query + " ORDER BY path, id"):
            for name in sorted(json.loads(row["streams"])):  # in (path, name) order, like find
                if textform.matches(pattern, name):
                    yield row, name

    def timeline(self, include_deleted: bool = True):
        query = "SELECT * FROM entries"
        if not include_deleted:
            query += " WHERE deleted = 0"
        return self.db.execute(query)

    def _reset(self):
        self.db.executescript("DROP TABLE IF EXISTS entries; DROP TABLE IF EXISTS meta;")
        self.db.executescript(SCHEMA)

    def _insert(self, rows):
        # Path, parent, name and link: a lone surrogate (a reader's surrogateescape of a byte that is not UTF-8)
        # cannot be stored, and one such name failed the whole volume's build (squashfs, qnxfs, ufs, through
        # _build_optical: the engineering review's D-1004, 2026-12-15). Escaped here, where every build's rows pass,
        # as _walk already did for its own.
        # Times are ns since 1970 in SQLite's signed 64-bit INTEGER, which covers 1678-2262 only.
        # NTFS can hold 1601 to ~30828 (anti-forensic tools set such dates), so an out-of-range value is stored
        # rounded (a float: decimal text was turned into one by the column's INTEGER affinity anyway) and exactly in
        # `exact`, which exact_row gives back.
        # A ref (an identifier: a crafted ReFS object ID packs past 2^63) is kept so too, as a time is; a size that large is no file's and readers compare sizes as numbers, so it is stored as the largest
        # INTEGER, which every size cap refuses (NULL passed `(size or 0) > cap`: our commit security review of
        # 35f2091a), counted and said when the build ends. Either aborted the whole build (the engineering review's
        # D-502).
        rows = raw = [(*row, *([None] * (21 - len(row)))) for row in rows]
        rows = [tuple(_fit_int64(v) if i in _EXACT_AT
                      else self._size_in_range(v) if i == 4
                      else escape_lone_surrogates(v) if i in _NAME_COLUMNS and isinstance(v, str) else v
                      for i, v in enumerate(row)) for row in rows]
        # a value past 64 bits is a float now, and no other column holds one: the check is in C for every row
        rows = [(*fitted, _exact_of(row) if float in map(type, fitted) else None) for row, fitted in zip(raw, rows)]
        self.db.executemany(
            "INSERT INTO entries (path, parent_path, name, kind, size, ref, deleted, btime, mtime, ctime, atime,"
            " fn_btime, fn_mtime, link, streams, attributes, reparse_tag, ntfs, fn_ctime, fn_atime, added, exact)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            rows,
        )

    def _size_in_range(self, size):
        if isinstance(size, int) and not _INT64[0] <= size <= _INT64[1]:
            self.sizes_unknown += 1
            return _INT64[1]
        return size

    def _finish(self, info: dict):
        if self.sizes_unknown:
            info["sizes_unknown"] = self.sizes_unknown
        info["complete"] = "1"
        info["schema"] = SCHEMA_VERSION
        info["vss_reader"] = VSS_READER
        info["exfat_reader"] = EXFAT_READER
        info["fat_reader"] = FAT_READER
        info["udf_reader"] = UDF_READER
        info["jffs2_reader"] = JFFS2_READER
        info["qnx_reader"] = QNX_READER
        info["ufs_reader"] = UFS_READER
        info["archive_reader"] = ARCHIVE_READER
        info["ntfs_reader"] = NTFS_READER
        info["unix_reader"] = UNIX_READER
        info["replay_reader"] = REPLAY_READER
        info["xfs_replay_reader"] = XFS_REPLAY_READER
        info["xfs_reader"] = XFS_READER
        info["ext_reader"] = EXT_READER
        info["apple_reader"] = APPLE_READER
        info["optical_reader"] = OPTICAL_READER
        info["btrfs_reader"] = BTRFS_READER
        info["f2fs_reader"] = F2FS_READER
        info["reiserfs_reader"] = REISERFS_READER
        info["erofs_reader"] = EROFS_READER
        info["refs_reader"] = REFS_READER
        info["folder_reader"] = FOLDER_READER
        info["source_rule"] = SOURCE_RULE
        info["built_at"] = str(int(time.time()))
        info["build_id"] = secrets.token_hex(16)        # another for every build: its time is to the second only
        from . import build

        info["tool_version"] = build.version()          # the exact build (build.py) and its parsers
        info["tool_libraries"] = json.dumps(build.libraries())
        self.db.executemany("INSERT OR REPLACE INTO meta VALUES (?, ?)", [(k, str(v)) for k, v in info.items()])
        self.db.commit()
        self.db.row_factory = row_factory(self.db)


def open_index(path: Path) -> Index:
    index = Index(path)
    index.db.row_factory = row_factory(index.db)
    return index


def build_of(meta: dict) -> str | None:
    """A value that another build of the index does not have: a random one, or for an index made before there was one
    (2026-12-25) the second it was built in. The GUI's API gives it, so that a client can tell that what it worked out from
    an index is of an earlier one: the command line can build it again at any time (the MCP server, 2026-12-25)."""
    return meta.get("build_id") or (f"time-{meta['built_at']}" if meta.get("built_at") else None)




def gaps_said(count: int, partial: int, when: str = "", index: str = "the index") -> str:
    """How many directories an index build could not read (of `count`, which has both), how many it read in part, and what
    that means for the index: all of a volume's names were there where these were said not to be read (the MCP server,
    2026-12-25)."""
    lost, said = count - partial, []
    if lost:
        said.append(f"{lost} director{'y' if lost == 1 else 'ies'} could not be read{when}, so what "
                    f"{'it holds' if lost == 1 else 'they hold'} is missing from {index}")
    if partial:
        said.append(f"{partial}" + ("" if lost else " directory" if partial == 1 else " directories")
                    + f" {'was' if partial == 1 else 'were'} read in part{when}, so some of "
                    f"{'its' if partial == 1 else 'their'} entries can be missing or wrong")
    return ", and ".join(said)


def meta_gaps(meta: dict) -> tuple[int, int]:
    """(the directories an index build could not read, or not whole, how many of them it read in part), by its meta. An
    index made before 2026-12-25 counts the second by the names it kept."""
    try:
        count = max(0, int(meta.get("unreadable_dirs") or 0))
        if meta.get("partial_dirs") is not None:
            return count, min(count, max(0, int(meta["partial_dirs"])))
        named = json.loads(meta.get("unreadable_paths") or "{}")
    except ValueError:
        return 0, 0
    return count, min(count, sum(str(why).startswith(IN_PART) for why in named.values()) if isinstance(named, dict) else 0)


TRY_AGAIN = "index the volume again to try them again"


def try_again(count: int, unanswered: int | None, not_here: int = 0) -> str:
    """What to do about `count` directories an index build could not read, `unanswered` of them because the disk's source
    did not answer (None: not known). A new index brings back only those: the others are damaged on the disk, and one
    message said to index again where another said not to (the MCP server's evaluation, 2026-12-24)."""
    if unanswered is None or unanswered >= count:
        return TRY_AGAIN
    why = "damaged or overwritten on the disk"
    if not_here:            # folders whose files are in a cloud service (unread.NOT_HERE)
        why = "not on this disk" if not_here >= count - unanswered else f"{why}, or not on it"
    if not unanswered:
        return f"indexing again would not bring them back: they are {why}"
    return f"index the volume again to try again the {unanswered} the disk's source did not give (the rest are {why})"


def meta_try_again(*metas: dict) -> str:
    """try_again of an index, or of several, by their meta."""
    try:
        gaps = [(int(m["unreadable_dirs"]), m.get("unanswered_dirs")) for m in metas if int(m.get("unreadable_dirs") or 0)]
        return try_again(sum(count for count, _ in gaps),
                         None if not gaps or any(lost is None for _, lost in gaps) else sum(int(lost) for _, lost in gaps),
                         sum(int(m.get("not_here_dirs") or 0) for m in metas))
    except ValueError:
        return TRY_AGAIN


def meta_problems(meta: dict) -> list[str]:
    try:
        found = json.loads(meta.get("problems") or "[]")
    except ValueError:
        return []
    # (an index made before 2026-12-24 holds the old words)
    return [str(problem).replace(TRY_AGAIN, meta_try_again(meta)) for problem in found] if isinstance(found, list) else []


NOT_LOOKED = ("the image has sectors its acquisition could not read, and this index was made before cdexp noted whether the "
              "list of files is made from any: index the volume again to know")


def never_read_said(meta: dict, disk) -> dict:
    """{"never_read_bytes": of what the list was made from, 0 for none, None where the build did not look}; {} for a disk
    whose image records no such sectors."""
    if disk is None or not neverread.keeps(disk):
        return {}
    said = str(meta.get("never_read_bytes"))
    return {"never_read_bytes": int(said) if said.isdecimal() else None}


def recorded_problems(path: Path, volume, disk=None) -> list[str]:
    """The problems a finished index of `volume` recorded, read from its file, after NOT_LOOKED where that holds for
    `disk`; [] where there is no such index. Nothing is built or written."""
    from types import SimpleNamespace

    if not path.exists():
        return []
    try:
        db = sqlite3.connect(sqlite_uri(path, "mode=ro"), uri=True)
        try:
            if not Index.complete.fget(SimpleNamespace(db=db)):
                return []
            meta = dict(db.execute("SELECT key, value FROM meta"))
        finally:
            db.close()
    except sqlite3.Error:
        return []
    place = getattr(volume, "place", getattr(volume, "offset", None))
    moved = isinstance(place, int) and meta.get("volume_offset") not in (None, str(place))
    if meta.get("volume") != volume.label or moved or other_kind(meta, volume):
        return []
    unknown = never_read_said(meta, disk).get("never_read_bytes", 0) is None
    return [NOT_LOOKED] * unknown + meta_problems(meta)


def other_kind(meta: dict, volume) -> bool:
    """Whether an index was built when its volume was taken for something else: an archive that is a file system now
    (a ZIP near the end of an image hid the image's file system before 2026-12-23) or the reverse, or another file
    system. Its place and label are the same, so only the type it recorded tells. `volume`: anything with `tree` and
    `fs_type`; a type not known (not detected yet, or locked) is not compared."""
    was = meta.get("fs_type")
    if not was:
        return False
    if was in nameencoding.KINDS and (meta.get("name_encoding") or None) != getattr(volume, "name_encoding", None):
        return True             # its names were read in another character set than the examiner's now
    if (was == "archive") != (getattr(volume, "tree", None) or "").startswith("archive:"):
        return True
    if was == "iso9660" and volume.fs_type is None and not getattr(volume, "tree", None):   # a disc's tree is listed as one
        return True
    return bool(volume.fs_type) and was != volume.fs_type


class SourceGone(RemoteError):
    """No index was made, as the disk's source did not answer: its own error, and what became of the index."""

    cdexp_whole = True      # said as it is by a run that asked for the index (account.py)

    def __init__(self, exc: BaseException, said: str):
        error = unanswered(exc) or exc
        super().__init__(f"{error if isinstance(error, RemoteError) else f'{type(error).__name__}: {error}'}. {said}")
        self.status, self.source = getattr(error, "status", None), getattr(error, "source", None)
        self.retry = getattr(error, "retry", True)


def build_index(volume: Volume, disk, path: Path, log=print) -> Index:
    """The volume's index, made beside `path` (as NAME.new) and put there when it is whole: one that was there is as it was
    until then, also when the build fails, is cancelled or is killed.

    What the disk's source does not give (account.py): when the source is gone the build stops there, with SourceGone. A
    folder not given while it answers is asked for once more when all the others are listed, and if it is not given then
    either the index says that it is missing (Index.unanswered). A read the whole index rests on makes no index."""
    path = Path(path)
    run = account.Account(build=True, outer=account.current())
    try:
        with account.made_again(), account.use(run):        # what was given in the end is no loss to a run around it
            return _built(volume, disk, path, log)
    except (account.Stopped, Exception) as exc:
        if isinstance(exc, account.Stopped):
            exc = run.first or exc
        elif unanswered(exc) is None or isinstance(exc, SourceGone):
            raise
        why = ("The source is gone: a block it gave earlier could not be read again either"
               if run.stopped_reason == account.GONE else "The index cannot be made without what was asked for there")
        raise SourceGone(exc, f"{why}, so volume {volume.label} was not indexed"
                         + ("; the index made before is kept" if _usable(path, disk) else "")) from exc


def _usable(path: Path, disk) -> bool:
    if not open_complete(path):
        return False
    index = Index(path)
    try:
        return not other_source(index.meta(), disk)
    finally:
        index.db.close()


def open_complete(path: Path) -> bool:
    """Whether `path` holds a finished index."""
    if not path.exists():
        return False
    try:
        index = Index(path)
    except sqlite3.Error:
        return False
    try:
        return index.complete
    finally:
        index.db.close()


NOT_KNOWN = "not known"             # meta source_version of a source with no strong version marker
SOURCE_RULE = "1"                   # meta source_rule: the build says of every read that got no answer what is missing


def _versions(meta: dict) -> dict:
    """What an index records of the cdexp that made it, as far as its contents rest on it."""
    return {key: value for key, value in meta.items() if key == "schema" or key == "source_rule" or key.endswith("_reader")}


def _missing(meta: dict) -> tuple[bool, int]:
    """How much an index lacks for want of an answer from the source, to compare: anything anywhere, then folders."""
    return ("/" in json.loads(meta.get("unanswered_paths") or "[]"), int(meta.get("unanswered_dirs") or 0))


def _before(path: Path, new: Index) -> tuple[str, Index | None]:
    """(what to say of the finished index at `path`, that index when it stays): one of the same source, volume and cdexp
    index version that lacks fewer folders for want of an answer is not given up for `new`, which lacks more. Where the
    two cannot be compared `new` takes its place, as when there was none, and that is said."""
    meta = new.meta()
    if not any(_missing(meta)) or not open_complete(path):
        return "", None
    old = Index(path)
    was, keep = old.meta(), False
    try:
        lacks = f"{meta['unanswered_dirs']} folder{'s' if meta['unanswered_dirs'] != '1' else ''} the disk's source did not give"
        if any(was.get(key) != meta.get(key) for key in ("volume", "fs_type", "volume_offset", "name_encoding")):
            return "", None
        if _versions(was) != _versions(meta):
            said = "it was made by another version of cdexp's index, so the two were not compared"
        elif NOT_KNOWN in (was.get("source_version", NOT_KNOWN), meta["source_version"]):
            said = ("the disk's source gives no strong version marker, so whether that index was of the disk as it is now "
                    "is not known")
        elif was["source_version"] != meta["source_version"]:
            said = "the disk's source has changed since, so that index is not of this disk"
        elif _missing(was) < _missing(meta):
            keep = True
            old.kept_before = (f"the index made before is kept, as it lacks less than the one made now, which misses {lacks}. "
                               f"Index the volume again when the source answers")
            return old.kept_before, old
        else:
            return "", None
        return f"the new index, which misses {lacks}, takes the place of the one made before: {said}", None
    finally:
        if not keep:
            old.db.close()


def other_source(meta: dict, disk) -> bool:
    """Whether an index was made of another version of the disk's source than the one that is open; False where that is not
    known."""
    was = meta.get("source_version", NOT_KNOWN)
    return was != NOT_KNOWN and (source_version(disk) or was) != was


class IndexInUse(RuntimeError):
    """The index made before was read all the time that a new one waited to take its place."""


PUT_WAIT = 60.0             # seconds a finished index waits for those who read the one it replaces
PUT_SAID = 5.0              # seconds between its messages; the log is also where a job's cancel is noticed
PUT_AGAIN = 0.25            # seconds between two looks


class _Read(Exception):
    """The index is being read: the copy into it was given up, and nothing of it was changed."""


def _copy(made: Index, path: Path) -> None:
    """The index `made` copied over the one at `path` in one transaction, or _Read when that is being read. SQLite's own
    copy asks again without end; ended at its first refusal it has changed nothing, and holds no lock, so another reader
    can start before the next one."""
    def step(status, _remaining, _total):
        if status & 0xFF in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            raise _Read

    target = sqlite3.connect(sqlite_path(path), timeout=0, isolation_level=None)
    try:
        made.db.backup(target, progress=step)
    finally:
        target.close()


def _put(made: Index, path: Path, log, stays: bool = False) -> None:
    """The finished index put in the place of the one at `path`, which is waited for while something reads it (a command
    of another cdexp, an analysis): for PUT_WAIT seconds, and then it is IndexInUse. `stays`: the new one is then kept."""
    started, said = time.monotonic(), None
    while True:
        try:
            return _copy(made, path)
        except _Read:
            waited = time.monotonic() - started
        if waited >= PUT_WAIT:
            raise IndexInUse(f"the new index is finished, but {path.name} was in use for {waited:.0f} seconds (another cdexp "
                             f"command or window reads it), so the index made before is kept"
                             + (" for now. The new one is kept too: close what uses it and index the volume again, which puts "
                                "the new one in its place without building it again" if stays else
                                " and the new one is lost: close what uses it and index the volume again"))
        if said is None or waited - said >= PUT_SAID:
            said = waited
            log("the index is finished, and waits for another cdexp that is reading the one it replaces"
                + (f" ({waited:.0f} of {PUT_WAIT:.0f} seconds)" if waited >= 1 else ""))
        time.sleep(PUT_AGAIN)


def _put_or_keep(index: Index, made: Path, path: Path, volume: Volume, disk, log) -> Index:
    """_put, and the index that is then at `path`. One that does not get there because the other is read all the time, or
    because the wait is cancelled, stays at `made` for the next build of the volume, if that could use it (_finished)."""
    stays = made.name == path.name + ".new" and _is_right(index, volume, disk)
    try:
        _put(index, path, log, stays)
    except (sqlite3.Error, OSError):        # no copy can be made: a full disk is not filled further
        raise
    except BaseException:
        index.stays = stays
        raise
    whole = open_index(path)
    whole.sizes_unknown = index.sizes_unknown
    return whole


LOCK_SAID = 5.0             # seconds between the messages of a build that waits for another of the same volume


@contextlib.contextmanager
def _one_build(path: Path, label: str, log):
    """Held while the volume's index is built, by one build of one process: (the name to build it under, whether another
    build was waited for). It waits as long as that takes, which a cancel ends (each message asks), and is not refused:
    the index it was asked for is then most often there (_finished). The lock is on a file of its own, NAME.lock,
    which stays: SQLite locks its database itself, and who only opens an index asks for none. A process that ends lets go
    of it, however it ends. Where the file system has no locks each build has a name of its own."""
    with os.fdopen(os.open(io_path(path.with_name(path.name + ".lock")), os.O_RDWR | os.O_CREAT, 0o600), "r+b") as fh:
        held: bool | None
        try:
            held = proclock.try_hold(fh)
        except OSError:
            held = None
        if held is None:
            yield path.with_name(f"{path.name}.{secrets.token_hex(4)}.new"), False
            return
        started, said = time.monotonic(), None
        waited = not held
        while not held:
            so_far = time.monotonic() - started
            if said is None or so_far - said >= LOCK_SAID:
                said = so_far
                log(f"another cdexp is building the index of volume {label}: waiting for it"
                    + (f" ({so_far:.0f} seconds)" if so_far >= 1 else ""))
            time.sleep(PUT_AGAIN)
            held = proclock.try_hold(fh)
        try:
            yield path.with_name(path.name + ".new"), waited    # one name: what a killed process left is used again
        finally:
            proclock.release(fh)


def _state(path: Path) -> tuple | None:
    try:
        found = os.stat(io_path(path))
    except OSError:
        return None
    return found.st_mtime_ns, found.st_size


def _is_right(index: Index, volume: Volume, disk) -> bool:
    """Whether nothing would be better in a new index: it lacks nothing, and is of this volume and this version of the
    source (one that has no known version can have changed)."""
    meta, place = index.meta(), getattr(volume, "place", getattr(volume, "offset", None))
    return meta.get("volume") == volume.label and meta.get("fs_type") == volume.fs_type and not any(_missing(meta)) \
        and (not isinstance(place, int) or meta.get("volume_offset") == str(place)) \
        and meta.get("source_version", NOT_KNOWN) == (source_version(disk) or "")


def _finished(volume: Volume, disk, path: Path) -> Index | None:
    """The index at `path` when it is whole, made by this version of the readers, and right (_is_right): one that another
    build put in its place while this one waited, or one that an earlier build finished and could not put there."""
    if not open_complete(path):
        return None
    index = open_index(path)
    if _is_right(index, volume, disk):
        return index
    index.db.close()
    return None


def _built(volume: Volume, disk, path: Path, log) -> Index:
    before = _state(path)
    with _one_build(path, volume.label, log) as (made, waited):
        if waited and _state(path) != before:
            index = _finished(volume, disk, path)
            if index is not None:
                log("the index the other one made is used")
                return index
        # Every build of the volume that has the lock begins by emptying `made`, so what is whole there is the latest
        index = _finished(volume, disk, made)
        if index is not None:
            try:
                at = bounded.utc_text(int(index.meta()["built_at"]))
                log(f"the index finished at {at}, which could not take its place then, is used (index the "
                    f"volume once more to build another)")
                return _put_or_keep(index, made, path, volume, disk, log)
            finally:
                _end(index, made)
        return _build(volume, disk, path, made, log)


def _end(index: Index, made: Path) -> None:
    """Closed also when a build fails or is cancelled (a GUI job's connection would stay open, and on Windows keep the file
    locked), and removed unless it stays for the next build."""
    index.db.close()
    if not index.stays:
        with contextlib.suppress(OSError):
            made.unlink()


def _build(volume: Volume, disk, path: Path, made: Path, log) -> Index:
    """The volume's index built at `made` and put at `path` (build_index)."""
    made_of = source_version(disk) or NOT_KNOWN     # before anything is read: what changes from here on is another version
    index = Index(made)
    try:
        index._reset()
        builders = {"ntfs": _build_ntfs, "ext": _build_ext, "xfs": _build_xfs, "exfat": _build_exfat,
                    "iso9660": _build_optical, "udf": _build_optical, "hfs": _build_optical, "apfs": _build_optical,
                    "archive": _build_optical, "reiserfs": _build_optical, "f2fs": _build_optical,
                    "erofs": _build_optical, "squashfs": _build_optical, "btrfs": _build_optical,
                    "vmfs": _build_optical, "ufs": _build_optical, "qnx": _build_optical, "zfs": _build_optical, "cramfs": _build_optical,
                    "jffs2": _build_optical}
        if volume.fs_type == "refs":
            from .refs import RefsUnsupported, RefsVolume

            if isinstance(volume.fs, RefsVolume):
                raise RefsUnsupported(f"volume {volume.label}: {volume.fs.describe()}")
            builders["refs"] = _build_refs
        builder = builders.get(volume.fs_type, _build_walk)
        start = time.perf_counter()
        warned, first, say = [], [], log

        def log(message):
            """What the build warns of is kept with the index too: the build's own output is seen once, by whoever
            built it, and through the API by nobody."""
            if str(message).startswith("warning: "):
                warned.append(str(message)[len("warning: "):])
            say(message)

        look = neverread.Listing(volume, disk)
        info = look.during(lambda: builder(volume, disk, index, log))
        if neverread.keeps(disk):       # (0: looked, and found none)
            info["never_read_bytes"] = look.gap.bytes if look.gap else 0
        if look.gap:
            log(f"warning: {look.said()}")
        account.still_there()       # an index made of reads that a cancel ended is not put in the place of a whole one
        if volume.fs_type in (*UNIX_WALKED, "btrfs"):
            from . import notreplayed

            try:
                note, verdict = answered()(notreplayed.for_index)(volume)
            except Exception as exc:        # nothing listed rests on it
                if unanswered(exc) is None:
                    raise
                note, verdict = f"whether the journal holds what is not in place on the volume is not known: {exc}", None
            if note:             # first: a list cut short must not leave out that most of the files can be missing
                log(f"note: {note}")
                first.append(note)
            info["journal_not_replayed"] = json.dumps(verdict)
        if look.gap:
            first.append(look.said())
        if getattr(volume.fh, "cdexp_boot", None) is not None:
            # opened by its boot sector's copy: kept, as what is listed can be what was here before a format, and first
            log(f"warning: {volume.fh.cdexp_note}")
            first.insert(0, volume.fh.cdexp_note)
        info.update(fs_type=volume.fs_type, volume=volume.label, seconds=round(time.perf_counter() - start, 1))
        place = getattr(volume, "place", getattr(volume, "offset", None))
        if isinstance(place, int):
            # Where the volume was: a corrected reading of the partition table can move a label (an MBR in 4096-byte
            # sectors read in 512-byte ones), and an index of the old place must not be used for the new one. The
            # partition's offset, not the one unlocking LUKS moves past its header.
            info["volume_offset"] = place
        if getattr(volume, "name_encoding", None):
            info["name_encoding"] = volume.name_encoding
        if index.sizes_unknown:
            log(f"warning: {index.sizes_unknown} entries record a size of 2^63 bytes or more, which no file has; "
                f"it is shown as {_INT64[1]}, so every size limit refuses them")
        for part in getattr(volume.fs, "cdexp_not_opened", None) or ():
            log(f"warning: not read, {part}")
        # the reader's own last: they can be many (each link whose target is not read), and lists show the first 20
        problems = list(dict.fromkeys([*first, *warned, *json.loads(info.get("problems") or "[]")]))
        if problems:
            info["problems"] = json.dumps(problems)
        info["source_version"] = made_of
        index._finish(info)
        said, kept = _before(path, index)
        if said:
            log(f"warning: {said}")
        if kept is not None:
            return kept
        return _put_or_keep(index, made, path, volume, disk, say)
    finally:
        _end(index, made)


def _progress(log, label):
    last = [0.0]

    def report(done, total):
        now = time.perf_counter()
        if done == total or now - last[0] > 2:
            last[0] = now
            log(f"  {label}: {done}/{total} chunks")

    return report


# -- NTFS ------------------------------------------------------------------------------------

def _resolve_nonresident_eas(volume: Volume, disk, parsed: dict, log) -> None:
    """Read the EA names of records whose $EA is not resident (large EAs), so all names are indexed.

    Their clusters are fetched in one parallel batch first. A read that fails leaves the names unknown.
    """
    from .ntfsmeta import EA_ATTRIBUTE, read_eas

    pending = [seg for seg, rec in parsed.items() if rec.ea_size is not None and rec.ea_names is None and rec.in_use]
    if not pending:
        return
    fs = volume.fs
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    if volume.is_contiguous:
        ranges = []
        for seg in pending:
            try:
                runs = fs.mft.get(seg).dataruns("", ATTRIBUTE_TYPE_CODE(EA_ATTRIBUTE))
            except Exception:
                continue
            ranges += [(volume.offset + lcn * fs.cluster_size, count * fs.cluster_size)
                       for lcn, count in runs if lcn is not None]
        if ranges:
            log(f"prefetching {len(pending)} non-resident extended attribute lists")
            disk.prefetch_ranges(ranges)
    for seg in pending:
        try:
            parsed[seg].ea_names = [ea["name"] for ea in read_eas(fs, seg)[0]]
        except Exception:
            pass


def _resolve_nonresident_reparse(volume: Volume, disk, parsed: dict, log) -> None:
    """Read the tag (and link target) of records whose $REPARSE_POINT is not resident.

    Data Deduplication writes its reparse points non-resident. A record whose reparse point can't be read gets
    the tag -1, so its contents are refused rather than read from its (sparse) $DATA as zeros. A deduplicated
    file written to since it was optimized is marked dedup_recalled: the chunk store has its earlier contents."""
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    from . import dedup
    from .mftfast import parse_reparse

    pending = [seg for seg, rec in parsed.items() if rec.reparse_nonresident and rec.reparse_tag is None and rec.in_use]
    if not pending:
        return
    fs = volume.fs
    code = ATTRIBUTE_TYPE_CODE.REPARSE_POINT
    if volume.is_contiguous:
        ranges = []
        for seg in pending:
            try:
                runs = fs.mft.get(seg).dataruns("", code)
            except Exception:
                continue
            ranges += [(volume.offset + lcn * fs.cluster_size, count * fs.cluster_size)
                       for lcn, count in runs if lcn is not None]
        if ranges:
            log(f"prefetching {len(pending)} non-resident reparse points")
            disk.prefetch_ranges(ranges)
    for seg in pending:
        try:
            value = fs.mft.get(seg).open("", code).read(16 * 1024 + 1)  # MAXIMUM_REPARSE_DATA_BUFFER_SIZE
            ok = 8 <= len(value) <= 16 * 1024
            parsed[seg].reparse_tag, parsed[seg].link = parse_reparse(value) if ok else (-1, None)
        except Exception:
            parsed[seg].reparse_tag = -1
            continue
        if parsed[seg].reparse_tag == dedup.TAG:
            try:
                parsed[seg].dedup_recalled = dedup.parse_reparse(value).partly_recalled
            except dedup.DedupError:
                pass  # reported when the file is read


def _mft_prefetch_ranges(volume: Volume, fs, mft) -> list[tuple[int, int]]:
    """Disk ranges of $MFT to fetch before parsing it: its data runs, cut to the $DATA attribute's size and to the
    volume. The runs come from the evidence; a crafted record could otherwise name runs worth the whole disk (or
    more), which would all be downloaded before a single record is read."""
    try:
        size = mft.open().size
    except Exception:
        size = None
    left = min(size if size is not None else volume.size, volume.size)
    ranges = []
    for lcn, count in mft.dataruns():
        if left <= 0:
            break
        if lcn is None:
            left -= count * fs.cluster_size
            continue
        start = lcn * fs.cluster_size
        length = min(count * fs.cluster_size, left, max(0, volume.size - start))
        if length > 0:
            ranges.append((volume.offset + start, length))
        left -= count * fs.cluster_size
    return ranges


def _remote_failure(exc: BaseException) -> bool:
    """Whether a failure came from a source that did not answer, here or as a cause: worth another try."""
    from .unread import unanswered

    return unanswered(exc) is not None


def retry_remote(read, on_retry=None):
    """read(), tried again after each of DIR_RETRY_WAITS while it fails on a remote read (_remote_failure); any other
    failure, or the last remote one, is raised. on_retry(exc, wait) is told before each wait."""
    with account.made_again():
        for wait in DIR_RETRY_WAITS:
            try:
                return read()
            except Exception as exc:
                if not _remote_failure(exc):
                    raise
                if on_retry is not None:
                    on_retry(exc, wait)
                account.pause(wait)
        return read()


class Retried:
    """retry_remote for a reader's own walk of its volume. After MAX_VAIN reads in a row that got no answer after all
    tries, each one after them is asked once, until one is answered: a source that is gone would hold every entry of the
    walk for DIR_RETRY_WAITS. When an index is built each is asked once: _build_optical lists the volume once more."""

    MAX_VAIN = 3

    def __init__(self):
        self.vain = 0

    def __call__(self, read):
        read = answered()(read)
        run = account.building()
        if run is not None:
            run.part = object()
        try:
            got = read() if run is not None or self.vain >= self.MAX_VAIN else retry_remote(read)
        except Exception as exc:
            account.still_there()
            if unanswered(exc) is not None:
                self.vain += 1
            raise
        self.vain = 0
        if run is not None:
            run.listed()
        return got


def _asked(read, on_retry=None):
    """retry_remote, and a request that failed inside read() is never made less of there: parsers take any error for a
    value that is not there, or a name that is not one."""
    return retry_remote(answered()(read), on_retry)


class _Asked:
    """The reads of one entry of a folder. The first one the source gives no answer to is raised, so that the folder is asked
    for once more; with `keep` it is kept in `lost`, and the entry goes without it."""

    def __init__(self, keep: bool):
        self.keep, self.lost = keep, None

    def __call__(self, read, damaged=lambda exc: None):
        """What read() gives; None without an answer; what damaged(exc) gives for any other error."""
        try:
            return answered()(read)()
        except Exception as exc:
            if unanswered(exc) is None:
                return damaged(exc)
            if not self.keep:
                raise
            self.lost = self.lost or exc
            return None


class _Unreadable:
    """The directories a build could not list. One the disk's source did not give is asked for once more when all the
    others are listed (`folders`); one that is not given then either, or that is damaged, is kept by path with why in the
    index's meta, so ls, the GUI, diff and the build's summary can say what is missing instead of showing it as empty."""

    def __init__(self, log):
        self.log, self.paths, self.count = log, {}, 0
        self.not_here = 0       # of `count`: whole on the disk, their files in a cloud service (unread.NOT_HERE)
        self.partial = 0        # of `count`: read, but not whole or not surely right
        # those of them the source did not answer for, apart from the damaged; None: which they are is not known
        self.unanswered: list[str] | None = []
        self.item, self.once_more, self.later = None, True, []

    def folders(self, stack: list):
        """Each item of `stack`, which grows meanwhile, last first; and once more, when it is empty, those `list` got no
        answer for."""
        waits = iter(DIR_RETRY_WAITS)
        while True:
            while stack:
                self.item, self.once_more = stack.pop(), False
                yield self.item
            again, self.later = self.later, []
            if not again:
                return
            self.log(f"  asking once more for {len(again)} director{'y' if len(again) == 1 else 'ies'} the disk's source "
                     f"did not give")
            account.pause(next(waits, 0))
            for self.item in again:
                self.once_more = True
                yield self.item

    def list(self, path: str, read, each, ignore=None):
        """(entry, each(entry, keep)) of the entries read() gives, or None when the directory could not be listed: to be
        asked for once more when the source did not give it, or a part of what `each` reads; else recorded, unless
        ignore(exc) says the failure is no gap in the index. The second time `keep` is true: `each` then goes without what
        is not given (_Asked)."""
        run = account.building()
        if run is not None:
            run.part = path
        try:
            found = [(entry, each(entry, self.once_more)) for entry in answered()(read)()]
        except Exception as exc:
            account.still_there()
            if _remote_failure(exc) and not self.once_more:
                self.log(f"  the disk's source did not give {path} ({exc}); it is asked for once more at the end")
                self.later.append(self.item)
            elif ignore is None or not ignore(exc):
                self.record(path, exc)
            return None
        if run is not None:
            run.listed()
        return found

    def record(self, path: str, exc: BaseException, what: str = "") -> None:
        self.count += 1
        self.partial += what == IN_PART
        if len(self.paths) < MAX_UNREADABLE_KEPT:
            # in the error's own words: its Python name says nothing to an examiner (the MCP server's round r1229), but where
            # nobody foresaw the error, or it has no words
            words = [type(exc).__name__] if unexpected(exc) or not str(exc) else []
            self.paths[path] = (what + ": ".join([*words, *([str(exc)] if str(exc) else [])]))[:500]
        if self.unanswered is not None and _remote_failure(exc):
            self.unanswered.append(path)
        self.log(f"  unreadable directory {path}: {what}{exc}")

    def whole_volume(self, why: str) -> None:
        """What is missing for want of an answer can be anywhere: the root folder stands for it (Index.unanswered)."""
        self.unanswered = [*(self.unanswered or []), *([] if "/" in (self.unanswered or []) else ["/"])]
        self.count += "/" not in self.paths
        before = self.paths.pop("/", None)
        if before is not None and before.startswith(IN_PART):       # now it is not known what is missing
            self.partial -= 1
            before, why = why, before
        self.paths = {"/": f"{before}; {why}" if before is not None else why, **self.paths}
        if len(self.paths) > MAX_UNREADABLE_KEPT:
            del self.paths[next(reversed(self.paths))]
        self.log(f"  {why}")

    def report(self, info: dict) -> dict:
        info["unreadable_dirs"] = self.count
        info["unreadable_paths"] = json.dumps(self.paths)
        info["partial_dirs"] = self.partial
        info["not_here_dirs"] = self.not_here
        if self.unanswered is not None:
            info["unanswered_dirs"] = len(self.unanswered)
            info["unanswered_paths"] = json.dumps(self.unanswered[:MAX_UNREADABLE_KEPT])
        if self.count:
            self.log(f"warning: {gaps_said(self.count, self.partial)} (e.g. {next(iter(self.paths))}); "
                     + try_again(self.count, None if self.unanswered is None else len(self.unanswered), self.not_here))
        return info


def _lost_records(volume: Volume, mft, parsed: dict, corrupt) -> tuple[set[int], list[int]]:
    """(the segments whose record is lost whole, those of the first four that $MFTMirr's copy stands in for), the
    segments where no record begins added to `corrupt` when one should: $MFT's bitmap says it is in use, or what is
    there is not zeros and lies within the part of $MFT that was ever written (NTFS writes a record in each)."""
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE

    from .mftfast import parse_record
    from .mftmirror import mirror_copies

    if corrupt.blank:
        size = volume.fs._record_size
        try:
            bitmap = mft.open("", ATTRIBUTE_TYPE_CODE.BITMAP).read((max(corrupt.blank) >> 3) + 1)
        except Exception:
            bitmap = b""
        try:
            header = mft.attributes[ATTRIBUTE_TYPE_CODE.DATA][0].header
            written = header.header.Form.Nonresident.ValidDataLength // size if not header.resident else 0
        except Exception:
            written = 0
        corrupt += [n for n, something in corrupt.blank.items()
                    if n >> 3 < len(bitmap) and bitmap[n >> 3] >> (n & 7) & 1 or something and n < written]
    replaced = []
    for n, raw in mirror_copies(volume.fh, {n for n in corrupt if n < 4}).items():
        try:
            parsed[n] = parse_record(n, raw)
        except (struct.error, ValueError, IndexError):
            continue
        replaced.append(n)
    return {n for n in corrupt if n not in parsed}, replaced


def _missing_parts(parsed: dict, lost: set[int]) -> set[int]:
    """The files in use that have no name left, as their record is damaged or it names an extension record that is lost
    (each such file's record is said to be damaged): listed by their number, not dropped."""
    unnamed = set()
    for segment, record in parsed.items():
        gone = lost & record.attr_list_segments if lost and record.attr_list_segments else ()
        if gone and record.damaged is None:
            record.damaged = (f"a part of it is in record {', '.join(map(str, sorted(gone)[:4]))}, which is lost: its names, "
                              f"its size and its streams may not be whole")
        if record.damaged and record.in_use and not record.names and segment != 5:
            unnamed.add(segment)
    return unnamed


def _mark_claims(index: Index, parsed: dict, log) -> None:
    """Each deleted NTFS file with a stream whose clusters another deleted record names too, marked `shared_with`
    {stream: that one's record number}, or `shared_unchecked` where not all was compared. $Bitmap has such clusters as free, and only one of the two can be right: the later file
    was written over the earlier, then deleted too (fatdeleted.Claims, for FAT and exFAT). A deleted folder's index, or
    any other attribute, claims clusters as well."""
    from .fatdeleted import overlaps
    from .mftfast import NOT_KEPT, decode_runs

    # First cluster, one past the last, the record's number, which of its claims (its stream's name is there): big-endian, so
    # they sort as numbers do. As tuples, 2,000,000 took 560 MB (the Daybreak review, 2026-12-25)
    packed = struct.Struct(">QQQI")
    rows, left_out, looked = [], any(NOT_KEPT in record.claims for record in parsed.values()), 0
    for lcn, count, segment, number in ((*run, segment, number) for segment, record in parsed.items()
                                        for number, (_, pairs) in enumerate(record.claims) if pairs is not None
                                        for run in decode_runs(pairs, 0, len(pairs))):
        looked += 1
        if looked > MOST_DECODED * MAX_CLAIMED_RUNS:        # those skipped below cost time too (the Daybreak review)
            left_out = True
            break
        if lcn is None or not 0 <= lcn < 1 << 63 or not count:        # (no volume has a cluster past that)
            continue
        if len(rows) >= MAX_CLAIMED_RUNS:
            left_out = True
            break
        rows.append(packed.pack(lcn, min(lcn + count, 1 << 63), segment, number))
    if left_out:
        log(f"warning: the deleted files name more runs of clusters than the {MAX_CLAIMED_RUNS} that cdexp compares: the rest are not compared, "
            f"so whether another deleted file names a deleted file's clusters too is not known")
    rows.sort()
    shared: dict[int, dict[str, int]] = {}
    unchecked = {segment for segment, record in parsed.items() if record.claims} if left_out else set()
    for row, other in overlaps(rows, lambda row: row[16:24]):
        *_, segment, number = packed.unpack(rows[row])
        stream, other = parsed[segment].claims[number][0], packed.unpack(rows[other])[2]
        if stream is not None:
            streams = shared.setdefault(segment, bounded.Table(MAX_SHARED_STREAMS))
            if stream not in streams and not streams.put(stream, other):
                unchecked.add(segment)
    marked = 0
    for segment in sorted(shared.keys() | unchecked):
        # the other by its record's number, not its path: a path can be long, and a record can have many streams and names
        found = {**({"shared_with": shared[segment]} if segment in shared else {}),
                 **({"shared_unchecked": True} if segment in unchecked else {})}
        for row, extra in index.db.execute("SELECT id, ntfs FROM entries WHERE ref = ? AND deleted = 1",
                                           (segment,)).fetchall():
            index.db.execute("UPDATE entries SET ntfs = ? WHERE id = ?",
                             (json.dumps({**json.loads(extra or "{}"), **found}), row))
            marked += segment in shared
    if marked:
        log(f"note: {marked} deleted files name clusters that other deleted files name too (one was written over the "
            f"other), so what is read of them may be another file's; stat says which")


@answered()             # a request that fails is no damage: never a listing that is short
def _build_ntfs(volume: Volume, disk, index: Index, log) -> dict:
    from .mftfast import FILE_NAME_DOS, Corrupt, parse_mft
    from .mftmirror import compare, describe

    fs = volume.fs
    mft = fs.mft.get(0)
    if volume.is_contiguous:
        ranges = _mft_prefetch_ranges(volume, fs, mft)
        total = sum(length for _, length in ranges)
        log(f"prefetching $MFT ({total / 2**20:.0f} MiB)")
        disk.prefetch_ranges(ranges, _progress(log, "$MFT"))

    log("parsing $MFT")
    # segment -> (sequence, in_use, is_dir); names as (segment, parent_segment, parent_seq, name, fn)
    records: dict[int, tuple[int, bool, bool]] = {}
    names = []
    info_rows = {}
    streams: dict[int, str] = {}
    ntfs_extra: dict[int, str | None] = {}
    extra: dict[int, tuple] = {}
    corrupt = Corrupt()
    clean = _Names()
    parsed = parse_mft(mft.open(), fs._record_size, corrupt=corrupt)
    lost, from_mirror = _lost_records(volume, mft, parsed, corrupt) if corrupt or corrupt.blank else (set(), [])
    unnamed = _missing_parts(parsed, lost) if lost or corrupt else set()
    _resolve_nonresident_eas(volume, disk, parsed, log)
    _resolve_nonresident_reparse(volume, disk, parsed, log)
    for segment, record in parsed.items():
        records[segment] = (record.sequence, record.in_use, record.is_dir)
        si = record.si or (None, None, None, None)
        info_rows[segment] = (0 if record.is_dir else record.size, *si)
        if record.streams:
            streams[segment] = json.dumps(record.streams)
        extra[segment] = (record.attributes, record.reparse_tag, record.link)
        ntfs_extra[segment] = json.dumps(record.ntfs_extra()) if record.ntfs_extra() else None
        for fn in record.names:
            if fn.namespace == FILE_NAME_DOS:
                continue
            names.append((segment, fn.parent, fn.parent_seq, clean(escape_lone_surrogates(fn.name)), fn.btime,
                          fn.mtime, fn.ctime, fn.atime))
    for segment in sorted(unnamed):
        names.append((segment, None, None, f"(MFT record {segment})", None, None, None, None))

    # Resolve each segment's primary path through its first (non-DOS) name.
    primary = {}
    for segment, parent, parent_seq, name, *_ in names:
        primary.setdefault(segment, (parent, parent_seq, name))

    paths: dict[int, str] = {5: "/"}
    lost_folders: dict[str, tuple[int, int]] = {}    # folders whose own record is lost: path -> (record, sequence)

    def orphanage(parent: int | None, parent_seq: int | None) -> str:
        """Where an entry whose folder's record is not there is listed: the root is record 5, whatever is left of it;
        the entries of a folder whose record is damaged stay together; those of a deleted folder are at the top."""
        if parent == 5 and parent_seq == 5 and 5 in lost:
            return "/"
        if parent not in lost:
            return ORPHAN_DIR
        path = _join(ORPHAN_DIR, f"(MFT record {parent}, sequence {parent_seq})")
        lost_folders[path] = parent, parent_seq
        return path

    def folder_of(segment: int, parent: int | None, parent_seq: int | None) -> bool:
        """Whether the record `parent` is still the folder that `segment` names. Windows raises a record's sequence by one as
        it frees it, so a deleted folder's is one more than what was deleted with it says (after 65,535 comes 1). One in use
        with that number is another's: what names the one before it stays an orphan."""
        record = records.get(parent)
        if record is None or not record[2]:
            return False
        sequence, in_use, _ = record
        return sequence == parent_seq or (not in_use and not records[segment][1] and parent_seq
                                          and sequence == (parent_seq + 1 if parent_seq < 0xFFFF else 1))

    def resolve(segment: int) -> str:
        chain = []
        on_chain = set()  # a list alone makes the cycle check quadratic in the depth
        current = segment
        while current not in paths:
            if current in on_chain or current not in primary:
                paths[current] = ORPHAN_DIR  # cycle or missing parent
                break
            chain.append(current)
            on_chain.add(current)
            parent, parent_seq, _ = primary[current]
            if not folder_of(current, parent, parent_seq):
                paths[current] = _join(orphanage(parent, parent_seq), primary[current][2])  # deleted, reused or lost
                chain.pop()
                break
            current = parent
        for seg in reversed(chain):
            parent, _, name = primary[seg]
            paths[seg] = _join(paths[parent], name)
            if len(paths[seg]) > MAX_PATH:
                paths[seg] = _join(ORPHAN_DIR, name)  # as clean.place does for its row
        return paths[segment]

    rows = []
    orphans = 0
    for segment, parent, parent_seq, name, fn_btime, fn_mtime, fn_ctime, fn_atime in names:
        if segment == 5:
            continue
        sequence, in_use, is_dir = records[segment]
        if not folder_of(segment, parent, parent_seq):
            parent_path = orphanage(parent, parent_seq)
            orphans += parent_path != "/"
        else:
            parent_path = resolve(parent)
        path, parent_path = clean.place(parent_path, name)
        size, btime, mtime, ctime, atime = info_rows[segment]
        attributes, reparse_tag, link = extra[segment]
        kind = "dir" if is_dir else "file"
        if reparse_tag in (0xA000000C, 0xA000001D) or (reparse_tag == 0 and link is not None):
            kind = "symlink"          # Windows, WSL or Interix symlink
        elif reparse_tag == 0xA0000003:
            kind = "junction"         # never followed: the tree comes from the MFT, so loops can't occur
        rows.append((path, parent_path, name, kind, size, segment,
                     0 if in_use else 1, btime, mtime, ctime, atime, fn_btime, fn_mtime, link, streams.get(segment),
                     attributes, reparse_tag, ntfs_extra.get(segment), fn_ctime, fn_atime))
        if len(rows) >= BATCH:
            index._insert(rows)
            rows.clear()
    root = info_rows.get(5, (0, None, None, None, None))
    root_attributes, root_reparse, _ = extra.get(5, (None, None, None))
    # The root directory can carry streams too (echo x > C:\:hidden.txt), so it keeps them like any entry.
    rows.append(("/", None, "", "dir", 0, 5, 0, *root[1:], None, None, None, streams.get(5), root_attributes,
                 root_reparse, ntfs_extra.get(5)))
    if orphans or clean.too_deep:
        rows.append((ORPHAN_DIR, "/", ORPHAN_DIR[1:], "dir", 0, None, 0, None, None, None, None, None, None, None))
    for path, (parent, parent_seq) in lost_folders.items():
        note = (f"a folder whose MFT record {parent} is damaged: its name and where it was are not known. What is "
                f"listed in it names it (sequence {parent_seq}) as its folder")
        rows.append((path, ORPHAN_DIR, path.rsplit("/", 1)[1], "dir", 0, None, 0, None, None, None, None, None, None,
                     None, None, None, None, json.dumps({"recovery_note": note})))
    index._insert(rows)
    _mark_claims(index, parsed, log)
    deleted = sum(1 for _, in_use, _ in records.values() if not in_use)
    log(f"indexed {len(names)} names from {len(records)} MFT records ({deleted} not in use, {orphans} orphaned)")
    if corrupt:
        log(f"warning: {len(corrupt)} MFT records could not be parsed (segments {corrupt[:10]}"
            f"{'...' if len(corrupt) > 10 else ''})" + (
                f"; {reserved} of them among 12 to 23, which NTFS keeps for itself and puts no file in"
                if (reserved := sum(12 <= segment <= 23 for segment in corrupt)) else ""))
        if corrupt.unread:
            log(f"warning: a part of {len(corrupt.unread)} damaged MFT records cannot be read from the image"
                + (", or was not looked at: too many reads of $MFT failed" if corrupt.budget.spent else ""))
        if lost:
            log(f"warning: {len(lost)} MFT records hold nothing that can be read: a file whose record it was is not "
                f"listed (segments {sorted(lost)[:10]}{'...' if len(lost) > 10 else ''})")
        if lost_folders:
            log(f"warning: {len(lost_folders)} folder(s) whose MFT record is damaged are listed under {ORPHAN_DIR} by "
                f"the record's number, with what names them as its folder: their names are not known")
    if from_mirror:
        log(f"warning: $MFT records {from_mirror} are damaged; what they say was read from $MFTMirr's copies")
    mirror = compare(volume.fh)
    mismatch = describe(mirror)
    if mismatch:
        log(f"warning: {mismatch}")
    if getattr(fs, "cdexp_mirrored", None):
        log(f"warning: $MFT records {fs.cdexp_mirrored} are broken; the volume was opened through $MFTMirr's copies")
    return clean.report(log, {"records": len(records), "names": len(names), "deleted_records": deleted,
                              "orphans": orphans, "corrupt_records": len(corrupt), "unread_records": len(corrupt.unread),
                              "lost_records": len(lost), "lost_folders": len(lost_folders), "mftmirr": json.dumps(mirror),
                              "opened_through_mftmirr": json.dumps(getattr(fs, "cdexp_mirrored", []))})


# -- ext2/3/4 --------------------------------------------------------------------------------

def _ext_used_groups(fs):
    ipg = fs.sb.s_inodes_per_group
    for group in range(fs.groups_count):
        gd = fs._read_group_desc(group)
        table = gd.bg_inode_table_lo | (getattr(gd, "bg_inode_table_hi", 0) << 32)
        # ext2/ext3 descriptors have no unused-inode count or flags: the whole table is in use.
        unused = getattr(gd, "bg_itable_unused_lo", 0) | (getattr(gd, "bg_itable_unused_hi", 0) << 16)
        used = 0 if getattr(gd, "bg_flags", 0) & 0x1 else ipg - unused  # EXT4_BG_INODE_UNINIT
        if used:
            yield group, table, used


def _build_ext(volume: Volume, disk, index: Index, log) -> dict:
    fs = volume.fs
    if volume.fetch_at is not None:
        try:
            _ext_prefetch(volume, disk, fs, log)
        except Exception as exc:  # a planner failure only costs speed
            log(f"ext prefetch stopped early ({exc}); walking directories")
    found = _walk(fs.root, index, log, kind_of=_ext_kind, unix_of=_unix_of)
    if copied := sorted(getattr(fs, "cdexp_desc_copied", ())):
        some = ", ".join(map(str, copied[:5])) + (", ..." if len(copied) > 5 else "")
        log(f"warning: where the inodes of {len(copied):,} block group{'s' if len(copied) != 1 else ''} lie ({some}) was read from the copy "
            "of the group's descriptor, as the first is lost")
    return found


def _ext_prefetch(volume: Volume, disk, fs, log) -> None:
    bs, ipg, isz = fs.block_size, fs.sb.s_inodes_per_group, fs.sb.s_inode_size
    # The counts come from the superblock and group descriptors. A group's inode bitmap is one block, so it holds at
    # most 8 * block size inodes, and every inode table must lie inside the volume: a crafted count would otherwise
    # make this loop run for hours where the plain walk takes milliseconds. A planner error falls back to the walk.
    if not 0 < ipg <= 8 * bs or not isz:
        raise ValueError(f"implausible inodes per group ({ipg})")
    inodes = fs.sb.s_inodes_count
    groups = []
    for group, table, used in _ext_used_groups(fs):
        used = min(used, ipg, max(0, inodes - group * ipg))
        if used <= 0:
            continue
        if table * bs + used * isz > volume.size:
            raise ValueError(f"group {group}: inode table past the end of the volume")
        groups.append((group, table, used))
    if sum(u for *_, u in groups) * isz > volume.size:
        raise ValueError("more inodes than the volume can hold")
    ranges = [(volume.fetch_at + table * bs, used * isz) for _, table, used in groups]
    log(f"prefetching inode tables ({sum(u for *_, u in groups)} inodes)")
    disk.prefetch_ranges(ranges, _progress(log, "inode tables"))

    ranges = []
    for group, _, used in groups:
        for i in range(used):
            try:
                node = fs.get_inode(group * ipg + i + 1)
                raw = node.inode
                if raw.i_links_count == 0 or not stat.S_ISDIR(raw.i_mode):
                    continue
                ranges.extend((volume.fetch_at + block * bs, count * bs)
                              for block, count in node_runs(node) if block is not None)
            except Exception:
                continue
    log(f"prefetching directory blocks ({len(ranges)} extents)")
    disk.prefetch_ranges(ranges, _progress(log, "directories"))


def _ext_kind(node):
    mode = node.inode.i_mode
    if stat.S_ISDIR(mode):
        return "dir"
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISLNK(mode):
        return "symlink"
    return "other"


# -- XFS -------------------------------------------------------------------------------------
#
# XFS has no fixed inode tables: each allocation group (AG) keeps an inode B+tree (inobt) whose
# records locate 64-inode chunks. Walking it block by block costs one round trip per block, so the
# planner fetches level by level across all AGs at once: AG headers, then each inobt level, then
# the inode chunks, then the directory blocks. Formats: xfs_format.h (short-form btree blocks,
# xfs_inobt_rec), all big-endian.

_XFS_SBLOCK = struct.Struct(">4sHHII")        # magic, level, numrecs, leftsib, rightsib
_XFS_INOBT_REC = struct.Struct(">IHBBQ")       # startino, holemask, count, freecount, free (sparse form)
_XFS_INOBT_REC_OLD = struct.Struct(">IIQ")     # startino, freecount, free
_XFS_INOBT_MAGIC = (b"IAB3", b"IABT")
_XFS_LBLOCK = struct.Struct(">4sHH")           # long-form btree block: magic, level, numrecs
_XFS_BMAP_MAGIC = (b"BMA3", b"BMAP")
_XFS_MAX_LEVELS = 9      # XFS_BTREE_MAXLEVELS


def _xfs_read(volume: Volume, offset: int, length: int) -> bytes:
    """Bytes of the volume, never of the disk: of LABEL@replayed the two are not the same."""
    volume.fh.seek(offset)
    return volume.fh.read(length)


def _build_xfs(volume: Volume, disk, index: Index, log) -> dict:
    fs = volume.fs
    if volume.fetch_at is not None:
        try:
            _xfs_prefetch(volume, disk, fs, log)
        except Exception as exc:  # a planner failure only costs speed
            log(f"xfs prefetch stopped early ({exc}); walking directories")
    from . import xfscheck

    try:
        own = answered()(xfscheck.Own)(volume, xfscheck.MAX_BLOCKS)
    except Exception as exc:        # the log's state words what is wrong with an inode: nothing listed rests on it
        if unanswered(exc) is None:
            raise
        own = answered()(xfscheck.Own)(volume, xfscheck.MAX_BLOCKS, ask_log=False)
    return _walk(fs.root, index, log, kind_of=_generic_kind, unix_of=_unix_of, own=own)


def _xfs_prefetch(volume: Volume, disk, fs, log) -> None:
    sb = fs.sb
    bs, sect = sb.sb_blocksize, sb.sb_sectsize
    ag_bytes = sb.sb_agblocks * bs
    base = volume.fetch_at
    crc = sb.sb_versionnum & 0xF == 5
    header = 56 if crc else 16
    sparse = bool(getattr(sb, "sb_features_incompat", 0) & 0x2)  # XFS_SB_FEAT_INCOMPAT_SPINODES
    inopblog, agblklog = sb.sb_inopblog, sb.sb_agblklog
    ag_count = sb.sb_agcount

    # Batch 1: the AGI of every AG (third sector of the AG).
    disk.prefetch_ranges([(base + ag * ag_bytes, 4 * sect) for ag in range(ag_count)])
    level_blocks = []  # (ag, agbno, expected level)
    for ag in range(ag_count):
        agi = _xfs_read(volume, ag * ag_bytes + 2 * sect, 40)
        if agi[:4] != b"XAGI":
            raise ValueError(f"AG {ag}: bad AGI magic")
        root, level = struct.unpack_from(">II", agi, 20)
        level_blocks.append((ag, root, level - 1))

    # Batch 2..: the inobt of every AG, one tree level at a time. Each block is read once: a crafted tree whose
    # pointers all name the same block would otherwise grow by its fan-out at every level. Any inconsistency
    # (a level too deep, more records than fit, a pointer outside the AG) stops the planner; the walk follows.
    records = []  # (ag, startino, free mask, holemask)
    visited = set()
    if any(not 0 <= level < _XFS_MAX_LEVELS for _, _, level in level_blocks):
        raise ValueError("implausible inobt depth")
    while level_blocks:
        disk.prefetch_ranges([(base + ag * ag_bytes + bno * bs, bs) for ag, bno, _ in level_blocks])
        next_level = []
        for ag, bno, level in level_blocks:
            if not 0 < bno < sb.sb_agblocks:
                raise ValueError(f"AG {ag}: inobt block {bno} outside the AG")
            block = _xfs_read(volume, ag * ag_bytes + bno * bs, bs)
            magic, blevel, numrecs, _, _ = _XFS_SBLOCK.unpack_from(block, 0)
            if magic not in _XFS_INOBT_MAGIC or blevel != level:
                raise ValueError(f"AG {ag} block {bno}: not an inobt block at level {level}")
            if blevel > 0:
                maxrecs = (bs - header) // 8  # 4-byte key + 4-byte pointer
                if numrecs > maxrecs:
                    raise ValueError(f"AG {ag} block {bno}: {numrecs} records, more than fit")
                pointers = struct.unpack_from(f">{numrecs}I", block, header + maxrecs * 4)
                for ptr in pointers:
                    if (ag, ptr) not in visited:
                        visited.add((ag, ptr))
                        next_level.append((ag, ptr, blevel - 1))
            else:
                if numrecs > (bs - header) // 16:
                    raise ValueError(f"AG {ag} block {bno}: {numrecs} records, more than fit")
                for i in range(numrecs):
                    offset = header + i * 16
                    if sparse:
                        startino, holemask, _count, _freecount, free = _XFS_INOBT_REC.unpack_from(block, offset)
                    else:
                        startino, _freecount, free = _XFS_INOBT_REC_OLD.unpack_from(block, offset)
                        holemask = 0
                    records.append((ag, startino, free, holemask))
        level_blocks = next_level

    # Batch 3: the inode chunks holding allocated inodes.
    chunk_bytes = 64 * sb.sb_inodesize
    used_inodes = []
    ranges = []
    for ag, startino, free, holemask in sorted(set(records)):
        allocated = [i for i in range(64) if not (free >> i) & 1 and not (holemask >> (i // 4)) & 1]
        if not allocated:
            continue
        agbno = startino >> inopblog
        ranges.append((base + ag * ag_bytes + agbno * bs, chunk_bytes))
        used_inodes.extend((ag << (agblklog + inopblog)) | (startino + i) for i in allocated)
    log(f"prefetching XFS inode chunks ({len(used_inodes)} inodes in {ag_count} AGs)")
    disk.prefetch_ranges(ranges, _progress(log, "inode chunks"))

    # Batch 4: blocks of every directory stored in extents (short-form directories live in the inode). A directory
    # in B+tree format (very large, or fragmented) keeps its extent list in a B+tree rooted in the inode: those
    # trees are fetched first, one level per batch across all such directories, so the extents are read from cache.
    from dissect.xfs.c_xfs import c_xfs

    directories = []
    for inum in used_inodes:
        try:
            node = fs.get_inode(inum)
            if stat.S_ISDIR(node.filetype):
                directories.append(node)
        except Exception:
            continue
    btree = [node for node in directories if node.inode.di_format == c_xfs.xfs_dinode_fmt.XFS_DINODE_FMT_BTREE]
    if btree:
        _xfs_prefetch_bmbt(volume, disk, fs, btree, log)
    ranges = []
    for node in directories:
        try:
            for block, count in node_runs(node):
                if block is not None:
                    # dissect already converts AG-encoded block numbers to linear blocks
                    ranges.append((base + block * bs, count * bs))
        except Exception:
            continue
    log(f"prefetching XFS directory blocks ({len(directories)} directories, {len(ranges)} extents)")
    disk.prefetch_ranges(ranges, _progress(log, "directories"))


def _xfs_prefetch_bmbt(volume: Volume, disk, fs, nodes, log) -> None:
    """Fetch the extent B+trees (bmbt) of B+tree-format inodes level by level: the roots in the inodes give the
    first level, each fetched level's interior blocks the next. Long-form blocks (xfs_btree_lblock, 64-bit
    pointers as AG number and block). Each block is read once, and blocks that are not what their parent says are
    skipped: dissect's walk reads (and reports) whatever is left."""
    sb = fs.sb
    bs, agblklog, agblocks = sb.sb_blocksize, sb.sb_agblklog, sb.sb_agblocks
    header = 72 if sb.sb_versionnum & 0xF == 5 else 24
    maxrecs = (bs - header) // 16   # 8-byte key + 8-byte pointer
    level_blocks = []   # (linear block, expected level)

    def child(ptr: int, level: int) -> None:
        ag, block = ptr >> agblklog, ptr & ((1 << agblklog) - 1)
        if ag < sb.sb_agcount and block < agblocks:
            level_blocks.append((ag * agblocks + block, level))

    for node in nodes:
        try:
            fork = node.datafork()
            root = fork.read(fork.size)
            level, numrecs = struct.unpack_from(">HH", root)
            root_maxrecs = (len(root) - 4) // 16
            if not 1 <= level <= _XFS_MAX_LEVELS or numrecs > root_maxrecs:
                continue
            for ptr in struct.unpack_from(f">{numrecs}Q", root, 4 + root_maxrecs * 8):
                child(ptr, level - 1)
        except Exception:
            continue
    visited = set()
    blocks = 0
    while level_blocks:
        level_blocks = [(block, level) for block, level in dict(level_blocks).items() if block not in visited]
        visited.update(block for block, _ in level_blocks)
        blocks += len(level_blocks)
        disk.prefetch_ranges([(volume.fetch_at + block * bs, bs) for block, _ in level_blocks])
        current, level_blocks = level_blocks, []
        for block, level in current:
            data = _xfs_read(volume, block * bs, bs)
            magic, blevel, numrecs = _XFS_LBLOCK.unpack_from(data)
            if magic not in _XFS_BMAP_MAGIC or blevel != level or blevel == 0 or numrecs > maxrecs:
                continue   # a leaf (its extents are read from cache), or not the block its parent names
            for ptr in struct.unpack_from(f">{numrecs}Q", data, header + maxrecs * 8):
                child(ptr, blevel - 1)
    log(f"prefetched {blocks} extent tree blocks of {len(nodes)} B+tree-format directories")


# -- exFAT ------------------------------------------------------------------------------------

def _build_exfat(volume: Volume, disk, index: Index, log) -> dict:
    """Walk an exFAT volume with cdexp's own reader, including deleted entry sets.

    `ref` is the byte offset of each entry's File directory entry in the volume, so `@N` and the
    content reader find the exact entry again, deleted or not. A deleted directory is entered while its
    clusters are still free in the allocation bitmap (ExFAT.deleted_clusters); what it holds is deleted too.
    Each deleted entry records what can be said of its contents (`exfat_deleted` in the ntfs column), and a
    deleted directory whose first cluster now starts a live one says which (moved, often to the Recycle Bin).
    """
    from .exfat import ExfatError
    from .fatdeleted import Claims

    fs = volume.fs
    claims = Claims()                   # what each deleted entry says its clusters were
    rows = [("/", None, "", "dir", 0, None, 0, None, None, None, None, None, None, None, None, ATTR_DIR_EXFAT)]
    count = errors = 0
    repeats = _Repeats()
    clean = _Names()
    stack = [("/", None)]
    seen = {fs.root_cluster}            # live directories' first clusters (a loop is one met twice)
    seen_deleted: set[int] = set()      # deleted ones walked (an older entry of the same directory is not a loop)
    live_dirs = {fs.root_cluster: "/"}
    reused: list[tuple[str, int, dict, int]] = []   # deleted directories whose first cluster is in use again
    unreadable = _Unreadable(log)
    named = unnamed.Named(fs.cluster_count)     # (what a live entry says its clusters are)

    def state(child, keep: bool) -> tuple:
        """(a live folder's clusters, what can be said of a deleted entry's contents, the read that got no answer)."""
        asked = _Asked(keep)
        return (asked(lambda: _exfat_dir_state(fs, child)) if child.is_dir and not child.deleted else None,
                asked(lambda: _exfat_deleted_state(fs, child)) if child.deleted else None, asked.lost)
    for path, directory in unreadable.folders(stack):
        # A deleted directory whose clusters are in use again lists nothing below it, and is not a gap in the index;
        # a remote read failing on it still is.
        deleted = directory is not None and directory.deleted
        damage: list[str] = []

        def listed():
            damage.clear()                  # a listing tried again
            return fs.directory(directory, damage)
        children = unreadable.list(path, listed, state,
                                   ignore=lambda exc: deleted and isinstance(exc, (ExfatError, OSError))
                                   and not _remote_failure(exc))
        if children is None:
            continue
        if not deleted:
            named.ends.met(path, *fs.listed_end)
        if damage:
            unreadable.record(path, ValueError("; ".join(damage)), IN_PART)
        for child, (dir_state, deleted_state, lost) in children:
            name = clean(child.name)
            child_path, parent_path = clean.place(path, name)
            if lost is not None:
                unreadable.record(child_path, lost, "what is known of its clusters could not be read: ")
            if not child.deleted and child.allocated and child.size:
                clusters = -(-child.size // fs.cluster_size)
                named.names(child.first_cluster, clusters, chain=not child.contiguous)
            kind = "dir" if child.is_dir else "file"
            # The UTC offset the writer recorded with each time (created, modified, accessed), in minutes east:
            # kept in the ntfs column (the per-entry JSON of every file system that has such details).
            details = {"utc_offsets": list(child.offsets)} if any(
                t is not None for t in (child.btime, child.mtime, child.atime)) else {}
            if dir_state is not None:
                details["exfat_dir"] = dir_state
            if child.deleted:
                details["exfat_deleted"] = deleted_state or {"contents": account.NOT_READ}
                if deleted_state is not None:       # (read a moment ago: the bitmap is kept in memory)
                    _exfat_claim(fs, child, deleted_state["contents"], claims)
                if details["exfat_deleted"]["contents"] == "first cluster in use again":
                    reused.append((child_path, child.offset, details, child.first_cluster))
            rows.append((child_path, parent_path, name, kind, 0 if child.is_dir else child.size, child.offset,
                         int(child.deleted), child.btime, child.mtime, None, child.atime, None, None, None, None,
                         child.attributes, None, json.dumps(details) if details else None))
            count += 1
            if child.is_dir:
                key = child.first_cluster if child.allocated else None
                if child.deleted:
                    if key is None or key in seen_deleted or key in seen:
                        continue    # no clusters, or a directory already walked: not a loop
                    seen_deleted.add(key)
                elif key is not None and key in seen:
                    repeats.met(live_dirs[key], child_path)
                    continue
                elif key is not None:
                    seen.add(key)
                    live_dirs[key] = child_path
                stack.append((child_path, child))
            if len(rows) >= BATCH:
                index._insert(rows)
                rows.clear()
                log(f"  indexed {count} entries")
    if clean.too_deep:
        rows.append((ORPHAN_DIR, "/", ORPHAN_DIR[1:], "dir", 0, None, 0, None, None, None, None, None, None, None))
    index._insert(rows)
    _mark_shared(index, claims, "exfat_deleted", log)
    errors = unreadable.count
    for path, ref, details, cluster in reused:   # where that cluster went: a live directory begins there
        if cluster in live_dirs:
            details["exfat_deleted"]["now_at"] = live_dirs[cluster]
            index.db.execute("UPDATE entries SET ntfs = ? WHERE path = ? AND ref = ? AND deleted = 1",
                             (json.dumps(details), path, ref))
    log(f"indexed {count} entries ({errors} unreadable directories)")
    info = {"names": count, **repeats.info(log)}
    if missing := _names_missing(lambda: unnamed.exfat(fs, named), named, unreadable, log):
        info["problems"] = json.dumps([missing])
    return unreadable.report(clean.report(log, info))


def _names_missing(compare, named, unreadable: _Unreadable, log) -> str | None:
    """What unnamed.py says of a volume where folders end as where their last sector was overwritten, or why it cannot."""
    waits = iter(DIR_RETRY_WAITS)
    while True:
        try:
            said = named.not_compared() or compare()
            break
        except OSError as exc:
            if _remote_failure(exc) and (wait := next(waits, None)) is not None:
                log(f"  the disk's source did not give which clusters are in use ({exc}); it is asked for once more")
                account.pause(wait)
                continue
            said = (f"whether names are missing is not known, as which clusters are in use could not all be read "
                    f"({failed_because(exc)}): {named.ends.said()}")
            if _remote_failure(exc):
                unreadable.whole_volume(said)
                return None
            break
    if said:
        log(f"warning: {said}")
    return said


def _mark_shared(index: Index, claims, state: str, log) -> None:
    """Each deleted entry whose clusters another deleted entry claims too, marked `shared_with` that one's path in its
    `state` (fat_deleted, exfat_deleted): its contents may be the other's. `shared_same_time`: the other has the same
    first cluster and time created, so it may be this file under an earlier name. `shared_unchecked`: not all were compared."""
    from .fatdeleted import MAX_CLAIMS, READABLE

    if claims.kept.dropped:
        log(f"warning: there are more than {MAX_CLAIMS} deleted entries to compare: the rest are not compared, so whether another "
            f"deleted entry names a deleted file's clusters too is not known")
        index.db.execute(f"UPDATE entries SET ntfs = json_set(ntfs, '$.{state}.shared_unchecked', json('true')) "
                         f"WHERE deleted = 1 AND json_extract(ntfs, '$.{state}.contents') = ?", (READABLE,))
    marked = 0
    for ref, other_ref, maybe_same in claims.shared():
        # Its path from the index, not kept for every entry until here. The first, where the walk met it more than once
        found = index.db.execute("SELECT path FROM entries WHERE ref = ? AND deleted = 1 ORDER BY id LIMIT 1", (other_ref,)).fetchone()
        other = found[0] if found else f"@{other_ref}"
        for row, extra in index.db.execute("SELECT id, ntfs FROM entries WHERE ref = ? AND deleted = 1", (ref,)).fetchall():
            details = json.loads(extra)
            details[state]["shared_with"] = other
            if maybe_same:
                details[state]["shared_same_time"] = True
            index.db.execute("UPDATE entries SET ntfs = ? WHERE id = ?", (json.dumps(details), row))
            marked += 1
    if marked:
        log(f"note: {marked} deleted files name clusters that other deleted entries name too (one was written over the "
            f"other, or both are names of one file), so what is read of them may be another file's; stat says which")


def _exfat_dir_state(fs, entry) -> dict:
    """A live exFAT directory's clusters as its entry gives them: the first, how many, and how many the allocation
    bitmap marks free (None without a readable bitmap). A live directory's clusters are all in use, so a free one is
    the volume's metadata disagreeing with itself (an unclean removal, a crafted volume, or a directory left behind
    when its parent was deleted): its entries may be overwritten by the next file written."""
    from .blob import scrub
    from .exfat import MAX_DIRECTORY, ExfatError

    found = {"cluster": entry.first_cluster if entry.allocated else None, "clusters": 0, "free": None}
    if entry.size > MAX_DIRECTORY:      # as ExFAT.directory refuses it (the listing's own error says so too)
        found["error"] = f"it claims {entry.size} bytes (the maximum is 256 MiB)"
        return found
    try:
        clusters = fs.clusters(entry)
        if fs.has_bitmap():
            found["free"] = sum(1 for c in clusters if fs.is_free(c))
    except (ExfatError, OSError) as exc:     # the listing itself says so too, if it fails the same way
        found["error"] = scrub(str(exc))[:200]
        return found
    found["clusters"] = len(clusters)
    if clusters:
        found["offset"] = fs.cluster_offset(clusters[0])     # in the volume: where `read -v` finds its entries
    return found


READ_UNCHECKED = ("read with no free check: the volume has no allocation bitmap cdexp could read, so its clusters "
                  "may belong to another file now")


def _exfat_claim(fs, entry, contents: str, claims) -> None:
    """As fatdeleted.Deleted.claim: a contiguous file's run, and of a fragmented file or a folder the clusters its
    chain still gives, as far as they are free."""
    from .fatdeleted import READABLE

    if contents == READABLE:
        claims.add(entry.first_cluster, -(-entry.size // fs.cluster_size), entry.offset, entry.btime)
    elif entry.allocated and entry.size and fs.has_bitmap() and fs.is_free(entry.first_cluster):
        claims.add(entry.first_cluster, 1, entry.offset, entry.btime, mark=False)


def _exfat_deleted_state(fs, entry) -> dict:
    """What can be said of a deleted exFAT entry's contents: read only from clusters still free."""
    found = {"cluster": entry.first_cluster if entry.allocated else None}
    if not entry.allocated or not entry.size:
        found["contents"] = "empty"
        return found
    needed = -(-entry.size // fs.cluster_size)
    if not fs.has_bitmap():
        # nothing is known to be free (the MCP server, 2026-11-19: it had said "clusters in use again", while a
        # contiguous file was read all the same). ExFAT._still_free reads such a file with no check; a directory's
        # and a fragmented file's clusters are taken only while free, so those are not read
        found["contents"] = (READ_UNCHECKED if entry.contiguous and not entry.is_dir else
                             "not read: no allocation bitmap to tell free clusters by")
        return found
    if fs.not_known(entry.first_cluster):
        found["contents"] = "not read: the allocation bitmap, which says what is free, cannot be read there"
        if fs.bitmap_given_up:
            found["contents"] += ", or was not looked at: too many reads of it failed"
        return found
    if entry.is_dir:
        free = len(fs.deleted_clusters(entry))
        found["contents"] = ("first cluster in use again" if not free else
                             "read from its free clusters" if free == needed else
                             f"read from its first {free} of {needed} clusters (the rest are in use again)")
    elif not entry.contiguous:
        found["contents"] = "fragmented: not read (once a file is deleted its FAT chain is not trusted)"
    else:
        free = all(fs.is_free(c) for c in range(entry.first_cluster, entry.first_cluster + needed))
        found["contents"] = "contiguous and free" if free else "clusters in use again"
    return found


ATTR_DIR_EXFAT = 0x10


# -- ReFS --------------------------------------------------------------------------------------

def _prefetch_refs(volume: Volume, disk, fs, log) -> None:
    """Batched metadata prefetch for a remote ReFS volume: the object table lists the root page of every
    directory's table; fetch all of them in one parallel batch, then their child pages level by level (a
    page's children are known only once it is read). Directory walks then read from the cache."""
    from .refs.minstore import PageRef, RefsError

    if not volume.is_contiguous:
        return
    passed = (RefsError, OSError)       # damage, or no answer: whoever needs the page asks for it again
    store = fs.store
    try:
        refs = [o.root for o in store.objects().values()]
    except passed as exc:
        log(f"  no prefetch: {exc}")
        return

    def ranges(page_refs):
        out = []
        for ref in page_refs:
            for lcn in ref.lcns[:store.slots]:
                try:
                    out.append((volume.offset + store.translate(lcn) * store.cluster, store.cluster))
                except RefsError:
                    pass
        return out

    level, seen = 0, set()
    while refs and level < 8:
        # Each page once: index rows of a crafted volume can all point at the same child, and the list would grow
        # as N**level.
        refs = [r for r in refs if r.lcns[0] not in seen and not seen.add(r.lcns[0])]
        disk.prefetch_ranges(ranges(refs), _progress(log, f"directory tables, level {level}"))
        children = []
        for ref in refs:
            try:
                node = store.parse_node(store.read_page(ref))
            except passed:
                continue
            if node.level:
                children.extend(PageRef.parse(value) for _, value in node.rows)
        refs, level = children, level + 1


def _build_refs(volume: Volume, disk, index: Index, log) -> dict:
    """Walk a ReFS volume with cdexp's own reader (cdexp/refs). `ref` packs the 128-bit file ID Windows reports,
    (directory object ID << 32) | ordinal; a directory's is its object ID << 32. Times are FILETIMEs,
    stored as ns since the epoch like the other file systems."""
    import json

    from .refs.fs import ROOT, RefsFS
    from .refs.minstore import RefsError

    fs: RefsFS = volume.fs
    v1 = getattr(fs, "v1", False)                   # ReFS 1.x (refs/v1.py): no batched prefetch yet
    if not v1:
        with account.made_again():
            _prefetch_refs(volume, disk, fs, log)

    def ns(filetime):
        return (filetime - 116444736000000000) * 100 if filetime else None

    rows = [("/", None, "", "dir", 0, RefsFS.pack_id((ROOT, 0)), 0, None, None, None, None, None, None, None, None,
             0x10)]
    count = errors = 0
    repeats = _Repeats()
    clean = _Names()
    stack = [("/", ROOT)]
    seen = {ROOT}
    unreadable = _Unreadable(log)
    dir_paths = {ROOT: "/"}     # where each directory was listed, to place deleted entries found in it

    def parts(e, keep: bool) -> tuple:
        """(the reparse point or None, the named streams, the damage met in either, the read that got no answer)."""
        asked, damaged = _Asked(keep), []

        def bad(what: str):
            def said(exc):
                if not isinstance(exc, (RefsError, ValueError, IndexError)):
                    raise exc
                damaged.append((what, exc))
            return said
        found = asked(lambda: fs.reparse(e), bad("reparse point")) if e.attributes & 0x400 else None
        named = None if e.is_dir else asked(lambda: {escape_lone_surrogates(s.name): s.size for s in fs.streams(e)
                                                     if s.name}, bad("streams"))
        return found, named, damaged, asked.lost
    for path, oid in unreadable.folders(stack):
        children = unreadable.list(path, lambda: fs.list(oid), parts)
        if children is None:
            continue
        for e, (found, named, damaged, lost) in children:
            name = clean(e.name)
            child_path, parent_path = clean.place(path, name)
            for what, exc in damaged:
                log(f"  {what} of {child_path} unreadable: {exc}")
            if lost is not None:
                unreadable.record(child_path, lost, "its link target or its named streams could not be read: ")
            kind = "dir" if e.is_dir else "file"
            link = tag = None
            if found:                                        # a reparse point: symlink or junction, never followed
                tag, link = found
                kind = "symlink" if tag == 0xA000000C else "junction" if tag == 0xA0000003 else kind
            streams = json.dumps(named) if named else None
            rows.append((child_path, parent_path, name, kind, 0 if e.is_dir else e.size, RefsFS.pack_id(e.file_id), 0,
                         ns(e.created), ns(e.modified), ns(e.changed), ns(e.accessed), None, None, link, streams,
                         e.attributes, tag))
            count += 1
            if kind == "dir":
                if e.file_id[0] in seen:
                    repeats.met(dir_paths[e.file_id[0]], child_path)
                    continue
                seen.add(e.file_id[0])
                dir_paths[e.file_id[0]] = child_path
                stack.append((child_path, e.file_id[0]))
            if len(rows) >= BATCH:
                index._insert(rows)
                rows.clear()
                log(f"  indexed {count} entries")
    # Deleted entries still in the directories' node slack (cheap: the same pages). Old copies of directory tables
    # elsewhere on the volume are not read here: `index-slack --old-pages` does that.
    from .refs.history import scan

    deleted = 0
    short = bool(unreadable.unanswered)
    if short:           # what of a folder not given is live would be found "deleted" in the space around it
        unreadable.whole_volume("the volume was not searched for deleted entries, as its source did not give "
                                f"{len(unreadable.unanswered)} of its folders or entries: they can be missing anywhere")
    for hit in () if short else scan(fs, content=False).hits:      # names only: the data of deleted files is not read here
        if hit.status != "deleted":
            continue
        e = hit.entry
        name = clean(e.name)
        parent = dir_paths.get(hit.directory) or hit.path.rsplit("/", 1)[0] or "/"
        path, parent = clean.place(parent, name)
        rows.append((path, parent, name, "dir" if e.is_dir else "file", 0 if e.is_dir else e.size,
                     RefsFS.pack_id(e.file_id), 1, ns(e.created), ns(e.modified), ns(e.changed), ns(e.accessed),
                     None, None, None, None, e.attributes))
        deleted += 1
    later: list = []
    log_only = 0 if v1 or short else _refs_log_only(fs, dir_paths, rows, ns, log, index, later)
    if clean.too_deep:
        rows.append((ORPHAN_DIR, "/", ORPHAN_DIR[1:], "dir", 0, None, 0, None, None, None, None, None, None, None))
    index._insert(rows)
    for path, note in later:                    # live in the tree, changed by the log after it: said, not hidden
        index.db.execute("UPDATE entries SET ntfs = json_set(coalesce(ntfs, '{}'), '$.recovery_note', ?) "
                         "WHERE path = ? AND deleted = 0 AND ref IS NOT NULL", (note, path))
    stats = fs.store.stats
    errors = unreadable.count
    log(f"indexed {count} entries and {deleted} deleted ones from node slack ({errors} unreadable directories); "
        f"{stats.pages} metadata pages, "
        f"{len(stats.checksums_bad)} failed their checksum")
    return unreadable.report(clean.report(log, {"names": count, "deleted": deleted, "log_only": log_only,
                                                **repeats.info(log),
                                                "refs_version": fs.version, "checksums_bad": len(stats.checksums_bad)}))


def _refs_log_only(fs, dir_paths: dict, rows: list, ns, log, index=None, later: list | None = None) -> int:
    """ReFS: names only in the metadata log (logged after the checkpoint the tree is read from: Windows would replay
    them at its next mount), listed under LOG_ONLY_DIR at the paths the log gives, with the times and (3.14) size it
    logs (on 3.14 the latest it logs: a file written after its creation has its new times, as Windows shows them). The log holds no file's data (refs/mlog.py), so they open to nothing: files.open_entry says so."""
    from .refs.minstore import RefsError
    from .refs.mlog import timeline

    try:
        logged = timeline(fs, {oid: "" if path == "/" else path for oid, path in dir_paths.items()})
    except (RefsError, ValueError, IndexError, struct.error) as exc:
        log(f"  the metadata log is unreadable, so names only in it are not listed: {exc}")
        return 0
    events = [e for e in logged if not e.in_checkpoint]
    if later is not None:
        later.extend(_changed_after_checkpoint(events))
        if later:
            log(f"  {len(later)} entries the tree shows are deleted, renamed or moved by the log after its checkpoint: "
                f"each says so")
    gone = _log_deleted(logged, rows, log, index)
    present: dict[str, object] = {}           # path -> its latest event, after the log's creates, moves and deletes
    for e in events:
        if e.action in ("create", "hard link"):
            present[e.path] = e
        elif e.action in ("rename", "move") and e.old_path is not None:
            before = present.pop(e.old_path, None)
            present[e.path] = e if before is None else replace(before, path=e.path, action=e.action)
        elif e.action in ("delete", "name removed"):
            present.pop(e.path, None)
    if not present and not gone:
        return 0
    # A real folder of that name at the root keeps it (the commit security review); the log's names go beside it
    taken = {r[0] for r in rows if r[1] == "/"}
    top, n = LOG_ONLY_DIR, 1
    while top in taken:
        n += 1
        top = f"{LOG_ONLY_DIR} ({n})"
    if top != LOG_ONLY_DIR:
        log(f"  the volume has a folder {LOG_ONLY_DIR} of its own: the names only in the log are under {top}")
    rows.append((top, "/", top[1:], "dir", 0, None, 0, None, None, None, None, None, None, None))
    made = {top}
    for path, e in sorted(present.items()):
        here = top + (path if path.startswith("/") else "/" + path)
        parent = here.rsplit("/", 1)[0]
        stack = []
        while parent not in made:               # the folders above it, as the log names them
            stack.append(parent)
            parent = parent.rsplit("/", 1)[0]
        for folder in reversed(stack):
            rows.append((folder, folder.rsplit("/", 1)[0], folder.rsplit("/", 1)[1], "dir", 0, None, 0, None, None,
                         None, None, None, None, None))
            made.add(folder)
        if here in made:
            continue
        times = [ns(t) for t in (e.latest_times or e.times or (None, None, None, None))]
        rows.append((here, here.rsplit("/", 1)[0], here.rsplit("/", 1)[1], "dir" if e.is_dir else "file",
                     0 if e.is_dir else (e.size or 0), None, 0, times[0], times[1], times[2], times[3], None, None,
                     None))
        made.add(here)
    for path, e in gone:                        # deleted: beside a live name of the same path, if there is one
        here = top + (path if path.startswith("/") else "/" + path)
        parent = here.rsplit("/", 1)[0]
        stack = []
        while parent not in made:
            stack.append(parent)
            parent = parent.rsplit("/", 1)[0]
        for folder in reversed(stack):
            rows.append((folder, folder.rsplit("/", 1)[0], folder.rsplit("/", 1)[1], "dir", 0, None, 0, None, None,
                         None, None, None, None, None))
            made.add(folder)
        times = [ns(t) for t in (e.latest_times or e.times or (None, None, None, None))]
        rows.append((here, parent, here.rsplit("/", 1)[1], "dir" if e.is_dir else "file",
                     0 if e.is_dir else e.size, None, 1, times[0], times[1], times[2], times[3], None, None, None))
    if present:
        log(f"  {len(present)} name(s) only in the metadata log (logged after the checkpoint), under {top}")
    if gone:
        log(f"  {len(gone)} file(s) and folder(s) deleted within the metadata log, under {top}, deleted")
    return len(present) + len(gone)


def _changed_after_checkpoint(events: list) -> list:
    """(path, note) for each name the checkpoint's tree has that the log deletes, renames or moves after it: the
    tree, which the index lists, is as it was at the checkpoint, and Windows would apply these at its next mount.
    A name the log itself made after the checkpoint is under /$LogOnly, not in the tree, and is left out."""
    made: set = set()
    out = {}
    for e in events:                            # all after the checkpoint, oldest first
        if e.action in ("create", "hard link"):
            made.add(e.path)
            continue
        if e.action in ("rename", "move") and e.old_path is not None:
            if e.old_path not in made and e.old_path not in out:
                out[e.old_path] = (f"the metadata log has a {e.action} of it to {e.path} at LSN {e.lsn:#x}, after "
                                   f"the last checkpoint: Windows would have applied it")
            made.discard(e.old_path)
            made.add(e.path)
        elif e.action in ("delete", "name removed") and e.path not in made and e.path not in out:
            what = "a delete of it" if e.action == "delete" else "this name removed"
            out[e.path] = (f"the metadata log has {what} at LSN {e.lsn:#x}, after the last checkpoint: Windows would "
                           f"have applied it")
    return sorted(out.items())


def _log_deleted(logged: list, rows: list, log, index=None) -> list:
    """ReFS: each file and folder the metadata log deletes, once per file (a name deleted and made again is two),
    with what the log gives of it (its creation's times and size, where the log still holds its creation): (path,
    event). Not one whose name was removed while the file keeps another, nor one renamed or replaced; not one the
    index lists already, live or deleted (node slack keeps more of it: its data's place)."""
    from .refs.fs import RefsFS

    listed_ids = {r[5] for r in rows if len(r) > 5 and r[5] is not None}   # the rows not yet written, and those
    deleted_paths = {r[0] for r in rows if len(r) > 6 and r[6]}             # written (below)
    if index is not None:
        listed_ids.update(ref for (ref,) in index.db.execute("SELECT ref FROM entries WHERE ref IS NOT NULL"))
        deleted_paths.update(path for (path,) in index.db.execute("SELECT path FROM entries WHERE deleted = 1"))
    lives: dict[str, object] = {}               # path -> the event that brought its present file there
    out = []
    for e in logged:
        if e.action in ("create", "hard link"):
            lives[e.path] = e
        elif e.action in ("rename", "move") and e.old_path is not None:
            before = lives.pop(e.old_path, None)
            lives[e.path] = e if before is None else replace(before, path=e.path)
        elif e.action == "name removed":
            lives.pop(e.path, None)
        elif e.action == "delete":
            life = lives.pop(e.path, None) or replace(e, times=None, size=None, latest_times=None)
            fid = life.file_id
            if fid is not None and RefsFS.pack_id(fid) in listed_ids or fid is None and e.path in deleted_paths:
                continue
            if len(out) >= MAX_LOG_DELETED:
                log(f"  more than {MAX_LOG_DELETED} files deleted within the metadata log: the first are listed")
                break
            out.append((e.path, replace(life, is_dir=e.is_dir or life.is_dir)))
    return out


def value_text(value: bytes, limit: int = 4096) -> str:
    """An attribute value as text when it is printable UTF-8, else 0x and its hex; past limit bytes, cut and its size
    given."""
    cut = value[:limit]
    try:
        text = cut.decode("utf-8")
        shown = text if text.isprintable() else "0x" + cut.hex()
    except UnicodeDecodeError:
        shown = "0x" + cut.hex()
    return shown + (f"... ({len(value)} bytes)" if len(value) > limit else "")


_COUNTS = (bounded.Blocks, bounded.Paths)       # what a reader counts of the blocks and paths it has met


class _AsBefore:
    """A reader (and those it is made of: apple.MergedMacFS) as it was, to list it again after its source did not
    answer. What it had made of the listing by then is short, and it would give that out as the whole."""

    def __init__(self, fs):
        self.kept, todo, seen = [], [fs], set()
        while todo:
            one = todo.pop()
            if id(one) in seen or not hasattr(one, "entries") or not hasattr(one, "__dict__"):
                continue
            seen.add(id(one))
            values = dict(vars(one))
            self.kept.append((one, values, [(v, copy.copy(v)) for v in values.values()
                                            if isinstance(v, (list, dict, set))],
                              [(v, copy.deepcopy(v)) for v in values.values() if isinstance(v, _COUNTS)]))
            todo += values.values()

    def back(self) -> None:
        for one, values, containers, counts in self.kept:
            for value, was in counts:           # or blocks read a second time are said to be named twice
                for name in value.__slots__:
                    setattr(value, name, copy.copy(getattr(was, name)))
            vars(one).clear()
            vars(one).update(values)
            for value, was in containers:       # in place: a part of the reader may hold the same one
                value.clear()
                (value.extend if isinstance(value, list) else value.update)(was)
                if hasattr(value, "__dict__"):
                    vars(value).update(vars(was))


def _entries_of(fs, log) -> tuple[list, int, bool]:
    """(a reader's listing of its volume, how many reads in it got no answer, whether it was made before this build). One
    with such reads is made once more, and counts then as it is."""
    run = account.current() or account.Account()
    before = getattr(fs, "cdexp_before", None)
    if before is not None:                  # listed short for an index before this one, in the same session
        before.back()
    listed_before = getattr(fs, "_entries", None) is not None
    before = _AsBefore(fs)
    try:
        for once_more in (False, True):
            asked = run.reads
            try:
                with account.use(run):
                    log(f"reading the {fs.describe()}")
                    entries = fs.entries()
            except Exception as exc:
                account.still_there()
                if once_more or unanswered(exc) is None:
                    raise
            else:
                gaps = (getattr(fs, "unreadable", None) or {}).values()
                if run.reads == asked and (listed_before or not any(isinstance(why, NoAnswer) for why in gaps)):
                    return entries, 0, listed_before
                if once_more:
                    with contextlib.suppress(AttributeError):       # (a reader with no room for it)
                        fs.cdexp_before = before
                    return entries, run.reads - asked, listed_before
            log("  the disk's source did not give all of the listing; the volume is listed once more")
            before.back()
            account.pause(DIR_RETRY_WAITS[0] if DIR_RETRY_WAITS else 0)
    except BaseException:                   # the same open volume can be indexed again
        before.back()
        raise


def _noted(e, volume: Volume) -> str | None:
    """The extra column of an entry, the root's too: its note (a deleted one: what it was read from; a live one: what is
    damaged or odd in it) as `recovery_note`, that it is cut short, and its earlier attributes."""
    note = getattr(e, "note", None) if volume.fs_type in RECOVERY_NOTE_FS else None
    extra = {"recovery_note": note} if note else {}
    if getattr(e, "encrypted", False) is True and getattr(volume, "fs_type", None) == "f2fs":
        extra["encrypted"] = "fscrypt"
    if getattr(e, "unix", None):        # Rock Ridge (`attributes` has the ISO 9660 flags)
        extra["posix_mode"], extra["uid"], extra["gid"] = e.unix
    if volume.fs_type in ("hfs", "apfs"):
        if getattr(e, "flags", 0):
            extra["bsd_flags"] = e.flags
        if getattr(e, "uid", None) is not None:
            extra["uid"], extra["gid"] = e.uid, e.gid
    cut = (getattr(e, "info", None) or {}).get("cut") if volume.fs_type == "archive" else None
    if cut:                             # a member the archive ends inside (files.cut_short)
        extra["cut_short"] = cut
    history = getattr(e, "attribute_history", None)    # JFFS2: extended attributes since removed or replaced
    if history:
        extra["attribute_history"] = [{"name": h["name"], "state": h["state"], "value": None if h["value"] is None
                                       else value_text(h["value"])} for h in history[:MAX_ATTRIBUTE_HISTORY]]
    return json.dumps(extra) if extra else None


def _build_optical(volume: Volume, disk, index: Index, log) -> dict:
    """A file system listed by its reader's entries(): optical.py (one tree of an ISO 9660/UDF image; `ref`
    is the position in the walk, `attributes` the ISO 9660 flags or UDF characteristics) and apple.py
    (HFS+ catalog IDs or APFS inode numbers as `ref`, the POSIX mode as `attributes`) and archive/ (a header
    offset or position in the archive's list as `ref`, Windows attributes where the archive records them)."""
    fs = volume.fs
    from .archive.stream import progress_hook

    with progress_hook(lambda done: log(f"  decompressed {done / 2**30:.0f} GiB to learn its size")):
        entries, in_vain, listed_before = _entries_of(fs, log)
    root = getattr(fs, "root_entry", None)   # UDF, HFS+, APFS: the root directory's own streams
    root_streams = {st.name: st.size for st in getattr(root, "streams", ()) if not st.deleted}
    # the root's own times where its reader has them (UDF's root file entry: the MCP server's round r1217, `stat /`
    # gave all nulls on a disc)
    rows = [("/", None, "", "dir", 0, None, 0, getattr(root, "btime", None), getattr(root, "mtime", None),
             getattr(root, "ctime", None), getattr(root, "atime", None), None, None, None,
             json.dumps(root_streams) if root_streams else None, None, None, _noted(root, volume), None, None, None)]
    # The readers escape '/' and NUL in each name (names.escape_component) before joining, so the last '/' of a
    # path always ends its parent's path.
    escaped = too_deep = 0
    for e in entries:
        if len(e.path) > MAX_PATH:
            too_deep += 1
            continue
        escaped += "\\x2f" in e.name or "\\x00" in e.name
        parent = e.path.rsplit("/", 1)[0] or "/"
        # UDF named streams and HFS+/APFS extended attributes, as NTFS alternate data streams are kept: {name: size}
        # (deleted ones are not readable)
        streams = {st.name: st.size for st in getattr(e, "streams", ()) if not st.deleted}
        deleted = bool(getattr(e, "deleted", False))
        rows.append((e.path, parent, e.name, e.kind, e.size, e.ref, int(deleted), e.btime,
                     e.mtime, e.ctime, e.atime, None, None, e.link, json.dumps(streams) if streams else None,
                     e.attributes, None, _noted(e, volume), None, None,
                     getattr(e, "added", None)))
    index._insert(rows)
    log(f"indexed {len(entries)} entries")
    if escaped:
        log(f"warning: {escaped} names contain '/' or NUL, which no file system allows in a name; they are shown "
            f"with \\x2f and \\x00 so they stay in their own directory")
    if too_deep:
        log(f"warning: {too_deep} entries are nested so deep that their path is over {MAX_PATH} characters; "
            f"they are not listed")
    info = {"names": len(entries), "tree": getattr(fs, "tree", volume.fs_type),
            "trees": ",".join(getattr(fs, "trees", [volume.fs_type])), "escaped_names": escaped, "too_deep": too_deep,
            "posix_modes": sum(1 for e in entries if getattr(e, "unix", None))}
    for problem in getattr(fs, "problems", []):   # archives: a listing that stopped early, and similar
        log(f"note: {problem}")
    if getattr(fs, "problems", None):
        info["problems"] = json.dumps(fs.problems)
    # HFS+ and APFS: directories the reader could not list (after retrying remote reads), kept as the walk keeps them
    unreadable = _Unreadable(log)
    gaps = getattr(fs, "unreadable", None) or {}
    unreadable.count = len(gaps)
    unreadable.partial = sum(str(why).startswith(IN_PART) for why in gaps.values())
    unreadable.not_here = sum(str(why).endswith(NOT_HERE) for why in gaps.values())
    unreadable.paths = dict(list(gaps.items())[:MAX_UNREADABLE_KEPT])
    unreadable.unanswered = [path for path, why in gaps.items() if isinstance(why, NoAnswer)]
    if in_vain and not (getattr(fs, "tells_no_answer", False) and unreadable.unanswered):
        unreadable.whole_volume(f"{in_vain} read{'s' if in_vain > 1 else ''} of the volume got no answer from its source, and "
                                "the reader of this file system does not say what is missing for it: anything can be")
    elif len(gaps) > len(unreadable.unanswered) and not getattr(fs, "tells_no_answer", False) and listed_before:
        unreadable.unanswered = None        # a reader that does not tell the two apart: there may have been such reads
    return unreadable.report(info)


# -- generic directory walk ------------------------------------------------------------------

def _build_walk(volume: Volume, disk, index: Index, log) -> dict:
    log(f"no prefetch planner for {volume.fs_type}; walking directories")
    fs = volume.fs
    root = fs.get("/")
    return _walk(root, index, log, kind_of=_generic_kind)


def _generic_kind(node):
    if hasattr(node, "is_directory"):
        return "dir" if node.is_directory() else "file"
    filetype = getattr(node, "filetype", None)
    if filetype is not None:
        if stat.S_ISDIR(filetype):
            return "dir"
        if stat.S_ISLNK(filetype):
            return "symlink"
        if stat.S_ISREG(filetype):
            return "file"
    return "other"


def _children(node):
    """(name, child, ref) for each entry of a directory. `ref` is the inode number, or for FAT (which has none) the
    volume byte offset of the entry's 8.3 directory entry, so files.open_entry reads that exact entry again even
    when several share a name."""
    from .fatdeleted import Deleted

    if isinstance(node, Deleted):
        entries = node.children()          # a deleted directory: what its first cluster still holds
    elif _is_fat(node) and _is_dissect_fat(node):
        entries = _fat_entries(node)
    elif hasattr(node, "iterdir"):
        entries = ((child, getattr(child, "inum", None)) for child in node.iterdir())
    else:
        return
    for child, ref in entries:
        volume_id = getattr(child, "is_volume_id", None)  # dissect.fat: a method
        if callable(volume_id) and not hasattr(child, "cdexp_lost") and volume_id():
            continue  # FAT: the volume label is a directory entry, not a file
        name = getattr(child, "filename", None) or getattr(child, "name", None)
        if name in (None, ".", ".."):
            continue
        yield name, child, ref


def _is_dissect_fat(node) -> bool:
    from dissect.fat.fat import DirectoryEntry

    return isinstance(node, DirectoryEntry)   # RootDirectory is a DirectoryEntry too


def _fat_entries(directory):
    """dissect.fat's iterdir, also giving where each entry's 8.3 directory entry is on the volume; then the deleted
    entries dissect skips (fatdeleted.py)."""
    from dissect.fat.exceptions import EmptyDirectoryError, InvalidDirectoryError, LastEmptyDirectoryError
    from dissect.fat.fat import DirectoryEntry, RootDirectory
    from dissect.util.stream import RunlistStream

    from . import fatdeleted
    from .fatfix import folder_runs

    fs = directory.fs
    is_root = isinstance(directory, RootDirectory)
    fixed_root = is_root and directory.cluster is None   # FAT12/16
    runs, why = (None, None) if fixed_root or not directory.cluster else folder_runs(fs, directory.cluster)
    stream = directory.open() if runs is None else RunlistStream(
        fs.data_stream, runs, sum(count for _, count in runs) * fs.cluster_size, fs.cluster_size)
    data, directory.cdexp_damage = fatdeleted.folder_bytes(stream, is_root, fs.cdexp_failing)
    if why:
        directory.cdexp_damage.append(why)
    fh = io.BytesIO(data)
    root_start = (fs.bpb.BPB_RsvdSecCnt + fs.fat_size * fs.bpb.BPB_NumFATs) * fs.sector_size

    def offset_of(position):
        return root_start + position if fixed_root else _fat_offset(fs, runs, position)

    directory.cdexp_end = data, fatdeleted.past_ends(bytearray(data))[2]
    empty = True
    while True:
        try:
            child = DirectoryEntry(fs, fh, directory)
        except EmptyDirectoryError:
            continue
        except InvalidDirectoryError:       # a second long name begins inside the first: read on from there
            fh.seek(-32, 1)
            continue
        except (LastEmptyDirectoryError, EOFError):
            break
        position = fh.tell() - 32
        empty = False
        if child.ldirents and child.dirent.DIR_Name[0] in (0, fatdeleted.DELETED):
            # its zeros would be a file of 0 bytes of 1980 (a lost sector; folder_bytes puts deleted slots in such gaps)
            child.cdexp_lost = lambda: NO_SHORT_ENTRY
            if not child.dirent.DIR_Name[0]:
                directory.cdexp_damage.append("it ends inside a long name, as where the rest was overwritten: names are missing")
        yield child, offset_of(position)
    if is_root and empty and not directory.cdexp_damage and (used := fatdeleted.clusters_in_use(fs, directory.cluster)):
        directory.cdexp_damage.append(
            f"it reads as zeros, though the FAT says that {used} other clusters are in use: it was overwritten or wiped, and "
            f"what named them is lost" if data and not any(data) else
            f"it holds no live entry, though the FAT says that {used} other clusters are in use: what named them is lost, or "
            f"was removed without freeing them")
    yield from fatdeleted.scan(fs, data[:fatdeleted.MAX_DIRECTORY], offset_of)


def _fat_offset(fs, runs, position: int) -> int | None:
    """Volume byte offset of `position` in a FAT directory whose clusters are `runs` (dissect's (cluster - 2, n))."""
    cs = fs.cluster_size
    index, within = divmod(position, cs)
    for start, count in runs:
        if index < count:
            return fs.first_data_sector * fs.sector_size + (start + index) * cs + within
        index -= count
    return None


def _unix_of(node) -> tuple[int, int, int] | None:
    """An ext or XFS inode's (mode, uid, gid), the ids with their high 16 bits (ext's i_uid_high), or None. Raises
    the reader's error for an inode that cannot be read."""
    raw = getattr(node, "inode", None)
    try:
        if hasattr(raw, "i_mode"):
            return (int(raw.i_mode), int(raw.i_uid) | int(getattr(raw, "i_uid_high", 0) or 0) << 16,
                    int(raw.i_gid) | int(getattr(raw, "i_gid_high", 0) or 0) << 16)
        if hasattr(raw, "di_mode"):
            return int(raw.di_mode), int(raw.di_uid), int(raw.di_gid)
    except (TypeError, ValueError, AttributeError):
        pass
    return None


class _Repeats:
    """Live folders met a second time, which are not gone into again: one inside itself (a loop), or one with two names, as
    a move that was cut off half way leaves it (tests/linuxvm: ext2:106, called a loop)."""

    SHOWN = 3

    def __init__(self):
        self.loops = self.twice = 0
        self.examples: list[str] = []

    def met(self, first: str, path: str):
        """`path` is the folder already listed as `first`."""
        if path == first or path.startswith(first.rstrip("/") + "/"):
            self.loops += 1
            return
        self.twice += 1
        if len(self.examples) < self.SHOWN:
            self.examples.append(f"{path} is also {first}, where its files are")

    def info(self, log) -> dict:
        if self.loops:
            log(f"warning: {self.loops} directory loops skipped (a directory reachable from itself)")
        if self.twice:
            more = self.twice - len(self.examples)
            log(f"warning: {self.twice} folder(s) have a second name, as a move that was cut off leaves: their files are listed "
                f"under the first only ({'; '.join(self.examples)}{f'; and {more} more' if more else ''})")
        return {"directory_loops": self.loops, "folders_twice": self.twice}


class _Facts:
    """What the walk reads of one entry; `lost`: the first read of it the source gave no answer to, when that is kept."""

    __slots__ = ("attributes", "kind", "link", "link_error", "unix", "unix_error", "size", "times", "extra", "lost", "empty", "named", "sealed")

    def __init__(self, child, kind_of, unix_of, keep: bool):
        asked = _Asked(keep)
        self.attributes = None
        self.link_error = self.unix_error = self.extra = None
        self.named, self.sealed = "", False         # sealed: encrypted by fscrypt
        self.empty = asked(child.cdexp_lost, lambda exc: "") if hasattr(child, "cdexp_lost") else ""
        if self.empty:                  # ext: nothing but its name, and the type that the name gives, is known
            self.kind = _kind_of_mode(getattr(child, "_filetype", None) or 0)      # (FAT: its type is lost too)
            self.link = self.unix = None
            self.size, self.times, self.lost = 0, (None,) * 4, asked.lost
            return

        if hasattr(child, "cdexp_named"):               # ext, XFS
            self.named = asked(child.cdexp_named, lambda exc: "")
        if hasattr(child, "cdexp_sealed"):              # ext
            self.sealed = asked(child.cdexp_sealed, lambda exc: False)

        def bad_link(exc):              # damage: the entry stays, and says what it lacks
            self.link_error = exc

        def bad_inode(exc):             # one file's inode, never a reason to lose the volume's other files
            self.unix_error = exc
        self.kind = asked(lambda: kind_of(child), lambda exc: "other") or "other"
        self.link = asked(lambda: child.link, bad_link) if self.kind == "symlink" else None
        if self.link and not self.link.strip("\0"):
            # a volume cut off before the block was written (tests/linuxvm: ext2:175, 1,000 NULs given as the target)
            size = _safe(lambda: child.size) or 0
            self.link, self.link_error = None, ValueError(
                f"its {'inode' if size < 60 else 'block'} holds only zeros")    # ext: below 60 bytes in the inode
        if self.kind == "symlink" and asked.lost is not None:
            self.link_error = asked.lost
        if getattr(child, "cdexp_deleted", False):      # FAT entries fatdeleted.py found
            self.extra = asked(child.extra, _raised)
        self.unix = asked(lambda: unix_of(child), bad_inode) if unix_of else None
        self.size = asked(lambda: _safe(lambda: child.size)) if self.kind != "dir" else 0
        fat = _is_fat(child)
        self.attributes = _fat_attributes(child) if fat else None
        self.times = asked(lambda: (_time(child, "ctime" if fat else "crtime"), _time(child, "mtime"),
                                    None if fat else _time(child, "ctime"), _time(child, "atime"))) or (None,) * 4
        self.lost = asked.lost


def _fat_attributes(child) -> int | None:
    dirent = getattr(child, "dirent", None)
    return dirent.DIR_Attr if dirent is not None else getattr(child, "attributes", None)      # (fatdeleted.py's)


def _kind_of_mode(mode: int) -> str:
    return "dir" if stat.S_ISDIR(mode) else "file" if stat.S_ISREG(mode) else "symlink" if stat.S_ISLNK(mode) else "other"


def _raised(exc: BaseException):
    raise exc


def _walk(root, index: Index, log, kind_of, unix_of=None, own=None) -> dict:
    """`own`: xfscheck.Own, which says what is wrong with an inode, or with all that a folder was read through."""
    from . import fatdeleted

    def listed(node):
        try:
            found = list(_children(node))
        except Exception as exc:
            if own is None or _remote_failure(exc) or not (said := own.whole(node.inum)):
                raise
            raise ValueError(f"{exc}. {said[0].upper()}{said[1:]}") from exc
        if own is not None:
            node.cdexp_damage = [said] if (said := own.whole(node.inum)) else []
        return found

    claims = fatdeleted.Claims()    # FAT: what each deleted entry says its clusters were
    rows = [("/", None, "", "dir", 0, getattr(root, "inum", None), 0, None, None, None, None, None, None, None)]
    count = errors = 0
    repeats = _Repeats()
    inodes_unread, first_unread = 0, None
    links_unread = bounded.Capped(MAX_UNREADABLE_KEPT)
    inodes_wrong, first_wrong = 0, None
    sealed = 0                      # encrypted by fscrypt
    inodes_empty = bounded.Capped(MAX_UNREADABLE_KEPT)
    clean = _Names()
    fs = getattr(root, "fs", None)
    named = unnamed.Named(fatdeleted.data_clusters(fs) - 2) if hasattr(getattr(fs, "fat", None), "cdexp_from_second") else None
    if named is not None and root.cluster:
        named.names(root.cluster)
    stack = [("/", root)]
    # A crafted image can make a directory contain itself (or an ancestor). Never descend into the
    # same directory inode twice, or the walk would not end.
    # Each with the number of its row, which has its path: a volume can hold millions of folders.
    seen = {getattr(root, "inum", None): 0, ("cluster", getattr(root, "cluster", None)): 0}
    before = index.db.execute("SELECT coalesce(max(id), 0) FROM entries").fetchone()[0]

    def path_of(number: int) -> str:
        held = number - (count + 1 - len(rows))         # the rows not in the database yet are the last ones
        return rows[held][0] if held >= 0 else \
            index.db.execute("SELECT path FROM entries WHERE id = ?", (before + number + 1,)).fetchone()[0]
    seen_deleted: set = set()       # deleted FAT directories' first clusters: never a reason to skip a live one there
    unreadable = _Unreadable(log)
    for path, node in unreadable.folders(stack):
        children = unreadable.list(path, lambda: listed(node),
                                   lambda entry, keep: _Facts(entry[1], kind_of, unix_of, keep))
        if children is None:
            continue
        if named is not None and (end := getattr(node, "cdexp_end", None)):
            named.ends.met(path, *end)
            node.cdexp_end = None           # (its bytes)
        if damage := getattr(node, "cdexp_damage", None):       # ext: some of its blocks could not be read (extfix)
            unreadable.record(path, ValueError("; ".join(damage[:3]) + (f"; {len(damage) - 3} more"
                                                                         if len(damage) > 3 else "")), IN_PART)
        for (name, child, ref), facts in children:
            # ext/XFS names are bytes; undecodable ones arrive with surrogate escapes, which SQLite
            # can't store. Keep them visible as \\xNN (files are opened by inode, not by name).
            by_inode = isinstance(getattr(child, "inum", None), int)
            if by_inode:
                name = _bytes_shown(name)
            # UTF-16 names (FAT long names) may hold a lone surrogate: keep it visible as \uXXXX.
            name = clean(escape_lone_surrogates(name))
            child_path, parent_path = clean.place(path, name)
            kind, link, link_unread, unix, extra = facts.kind, facts.link, None, facts.unix, facts.extra
            if link is not None and by_inode:       # as the name it leads to is
                link = _bytes_shown(link)
            if facts.link_error is not None:
                link_unread = f"{LINK_UNREAD} ({str(facts.link_error)[:200] or type(facts.link_error).__name__})"
                links_unread.add(f"{child_path}: {link_unread}")
            note = link_unread
            if own is not None and by_inode and facts.unix_error is None and (wrong := own.inode(child.inum, _inode_bytes(child))):
                inodes_wrong += 1
                first_wrong = first_wrong or f"{child_path}: {wrong}"
                if kind != "dir":       # a folder's is said with what it lists
                    note = f"{link_unread}; {wrong}" if link_unread else wrong
            if facts.named:
                note = f"{note}; {facts.named}" if note else facts.named
            if facts.sealed:
                sealed += 1
                note = f"{note}; {fscrypt.note(kind)}" if note else fscrypt.note(kind)
            if facts.empty:
                note = facts.empty
                inodes_empty.add(f"{child_path}: {note}")
                if kind in ("dir", "other"):        # with names in it, or perhaps so: what they were is not listed
                    unreadable.record(child_path, ValueError(note))
            deleted = getattr(child, "cdexp_deleted", False)
            if named is not None and not deleted:
                named.names(getattr(child, "cluster", None) or 0)
            lost = facts.lost
            if extra is not None:
                claimed = _Asked(True)      # (what it reads was read for `extra`, but for a folder's first cluster)
                claimed(lambda: child.claim(claims, extra["fat_deleted"]["contents"]), _raised)
                lost = lost or claimed.lost
            if lost is not None:
                unreadable.record(child_path, lost, "its inode could not be read, so whether it is a directory is not known: "
                                  if kind == "other" else "what the volume says of it could not all be read: ")
            if facts.unix_error is not None:
                first_unread = first_unread or f"{child_path}: {facts.unix_error}"
                inodes_unread += 1
            rows.append((
                child_path, parent_path, name, kind,
                facts.size,
                ref, 1 if deleted else 0,
                *facts.times,
                None, None, link,
                *((None, facts.attributes, None, json.dumps(extra) if extra else None) if deleted else
                  (None, unix[0] if unix else facts.attributes, None,
                   json.dumps({**({"uid": unix[1], "gid": unix[2]} if unix else {}),
                               **({"recovery_note": note} if note else {}),
                               **({"encrypted": "fscrypt"} if facts.sealed else {}),
                               **({"inode_lost": facts.empty} if facts.empty else {})}))     # (files._lost_inode)
                  if unix or note else (None, facts.attributes) if facts.attributes is not None else ()),
            ))
            count += 1
            if kind == "dir" and not facts.empty:
                # FAT has no inode numbers; a directory's first cluster identifies it instead.
                inum = getattr(child, "inum", None)
                if inum is None and getattr(child, "cluster", None) is not None:
                    inum = ("cluster", child.cluster)
                if deleted:
                    if inum in seen or inum in seen_deleted or child.cluster is None or not 2 <= child.cluster:
                        continue    # an older entry of the same directory (renamed, moved), or no cluster: not a loop
                    seen_deleted.add(inum)
                elif inum is not None and inum in seen:
                    repeats.met(path_of(seen[inum]), child_path)
                    continue
                else:
                    # Also where a deleted entry met first names this cluster (this directory's old name, or a removed
                    # directory's reused cluster): counted as a loop, all the live directory held was left out
                    seen[inum] = count
                stack.append((child_path, child))
            if len(rows) >= BATCH:
                index._insert(rows)
                rows.clear()
                log(f"  indexed {count} entries")
    if clean.too_deep:
        rows.append((ORPHAN_DIR, "/", ORPHAN_DIR[1:], "dir", 0, None, 0, None, None, None, None, None, None, None))
    index._insert(rows)
    _mark_shared(index, claims, "fat_deleted", log)
    second = getattr(getattr(getattr(root, "fs", None), "fat", None), "cdexp_from_second", None)
    if second:
        log(f"warning: {len(second)} entries of the first FAT cannot be read or lead nowhere: the second FAT's were used")
        if root.fs.fat.fh.budget.spent:
            log("warning: a part of the first FAT was not looked at, as too many reads of it failed: the second FAT's "
                "entries were used there")
    log(f"indexed {count} entries ({unreadable.count} unreadable directories)")
    again = repeats.info(log)
    if inodes_unread:
        log(f"warning: the inodes of {inodes_unread} entries could not be read (damage, or changes that are only in the "
            f"file system's log): they are listed by name, with no size, times or contents (e.g. {first_unread})")
    if own is not None and own.unchecked:
        log(f"warning: the checksums of {own.unchecked} folders were not all checked, as the folders have too many blocks together: "
            "damage in them is not said")
    if inodes_wrong:
        log(f"warning: the inodes of {inodes_wrong} entries fail their checksum or are not where they say, so their sizes, times, "
            f"owners and contents may not be what the file system wrote (e.g. {first_wrong})")
    info = {"names": count, **again, "unreadable_inodes": inodes_unread}
    problems = []
    if sealed:
        problems.append(fscrypt.volume_said(sealed))
        log(f"note: {problems[0]}")
    if len(inodes_empty):
        log(f"warning: {len(inodes_empty) + inodes_empty.dropped} entries are listed by name only, as the rest of what describes them is lost (e.g. {inodes_empty.items[0]})")
        problems += inodes_empty.items + ([f"and {inodes_empty.dropped} more entries of which only the name is left"] if inodes_empty.dropped else [])
    if len(links_unread):
        log(f"warning: the targets of {len(links_unread) + links_unread.dropped} symbolic links could not be read; "
            f"each is listed, with a note (e.g. {links_unread.items[0]})")
        problems += links_unread.items + ([f"and {links_unread.dropped} more links, their targets not read"]
                                          if links_unread.dropped else [])
    if named is not None and (missing := _names_missing(lambda: unnamed.fat(fs, named), named, unreadable, log)):
        problems.append(missing)
    if problems:
        info["problems"] = json.dumps(problems)
    return unreadable.report(clean.report(log, info))


def _inode_bytes(node) -> bytes:
    """An XFS inode as dissect read it from the volume."""
    return node.inode and node._buf.getvalue()


def _bytes_shown(text: str) -> str:
    """Bytes that are not UTF-8 (surrogate escapes) as \\xNN."""
    if not any("\udc80" <= c <= "\udcff" for c in text):
        return text
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")


def _is_fat(node) -> bool:
    return hasattr(node, "is_directory")  # dissect.fat entries; their ctime is the creation time


def _time(node, *names) -> int | None:
    """First available timestamp among names, preferring the *_ns variant, as ns since epoch."""
    for name in names:
        value = _safe(lambda: getattr(node, f"{name}_ns"))
        if value is None:
            value = _safe(lambda: getattr(node, name))
        if value is not None:
            return _ns(value)
    return None


def _safe(getter):
    try:
        value = getter()
        return value() if callable(value) else value
    except Exception:
        return None
