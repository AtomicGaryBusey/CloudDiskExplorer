"""EnCase logical evidence files (EWF-L01, .L01): the files an examiner chose, not a disk.

An L01 is an EWF segment set (ewf.py) whose header is "LVF" instead of "EVF": its media data (the chunks the
tables list) is every file's data, one after another, and its ltree section says which bytes are which file.
Written from Joachim Metz's "Expert Witness Compression Format (EWF)" documentation (libyal/libewf, GFDL 1.3),
sections "Ltree section" and "File entries category", and checked against real L01s EnCase 7.2.4.2 wrote of an
iPhone (Digital Corpora's 2012 National Gallery DC scenario, tracy-phone-encase): every file's data is what
libewf's ewfexport -f files writes, and the tree is its ewfinfo -H listing.

The ltree section is a 48-byte header (the MD5 of the text, its size and an Adler-32 of the header) and UTF-16
little-endian text (lone surrogates allowed) of tab-separated lines in five categories: rec (the total size of the
media data), perm, srce, sub and entry. The entry category is a line of column names (EnCase 5 and 6 and EnCase 7
order them differently; the names are what this reads by), then for each entry two lines: "x<TAB>children" and its
values, the entries in pre-order (a folder's children follow it). Its first entry is the root ("LogicalEntries" in
EnCase 7, empty in 5 and 6), not listed itself.

The values read: n (the name), p (1: a folder), ls (the file's size), be (its data: a count, then for each extent an
optional type letter, its offset in the media data and its size, in hexadecimal), du (duplicate data: the decimal
offset in the media data where a sparse entry's data is), opr (flags: 0x80 deleted, 0x2000 a stream, 0x10 a link,
0x02000000 a folder, 0x04000000 sparse: the extent is one byte that fills the file), ha and sha (MD5 and SHA-1 of the
file's data; all zeros when not set), cr, ac, wr, mo, dl (creation, access, modification, entry change, deletion:
POSIX seconds as documented; the iPhone L01s have none, so their reading is the documentation's, not checked), snh
(the short name, "count NAME"), and src and sub (the source and subject numbers). A folder can have data of its own
(EnCase 7's phone records: a plist shown as a folder, its file and its parsed values inside, keeps a block of
EnCase's record properties as the folder's data, not decoded here); ewfexport skips those, cdexp lists each as a
file "[folder data]" in the folder (archive/l01fs.py).
"""

from __future__ import annotations

import hashlib
import io
import struct
from dataclasses import dataclass, field

from . import bulkhash
from . import seeking
from .ewf import EwfError, _adler

LTREE_HEADER = 48
MAX_LTREE = 1 << 30             # bytes of ltree text (UTF-16): a million entries is about 400 MB
MAX_ENTRIES = 1 << 22
MAX_DEPTH = 4096
MAX_EXTENTS = 1 << 16           # extents of one entry
MAX_EXTENTS_TOTAL = 1 << 22     # as many as MAX_ENTRIES: EnCase writes one per entry
MAX_PATH_TOTAL = 1 << 28        # characters of all the entries' full paths together (archive/l01fs.py)

DELETED, LINK, STREAM, FOLDER, SPARSE = 0x80, 0x10, 0x2000, 0x02000000, 0x04000000
FLAG_NAMES = {0x1: "read-only", 0x2: "hidden", 0x4: "system", 0x8: "archive", LINK: "link", DELETED: "deleted",
              0x1000: "hard link", STREAM: "stream", 0x100000: "internal", FOLDER: "folder", SPARSE: "sparse"}
TIMES = {"cr": "btime", "ac": "atime", "wr": "mtime", "mo": "ctime"}
ZEROS = {"0" * 32, "0" * 40}


class L01Error(EwfError):
    pass


@dataclass
class Entry:
    name: str
    folder: bool
    size: int
    extents: list[tuple[int, int]]          # (offset in the media data, size)
    values: dict
    depth: int
    parent: int | None                      # index of the parent entry; None for the root's children
    flags: int = 0
    sparse_at: int | None = None            # du: where a sparse entry's data is
    notes: list[str] = field(default_factory=list)

    @property
    def data_size(self) -> int:
        return sum(n for _, n in self.extents)


def ltree_text(raw: bytes) -> str:
    """The ltree section's text, its header's checksum, size and MD5 checked."""
    if len(raw) < LTREE_HEADER:
        raise L01Error(f"the ltree section holds {len(raw)} bytes: no room for its header")
    md5, size, stored = raw[:16], *struct.unpack_from("<QI", raw, 16)
    if _adler(raw[:24] + bytes(4) + raw[28:LTREE_HEADER]) != stored:
        raise L01Error("the ltree section's header fails its checksum")
    if size > len(raw) - LTREE_HEADER or size > MAX_LTREE or size % 2:
        raise L01Error(f"the ltree section declares {size} bytes of text in {len(raw) - LTREE_HEADER}")
    data = raw[LTREE_HEADER:LTREE_HEADER + size]
    if hashlib.md5(data, usedforsecurity=False).digest() != md5:
        raise L01Error("the ltree text does not match the MD5 its header records: damaged")
    return data.decode("utf-16-le", "surrogatepass")


def categories(text: str) -> dict[str, list[str]]:
    """Each category's lines (after its name), up to the empty line that ends it."""
    out: dict[str, list[str]] = {}
    lines = text.replace("\r\n", "\n").split("\n")
    i = 1                                   # line 1: the number of categories
    while i < len(lines):
        name = lines[i].strip()
        i += 1
        if not name:
            continue
        body = []
        while i < len(lines) and lines[i] != "":
            body.append(lines[i])
            i += 1
        if name in out:
            raise L01Error(f"the ltree has two {name!r} categories")
        out[name] = body
    return out


def extents(text: str, where: str) -> list[tuple[int, int]]:
    """A be value: "count [type] offset size ...", hexadecimal."""
    tokens = text.split()
    if not tokens:
        return []
    try:
        count = int(tokens[0]) if len(tokens[0]) <= 12 else -1
        if not 0 <= count <= MAX_EXTENTS:
            raise L01Error(f"{where}: {tokens[0][:20]} extents")
        out, i = [], 1
        for _ in range(count):
            if i < len(tokens) and tokens[i].isalpha() and len(tokens[i]) == 1:
                i += 1                          # an extent type ("S": sparse)
            if i + 2 > len(tokens):
                raise L01Error(f"{where}: its extents {text[:80]!r} end early")
            out.append((int(tokens[i], 16), int(tokens[i + 1], 16)))
            i += 2
    except ValueError:
        raise L01Error(f"{where}: extents {text[:80]!r} that are not numbers") from None
    return out


def _int(text: str) -> int | None:
    text = text.strip()
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        return None


def entries(text: str, media_size: int) -> tuple[str, list[Entry], dict]:
    """(root name, the entries below the root in pre-order, the rec category's values) of an ltree's text."""
    from .names import escape_lone_surrogates

    found = categories(text)
    if "entry" not in found:
        raise L01Error("the ltree has no entry category")
    body = found["entry"]
    if len(body) < 2:
        raise L01Error("the ltree's entry category is empty")
    keys = body[1].split("\t")
    if "n" not in keys or "be" not in keys:
        raise L01Error(f"the ltree's entries have no name or data column (columns {', '.join(keys)[:200]})")
    rec = {}
    if len(found.get("rec", [])) >= 2:
        rec = dict(zip(found["rec"][0].split("\t"), found["rec"][1].split("\t")))
    out: list[Entry] = []
    stack: list[list[int]] = []             # [entry index, children left] of the open folders
    root = None
    total_extents = 0
    i = 2
    while i + 1 < len(body):
        head, line = body[i].split("\t"), body[i + 1]
        i += 2
        if len(head) != 2 or _int(head[1]) is None:
            raise L01Error(f"entry line {i - 1} of the ltree is not 'number<TAB>children': {body[i - 2][:80]!r}")
        children = _int(head[1])
        if children < 0:
            raise L01Error(f"entry line {i - 1}: {children} children")
        values = dict(zip(keys, line.split("\t")))
        if root is None:
            root = escape_lone_surrogates(values.get("n", ""))
            stack.append([-1, children])
            continue
        while stack and stack[-1][1] == 0:
            stack.pop()
        if not stack:
            raise L01Error("the ltree has more entries than its folders' counts of children")
        stack[-1][1] -= 1
        parent = stack[-1][0]
        if len(out) >= MAX_ENTRIES:
            raise L01Error(f"more than {MAX_ENTRIES} entries")
        if len(stack) > MAX_DEPTH:
            raise L01Error(f"folders nested more than {MAX_DEPTH} deep")
        where = f"entry {len(out) + 1}"
        flags = _int(values.get("opr", "")) or 0
        found_extents = extents(values.get("be", ""), where)
        total_extents += len(found_extents)
        if total_extents > MAX_EXTENTS_TOTAL:
            raise L01Error(f"more than {MAX_EXTENTS_TOTAL} extents")
        entry = Entry(name=escape_lone_surrogates(values.get("n", "")) or "NoName",
                      folder=values.get("p", "").strip() == "1" or bool(flags & FOLDER),
                      size=_int(values.get("ls", "")) or 0, extents=found_extents, values=values,
                      depth=len(stack), parent=None if parent < 0 else parent, flags=flags,
                      sparse_at=_int(values.get("du", "")))
        _check(entry, media_size, where)
        out.append(entry)
        if children:
            stack.append([len(out) - 1, children])
    if root is None:
        raise L01Error("the ltree's entry category has no root entry")
    if any(left for _, left in stack):
        raise L01Error("the ltree ends before its folders' children do")
    return root, out, rec


def _check(entry: Entry, media_size: int, where: str) -> None:
    for offset, size in entry.extents:
        if offset + size > media_size:
            raise L01Error(f"{where} ({entry.name!r}): data at {offset}+{size}, past the media data's {media_size} "
                           "bytes")
    if entry.flags & SPARSE:
        if entry.sparse_at is not None and not 0 <= entry.sparse_at <= media_size - entry.size:
            raise L01Error(f"{where} ({entry.name!r}): its duplicate data at {entry.sparse_at} runs past the media "
                           "data")
        return
    if entry.folder:
        return
    if entry.size == 0:
        if entry.data_size > 1:
            entry.notes.append(f"size 0 recorded, {entry.data_size} bytes of data stored: read as empty")
    elif entry.data_size != entry.size:
        entry.notes.append(f"size {entry.size} recorded, {entry.data_size} bytes of data stored: "
                           f"{min(entry.size, entry.data_size)} read")


def data_length(entry: Entry) -> int:
    """The bytes the entry's data reads as: a file's size; a folder's own data (often none)."""
    if entry.folder:
        return 0 if entry.data_size <= 1 else entry.data_size
    if entry.flags & SPARSE:
        return entry.size
    return min(entry.size, entry.data_size)


class EntryReader(io.RawIOBase):
    """One entry's data from the media data (an ewf.EwfDisk of an L01)."""

    def __init__(self, media, entry: Entry):
        self.media, self.entry = media, entry
        self.size = data_length(entry)
        self.pos = 0
        self._fill = None
        if entry.flags & SPARSE and not entry.folder and entry.sparse_at is None:
            if not entry.extents or entry.extents[0][1] < 1:
                raise L01Error(f"{entry.name!r}: a sparse entry with no byte to fill it with")
            self._fill = self._at(entry.extents[0][0], 1)
        self._runs = [(entry.sparse_at, self.size)] if entry.flags & SPARSE and not entry.folder \
            and entry.sparse_at is not None else entry.extents

    def _at(self, offset: int, length: int) -> bytes:
        self.media.seek(offset)
        data = self.media.read(length)
        if len(data) < length:
            raise OSError(f"short read of {self.entry.name!r} at {offset} of the media data")
        return data

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size, offset, whence)
        return self.pos

    def readinto(self, buffer):
        want = min(len(buffer), max(0, self.size - self.pos))
        if self._fill is not None:
            buffer[:want] = self._fill * want
            self.pos += want
            return want
        done, base = 0, 0
        for offset, length in self._runs:
            if done >= want:
                break
            start = self.pos + done
            if start < base + length:
                inside = start - base
                n = min(want - done, length - inside)
                buffer[done:done + n] = self._at(offset + inside, n)
                done += n
            base += length
        self.pos += done
        return done


def verify(media, entry: Entry) -> tuple[bool | None, str]:
    """The entry's data against the MD5 and SHA-1 the ltree records (ha, sha; zeros when not set)."""
    recorded = {name: entry.values.get(code, "").strip().lower() for code, name in (("ha", "md5"), ("sha", "sha1"))}
    recorded = {k: v for k, v in recorded.items() if v and v not in ZEROS}
    if not recorded:
        return None, "no hash recorded"
    # SHA-256 and SHA-384 from the same read: the format records only the collision-broken MD5 and SHA-1, so a
    # legacy file gains modern hashes when first checked (the owner's go-ahead on SHA-384 beside SHA-256, 2026-12-11)
    digests = {name: bulkhash.new(name, usedforsecurity=False) for name in [*recorded, "sha256", "sha384"]}
    reader = EntryReader(media, entry)
    while chunk := reader.read(1 << 20):
        for digest in digests.values():
            digest.update(chunk)
    modern = f"; computed now: SHA-256 {digests['sha256'].hexdigest()}, SHA-384 {digests['sha384'].hexdigest()}"
    wrong = [f"{name} {digests[name].hexdigest()}, recorded {value}" for name, value in recorded.items()
             if digests[name].hexdigest() != value]
    if wrong:
        return False, "; ".join(wrong) + modern
    return True, "matches the recorded " + " and ".join(n.upper().replace("SHA1", "SHA-1") for n in recorded) + modern


def flag_names(flags: int) -> str:
    named = [name for bit, name in FLAG_NAMES.items() if flags & bit]
    rest = flags & ~sum(FLAG_NAMES)
    return ", ".join(named + ([f"{rest:#x}"] if rest else []))
