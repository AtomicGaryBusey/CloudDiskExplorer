"""Maildir: mail kept as a file for each message, as Dovecot, Postfix, Courier, KMail and mutt do. A mail folder is a folder
with a `cur` and a `new` in it, and a `tmp` for what is being written; the folders below the inbox are its `.NAME` (Maildir++).
A message's file name says when it was put there (seconds since 1970 first), often its size (`,S=`), and after `:2,` what was
done with it. Everything here is the writer's own text: a name can say anything, and a file can be anything."""

from __future__ import annotations

import bz2
import re
import zlib
from itertools import islice

from . import cli, files, mbox, zstdframe
from .unread import failed_because

PARTS = ("cur", "new", "tmp")
MAX_BYTES = 2 << 30             # bytes of one store's messages read; after them, HEADERS of each
HEADERS = 64 << 10
MAX_KEYWORDS = 16 << 10         # bytes of a folder's dovecot-keywords
MAX_BOXES = 100_000
# what follows the name proper: ":2," and letters, with what stands for the colon where a file system or a program refuses it
INFO = re.compile("[:;!\uf022\uf03a]2,([A-Za-z]{0,60})$")
WHEN = re.compile(r"([0-9]{9,10})\.")
MICROSECONDS = re.compile(r"\.[^.]{0,40}?M([0-9]{1,6})(?=[A-Z.]|$)")
SIZE = re.compile(r",S=([0-9]{1,15})(?=[,:;!\uf022\uf03a]|$)")
FLAGS = {"S": "read", "R": "answered", "P": "passed on", "F": "flagged", "D": "a draft", "T": "marked deleted"}
SEVERAL, READ_WHOLE = "the file holds more than this message", ": it is an mbox, read whole when its path is given"
NO_BODY = "its body is not given, as so much of other messages was read before it: it is given when the message is asked for by itself"
STARTS = re.compile(rb"(?:From [^\r\n]{0,1000}\r?\n)?[!-9;-~]{1,200}[ \t]*:")         # a header line, or mbox's line and then one
ZSTD = b"(\xb5\x2f\xfd"
PACKED = ((ZSTD, "compressed with zstd, which needs Python 3.14 or the zstandard package here"), (b"Dovecot-LZ4", "compressed with LZ4"),
          (b"CRYPTED\x03\x07", "encrypted by Dovecot (mail_crypt)"), (b"\xfd7zXZ\0", "compressed with xz"))


def boxes(index) -> list[str]:
    """Every folder with both a `cur` and a `new` folder in it, live or deleted."""
    return [r["folder"] or "/" for r in index.db.execute(
        # by the index of names without case, which the first is found by at once: 11 s for a join of the two
        "SELECT DISTINCT a.parent_path AS folder FROM entries a WHERE a.name = 'cur' COLLATE NOCASE AND a.name = 'cur' "
        "AND a.kind = 'dir' AND EXISTS (SELECT 1 FROM entries b WHERE b.parent_path = a.parent_path AND b.name = 'new' "
        f"AND b.kind = 'dir') LIMIT {MAX_BOXES + 1}")]


def stores(index, paths: list | None = None) -> dict[str, dict[str, list]]:
    """{store: {mail folder: its `cur`, `new` and `tmp`}}: the folders below an inbox (`.Sent` beside its `cur`) are of its
    store. `paths`: only what is at or under one of these."""
    if paths is not None and not paths:
        return {}
    every, out = set(boxes(index)), {}
    named = [p.rstrip("/") or "/" for p in paths or ()]
    for box in sorted(every):
        parent, _, name = box.rpartition("/")
        store = (parent or "/") if name.startswith(".") and (parent or "/") in every else box
        at = box.rstrip("/")
        inside = [part for part in PARTS if paths is None or any(
            f"{at}/{part}" == p or f"{at}/{part}/".startswith(p.rstrip("/") + "/") for p in named)]
        if inside:
            out.setdefault(store, {})[box] = [f"{at}/{part}" for part in inside]
    return out


def asked(index, folders: list | None, named: list) -> dict[str, tuple[dict, set | None]]:
    """{store: (its mail folders, what was asked for of them, or None for all)} for `mail` to read: `folders` None for every store
    there is, else those at or under these; and the store of each file `named` that is a message of one. What was asked for:
    paths of files, and of the `cur`, `new` and `tmp` that are read whole."""
    out = {store: (inside, None) for store, inside in stores(index, folders).items()}
    whole = {part for inside, _ in out.values() for parts in inside.values() for part in parts}
    alone = {p for p in named if (at := p.rsplit("/", 1)[0]).rsplit("/", 1)[-1] in PARTS and at not in whole}
    if alone:
        for store, inside in stores(index, [p.rsplit("/", 1)[0] for p in alone]).items():
            before = out.get(store, ({}, None))[0]
            inside = {box: [*before.get(box, ()), *inside.get(box, ())] for box in {**before, **inside}}
            out[store] = inside, alone | {part for parts in before.values() for part in parts}
    return out


def is_store(session, row) -> bool:
    """Whether a file in a Maildir's folder is a store of its own (an mbox, .pst, .ost or .dbx), and no message."""
    from . import dbx

    try:
        begins = _first(files.stream(session.volume, session.disk, row), 1 << 16, [0])[0]
    except Exception:           # why it cannot be read is said where the message is read
        return False
    return begins.startswith((b"From ", b"!BDN", dbx.MAGIC))


def said_by_name(name: str) -> dict:
    """What a message's file name says: `at` (nanoseconds since 1970), `size`, `flags` (None with no `:2,`)."""
    info, when = INFO.search(name), WHEN.match(name)
    at = int(when[1]) * 10**9 if when else None
    if when and (more := MICROSECONDS.match(name, when.end() - 1)):
        at += int(more[1]) * 1000
    size = SIZE.search(name)
    return {"at": at, "size": int(size[1]) if size else None, "flags": info[1] if info else None}


def _folder_name(store: str, box: str) -> str:
    """How mail programs show it: INBOX, or `.Work.2024` as Work/2024."""
    return "INBOX" if box == store else box.rsplit("/", 1)[1][1:].replace(".", "/")


def _first(chunks, limit: int, used: list) -> tuple[bytes, bool]:
    """(at most `limit` bytes of a file, whether there are more). What is read is added to `used`, though the rest cannot be."""
    held, size = [], 0
    try:
        for chunk in chunks:
            held.append(chunk)
            size += len(chunk)
            used[0] += len(chunk)
            if size > limit:
                break
    finally:
        chunks.close()
    return b"".join(held)[:limit], size > limit


def _unpacked(data: bytes, more: bool, limit: int) -> tuple[bytes, str | None]:
    """A gzip or bzip2 file's contents, at most `limit` bytes, and why they are not all of it. It can be several such files
    joined, which programs read as one."""
    start = data[:2]
    out, at, count, ended = bytearray(), 0, 0, True
    while at < len(data) and len(out) <= limit:
        if ended:
            if count and not data.startswith(start, at):
                return bytes(out), f"{len(data) - at} bytes that are not compressed follow the message, and are not read"
            if count == zstdframe.MAX_FRAMES:
                return bytes(out), f"it is more than {count} compressed pieces"
            engine, count = zlib.decompressobj(31) if start == b"\x1f\x8b" else bz2.BZ2Decompressor(), count + 1
        piece = data[at:at + zstdframe.STEP]
        try:
            out += engine.decompress(piece, limit + 1 - len(out))
        except (zlib.error, OSError, ValueError):
            return bytes(out), f"its compressed data is damaged after {len(out)} bytes of the message"
        ended = engine.eof
        at += len(piece) - (len(engine.unused_data) if ended else 0)
    if len(out) > limit:
        return bytes(out[:limit]), f"only the first {limit} of its bytes are read"
    return bytes(out), None if ended and not more else (
        f"only the first {len(data)} bytes of its compressed data are read" if more else "its compressed data ends early")


def several(data: bytes) -> bool:
    """Whether a file that is read as one message is an mbox that holds more of them."""
    return data.startswith(b"From ") and next(islice(mbox.FROM_LINE.finditer(data), 1, None), None) is not None


def _unzstd(data: bytes, more: bool, limit: int) -> tuple[bytes, str | None]:
    """As _unpacked, of zstd."""
    try:
        out, lost = zstdframe.frames(data, limit + 1)
    except zstdframe.ZstdUnavailable:
        return data, None               # said by PACKED
    if len(out) > limit:
        return out[:limit], f"only the first {limit} of its bytes are read"
    return out, f"only the first {len(data)} bytes of its compressed data are read" if more else lost


def is_asked(row, store: str, asked: set) -> bool:
    """Whether a message is one of those that --message names, by its file in the store or its entry (@N)."""
    name = row["path"][len(store.rstrip("/")) + 1:]
    return any(n in asked or f"{store}#{n}" in asked for n in (name, name.strip(), f"@{row['ref']}"))


def share(row, store: str, asked: set, bodies: bool, left: int) -> tuple[int, bool]:
    """(how much of a message is read, whether its text is kept): `left` is what others leave of the limit, which one that is
    asked for by itself does not wait for. Where some are, the texts of the others would be held for nothing."""
    if is_asked(row, store, asked):
        return mbox.MAX_MESSAGE, bodies
    return min(mbox.MAX_MESSAGE, max(left, HEADERS)), bodies and not asked


def keywords(session, box: str) -> dict[str, str]:
    """{letter: name} of the marks that a mail folder's own `dovecot-keywords` names: "0 $Forwarded" is the letter a."""
    row = session.index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND path = ?",
                                   (box.rstrip("/") + "/dovecot-keywords",)).fetchone()
    if row is None:
        return {}
    try:
        text = _first(files.stream(session.volume, session.disk, row), MAX_KEYWORDS, [0])[0].decode("utf-8", "replace")
    except Exception:                   # noqa: BLE001 - the letters are given without their names
        return {}
    return {chr(97 + int(number)): cli._printable(name[:100]) for number, name in re.findall(r"^([0-9]{1,2}) (\S+)\r?$", text, re.MULTILINE)
            if int(number) < 26}


def _message(session, row, store: str, folder: str, limit: int, bodies: bool, used: list, named: dict) -> tuple[dict | None, str | None]:
    """(the message's row, or None and why it is none); the bytes read for it are added to `used`, whatever comes of them."""
    data, more = _first(files.stream(session.volume, session.disk, row), limit, used)
    whole, lost = max(row["size"] or 0, len(data)), None
    if data.startswith((b"\x1f\x8b", b"BZh")):
        data, lost = _unpacked(data, more, limit)
        used[0] += len(data) + (zstdframe.STEP if lost else 0)
        whole = len(data)
    elif data.startswith(ZSTD):
        data, lost = _unzstd(data, more, limit)
        used[0] += len(data) + (zstdframe.STEP if lost else 0)
        whole = len(data)
    elif more and limit < mbox.MAX_MESSAGE:
        lost = f"only the first {limit} of its {whole} bytes are read, as its store holds more than {MAX_BYTES} before it"
    if not STARTS.match(data):
        return None, next((what for mark, what in PACKED if data.startswith(mark)),
                          "empty" if not whole else "does not begin as a message")
    said = said_by_name(row["name"])
    notes = []
    if said["size"] is not None and said["size"] != whole and lost is None:
        if whole < said["size"]:
            lost = f"{whole} bytes are here, and its file name says {said['size']}"
        else:
            notes.append(f"{whole} bytes, and its file name says {said['size']}: changed since, or the name is wrong")
    if bodies and limit <= HEADERS:         # the texts of a store are held together: past the limit, not that of each
        bodies = False
        notes.append(NO_BODY)
    found = mbox.message(data, folder, row["path"][len(store.rstrip("/")) + 1:], 0, bodies, size=whole, lost=lost,
                         envelope=data.startswith(b"From "))
    if said["flags"] is not None:
        words = [FLAGS[letter] for letter in dict.fromkeys(said["flags"]) if letter in FLAGS]
        notes.insert(0, ", ".join(([] if "S" in said["flags"] else ["not read"]) + words) + f" (its file name: 2,{said['flags']})")
        marks = [letter for letter in dict.fromkeys(said["flags"]) if letter.islower()]
        if marks:
            notes.append("keywords: " + ", ".join(named.get(letter, f"{letter} (its name is not known)") for letter in marks))
        if "T" in said["flags"]:
            found.update(orphan=True, orphan_basis="marked deleted (the T of its file name), not yet removed")
    part = row["path"].rsplit("/", 2)[1]
    if part == "new":
        notes.insert(0, "in new: its folder has not been opened since it was put there")
    elif part == "tmp":
        notes.insert(0, "in tmp: it was being written, and was not put in new or cur")
    # the file system's own time of the file, which Dovecot gives as the time received; FAT keeps no zone
    changed = row["mtime"] if getattr(session.volume, "fs_type", None) not in ("fat", "exfat") else None
    if several(data):
        notes.insert(0, SEVERAL + READ_WHOLE)
    found.update(delivered=said["at"], modified=changed, file_deleted=bool(row["deleted"]),
                 file_ref=None if row["ref"] is None else f"@{row['ref']}",
                 note="; ".join(filter(None, [*notes, found["note"]])) or None)
    return found, None


def read(session, store: str, folders: dict, only: set | None = None, bodies: bool = False, log=lambda _: None,
         asked: set = frozenset()) -> tuple[list, list]:
    """The messages of a store (stores()), live ones first, and notes. `only`: what was asked for of it (asked()). `asked`: the
    messages named by --message."""
    notes, used = [], [0]
    parts = {part: _folder_name(store, box) for box, inside in folders.items() for part in inside}
    rows = []
    for part in parts:
        rows += session.index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND parent_path = ? ORDER BY deleted, path LIMIT ?",
                                         (part, mbox.MAX_MESSAGES + 1 - len(rows))).fetchall()
        if len(rows) > mbox.MAX_MESSAGES:
            notes.append(f"more than {mbox.MAX_MESSAGES} files: the rest are not listed")
            break
    rows = sorted(rows[:mbox.MAX_MESSAGES], key=lambda r: (bool(r["deleted"]), r["path"]))
    names = {part: known for box, inside in folders.items() for known in [keywords(session, box)] for part in inside}
    wanted = [row for row in rows if only is None or row["path"] in only or row["parent_path"] in only]

    def one(row):
        return _message(session, row, store, parts[row["parent_path"]], *share(row, store, asked, bodies, MAX_BYTES - used[0]), used,
                        names[row["parent_path"]])
    items, more = each(wanted, one, store, len(wanted), log)
    return items, notes + more


def each(rows, one, store: str, count: int, log) -> tuple[list, list]:
    """The messages that `one` gives of these files of a store, and notes on those that it cannot read or finds to be none."""
    items, notes, failed, others = [], [], [], {}
    for number, row in enumerate(rows, 1):
        if not number % 1000:
            log(f"{cli._printable(store)}: {number} of {count} messages")
        name = cli._printable(row["path"][len(store.rstrip("/")) + 1:])
        try:
            found, why = one(row)
        except Exception as exc:            # one file: the others are read
            failed.append(f"{name}: {cli._printable(failed_because(exc))}")
            continue
        if found is None:
            others.setdefault(why, []).append(name)
        else:
            items.append(found)
    if failed and not items:
        raise ValueError(f"none of its {len(failed)} message(s) could be read: {failed[0]}")
    if failed:
        notes.append(f"{len(failed)} message(s) not read: " + "; ".join(failed[:5]) + (f"; and {len(failed) - 5} more" if len(failed) > 5 else ""))
    for why, names in others.items():
        notes.append(f"{len(names)} file(s) not listed ({why}): " + ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else ""))
    return items, notes
