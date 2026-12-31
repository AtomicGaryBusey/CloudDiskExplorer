"""Messages kept one in a file: .eml (Windows Live Mail, Windows Mail, and any message saved or sent on), and Apple Mail's
.emlx: a line with the message's length, the message, and a property list with what was done with it. No specification of
.emlx is public: the meanings here are those that independent readers of it agree on."""

from __future__ import annotations

import re

from . import cli, files, maildir, mbox, plists

MAX_FILES = mbox.MAX_MESSAGES       # on a volume
MAX_BYTES = 16 << 30                # of all of them read in one run; after them, maildir.HEADERS of each
MAX_LIST = 1 << 20                  # bytes of the property list
MAX_SECONDS = 1 << 33
COUNT = re.compile(rb"\s{0,20}([0-9]{1,12})[ \t]{0,40}\r?\n")
# of the bits of `flags`, those that are the same in every reader of it
FLAGS = ((2, "answered"), (8, "passed on"), (4, "flagged"), (6, "a draft"), (1, "marked deleted"))
SUFFIXES = (".eml", ".emlx")


def _store(path: str) -> tuple[str, str]:
    """(the store that a message's file is in, the mail folder): for .eml the folder that holds it; for .emlx the nearest NAME.mbox
    folder above it, as Mail has one for each mail folder, or iOS's MessageData."""
    parent = path.rsplit("/", 1)[0] or "/"
    if path.lower().endswith(".emlx"):
        parts = parent.split("/")
        for n in range(len(parts) - 1, 0, -1):
            if parts[n].lower().endswith(".mbox"):
                return "/".join(parts[:n + 1]), "/".join(p[:-5] for p in parts[:n + 1] if p.lower().endswith(".mbox"))
            if parts[n] == "MessageData":
                return "/".join(parts[:n + 1]), "MessageData"
    return parent, parent.rsplit("/", 1)[-1] or "/"


def asked(index, folders: list | None, named: list, apart: set = frozenset()) -> tuple[dict[str, list], bool]:
    """({store: the row numbers of its messages' files}, whether there are more than are read): all there are, or with `folders`
    those under these; and the files `named`. `apart`: the folders whose files another reader has (a Maildir's)."""
    out: dict[str, list] = {}
    named, count = set(named), 0
    within = None if folders is None else tuple(f.rstrip("/").lower() + "/" for f in folders)
    if within == () and not named:
        return out, False
    for row in index.db.execute("SELECT rowid AS n, path, parent_path FROM entries WHERE kind = 'file' AND "
                                "(name LIKE '%.eml' OR name LIKE '%.emlx') ORDER BY deleted, path"):
        if row["parent_path"] in apart or within is not None and not row["path"].lower().startswith(within) and row["path"] not in named:
            continue
        count += 1
        if count > MAX_FILES:
            return out, True
        out.setdefault(_store(row["path"])[0], []).append(row["n"])
    return out, False


def _beside(session, row) -> list[str]:
    """Where the attachments of a NUMBER.partial.emlx are: beside it, or in Attachments/NUMBER beside its folder."""
    number, folder = row["name"].split(".", 1)[0], row["parent_path"]
    if not number.isdigit():
        return []
    at = f"{folder.rsplit('/', 1)[0]}/Attachments/{number}/"
    return [r["path"] for r in session.index.db.execute(
        "SELECT path FROM entries WHERE kind = 'file' AND (parent_path = ? AND name LIKE ? OR parent_path >= ? AND parent_path < ?) "
        "ORDER BY path LIMIT 11", (folder, f"{number}.%.emlxpart", at, at[:-1] + "0"))]       # "0" is the character after "/"


def _message(session, row, store: str, limit: int, bodies: bool, used: list) -> tuple[dict | None, str | None]:
    """As maildir._message: (the message's row, or None and why it is none)."""
    data, more = maildir._first(files.stream(session.volume, session.disk, row), limit, used)
    whole, lost, tail, notes = max(row["size"] or 0, len(data)), None, b"", []
    apple = row["name"].lower().endswith(".emlx")
    if apple and (counted := COUNT.match(data)):
        length, at = int(counted[1]), counted.end()
        tail, data = data[at + length:], data[at:at + length]
        if len(data) < length and not more:
            lost = f"{len(data)} bytes are here, and its first line says {length}"
        whole = length
    data = data.removeprefix(b"\xef\xbb\xbf").lstrip(b"\r\n")
    if lost is None and more and len(data) < whole and limit < mbox.MAX_MESSAGE:
        lost = f"only the first {len(data)} of its {whole} bytes are read, as so much of other messages was read before it"
    if not maildir.STARTS.match(data):
        return None, "empty" if not (row["size"] or data) else "does not begin as a message"
    if bodies and limit <= maildir.HEADERS:
        bodies = False
        notes.append(maildir.NO_BODY)
    if maildir.several(data):
        notes.append(maildir.SEVERAL + ("" if apple else maildir.READ_WHOLE))
    found = mbox.message(data, _store(row["path"])[1], row["path"][len(store.rstrip("/")) + 1:], 0, bodies, size=max(whole, len(data)) if more else len(data),
                         lost=lost, envelope=data.startswith(b"From "))
    delivered = None
    if apple:
        said, why = {}, None
        if tail.strip():
            try:
                said = plists.loads(tail.strip()) if len(tail) <= MAX_LIST else None
                why = None if isinstance(said, dict) else "is no property list of a message"
            except Exception:       # noqa: BLE001 - any fault of the list is only the list's: the message is given
                why = "cannot be read"
            said = said if isinstance(said, dict) else {}
        elif more:
            why = "is past what is read of the file"
        if why:
            notes.append(f"what Mail says of it (read, answered, deleted) is not known: the list at the file's end {why}")
        flags, when = said.get("flags"), said.get("date-received")
        if isinstance(flags, int) and flags >= 0:
            notes.append(", ".join(([] if flags & 1 else ["not read"]) + [word for bit, word in FLAGS if flags >> bit & 1] or ["read"]) +
                         f" (Mail's flags: {flags & (1 << 64) - 1:#x})")
            if flags >> 1 & 1:
                found.update(orphan=True, orphan_basis="marked deleted (Mail's flags), not yet removed")
        if isinstance(when, (int, float)) and 0 < when < MAX_SECONDS:
            delivered = int(when) * 10 ** 9
        if row["name"].lower().endswith(".partial.emlx"):
            there = [cli._printable(p) for p in _beside(session, row)]
            notes.append("partial: Mail keeps its attachments apart, " + (
                "in " + ", ".join(there[:10]) + (" and more" if len(there) > 10 else "") if there else "and none of them is on this volume"))
    changed = row["mtime"] if getattr(session.volume, "fs_type", None) not in ("fat", "exfat") else None
    found.update(delivered=delivered, modified=changed, file_deleted=bool(row["deleted"]), file_ref=None if row["ref"] is None else f"@{row['ref']}",
                 note="; ".join(filter(None, [*notes, found["note"]])) or None)
    return found, None


def read(session, store: str, numbers: list, used: list, bodies: bool = False, log=lambda _: None, wanted: set = frozenset()) -> tuple[list, list]:
    """The messages of a store (asked()), and notes. `used`: the bytes read so far in the run, of every store. `wanted`: the
    messages named by --message."""
    def rows():
        for number in numbers:
            yield session.index.db.execute("SELECT * FROM entries WHERE rowid = ?", (number,)).fetchone()

    start = used[0]

    def one(row):
        left = min(MAX_BYTES - used[0], maildir.MAX_BYTES - (used[0] - start))        # of the run, and of this store
        return _message(session, row, store, *maildir.share(row, store, wanted, bodies, left), used)
    return maildir.each(rows(), one, store, len(numbers), log)
