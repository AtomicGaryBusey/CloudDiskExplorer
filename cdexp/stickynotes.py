"""Sticky Notes: the notes a user wrote, live and deleted.

Windows 7, 8 and 10 before version 1607 keep them in %APPDATA%\\Microsoft\\Sticky Notes\\StickyNotes.snt, a compound
file (cfb.py): one storage per note, named by the note's ID, with streams 0 (the note as RTF), 1 and 3 (its text in
UTF-16), and at the root a Version stream and a Metafile stream that names the notes. The storage's directory entry
keeps the note's created and modified times. Forensics Wiki and SANS describe the layout; the Metafile's other fields
are not documented and not read here. The ID is the start of a version 1 UUID (the storage name is cut at 20
characters), whose time field is when Sticky Notes made the ID, by the machine's clock, in UTC: on the Data Leakage
PC 68 s before the note's storage was written.

A deleted note's storage is removed, but the Metafile can still name it, and its RTF stays in the file's free space
(sectors and mini sectors no live stream holds) until a new note is written over it; both are listed, marked.
"""

from __future__ import annotations

import datetime
import hashlib
import re

from . import cfb, codepages, mailstore

MAX_FILE = 64 << 20
MAX_STREAM = 1 << 20
MAX_CARVED = 1 << 20               # bytes of one RTF body carved from free space
MAX_NOTES = 10_000
UUID_EPOCH = datetime.datetime(1582, 10, 15, tzinfo=datetime.timezone.utc)
UNIX = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
NOTE_ID = re.compile(rb"((?:[0-9a-fA-F]\x00){8}-\x00(?:[0-9a-fA-F]\x00){4}-\x00(?:[0-9a-fA-F]\x00){4}"
                     rb"(?:[-0-9a-fA-F]\x00){0,20})")


def id_time(note_id: str) -> int | None:
    """The time field of a version 1 UUID's first three groups (ns since 1970, UTC); None for another version."""
    found = re.match(r"^([0-9a-fA-F]{8})-([0-9a-fA-F]{4})-([0-9a-fA-F]{4})", note_id or "")
    if not found or found[3][0] != "1":
        return None
    ticks = (int(found[3], 16) & 0x0FFF) << 48 | int(found[2], 16) << 32 | int(found[1], 16)
    return int((UUID_EPOCH - UNIX).total_seconds()) * 1_000_000_000 + ticks * 100


def _utf16(raw: bytes) -> str | None:
    return _lines(raw[:len(raw) & ~1].decode("utf-16-le", "replace").split("\x00", 1)[0])


def _lines(text: str | None) -> str | None:
    return (text or "").replace("\r\n", "\n").replace("\r", "\n").strip() or None


def _rtf_end(buf: bytes, start: int) -> int:
    """Where the RTF group opening at `start` closes (its balanced brace), or where it stops being readable."""
    depth, at, end = 0, start, min(len(buf), start + MAX_CARVED)
    while at < end:
        c = buf[at]
        if c == 0x5C:                      # a backslash: \{ \} \\ are text
            at += 2
            continue
        if c == 0x7B:
            depth += 1
        elif c == 0x7D:
            depth -= 1
            if depth == 0:
                return at + 1
        elif c == 0:
            break
        at += 1
    return at


def _row(source, note_id, created, modified, text, rtf, note, guess=()):
    return {"source": source, "note_id": note_id, "id_time": id_time(note_id), "created": created,
            "modified": modified, "text": text, "rtf": rtf, "note": "; ".join([*([note] if note else []), *guess]) or None, **(codepages.GUESS if guess else {})}


def read_snt(data: bytes, notes: list):
    """Each note of a StickyNotes.snt: its storage's, then any the Metafile names that have no storage, then RTF
    bodies in free space."""
    compound = cfb.Compound(data)
    top = compound.children(compound.root)
    by_name = {item.name: item for item in top}
    stored, live_rtf = [], set()
    for storage in sorted((i for i in top if i.kind == 1), key=lambda i: (i.created or 0, i.name))[:MAX_NOTES]:
        streams = {item.name: item for item in compound.children(storage) if item.kind == 2}
        text = rtf = None
        problem, guess = [], []
        try:
            text = _utf16(compound.read(streams["3"], MAX_STREAM)) if "3" in streams else None
        except ValueError as exc:
            problem.append(f"its text stream: {exc}")
        try:
            rtf = compound.read(streams["0"], MAX_STREAM) if "0" in streams else None
        except ValueError as exc:
            problem.append(f"its RTF stream: {exc}")
        if rtf:
            # the whole body, to its closing brace, as a carved copy is cut: its first 256 bytes alone dropped a
            # deleted note whose header (font and colour tables) ran that far, the same as a live note's (the
            # engineering review's D-410). An older copy that differs is shown, as it says
            live_rtf.add(hashlib.sha256(rtf[:_rtf_end(rtf, 0)]).digest())
        if text is None and rtf:
            text = _lines(mailstore.rtf_text(rtf, guess))
        stored.append(storage.name)
        yield _row("storage", storage.name, storage.created, storage.modified, text, bool(rtf), "; ".join(problem) or None, guess)
    named = []
    if "Metafile" in by_name:
        try:
            meta = compound.read(by_name["Metafile"], MAX_STREAM)
            named = [m.decode("utf-16-le") for m in NOTE_ID.findall(meta)]
        except ValueError as exc:
            notes.append(f"the Metafile could not be read: {exc}")
    for note_id in dict.fromkeys(named):
        if not any(s[:20] == note_id[:20] for s in stored):
            yield _row("Metafile", note_id, None, None, None, False,
                       "the Metafile names this note but its storage is gone: a deleted note (its text may be "
                       "among the free-space rows)")
    yield from _carve(compound, live_rtf)


def _carve(compound, live_rtf):
    """RTF bodies in sectors and mini sectors that no live stream holds."""
    sectors, minis = compound.live()
    data, size = compound.data, compound.size
    found = 0
    for buf, unit, used, base, where in (
            (compound.mini_bytes(), 64, minis, 0, "mini stream"),
            (data, size, sectors, size, "file")):
        at = buf.find(b"{\\rtf")
        while at >= 0:
            if at < base or (at - base) // unit in used:
                at = buf.find(b"{\\rtf", at + 1)
                continue
            start, end = at, max(_rtf_end(buf, at), at + 1)
            raw = buf[start:end]
            at = buf.find(b"{\\rtf", end)     # on past it: each byte brace-scanned once, however many starts it holds
            if hashlib.sha256(raw).digest() in live_rtf:
                continue
            found += 1
            if found > MAX_NOTES:
                return
            guess = []
            text = _lines(mailstore.rtf_text(raw, guess))
            yield _row("free space", None, None, None, text, True,
                       f"RTF at offset {start} of the {where}, in space no live note holds: a deleted note, or an "
                       f"older copy of one", guess)
