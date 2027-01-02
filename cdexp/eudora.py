"""Eudora's mailboxes (In.mbx, Out.mbx, ...): an mbox by its lines, but not what a mail program expects in one. Eudora takes a
"From " line for the start of a message only where a date follows, and puts a ">" before no other. It takes a message apart
as it arrives: the text is kept decoded, the attachments go to files of their own, and the headers still tell of both.
From Eudora 7.1's own source (Computer History Museum, 2016): GetTimeMT in services.cpp, pop.cpp, mime.cpp, msgutils.cpp."""

from __future__ import annotations

import email
import email.policy
import re

from . import codepages

STARTS = b"From ???@??? "
# GetTimeMT(line, TRUE): spaces, any one word, spaces, a weekday, a month; each step takes all that it can, as there
SEPARATOR = re.compile(rb"^From [ \t]*+[^ \t\r\n]*+[ \t]*+(?:Sun|Mon|Tue|Wed|Thu|Fri|Sat)[^ \t\r\n]*+[ \t]++"
                       rb"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[^\r\n]*+\r?\n", re.MULTILINE | re.IGNORECASE)
END_OF_HEADERS = re.compile(rb"(?:\r\n|\n|\r(?!\n)){2}")          # the parser ends a line at any of them
PART = re.compile(rb"^--[^\r\n]{1,200}\r?\nContent-", re.MULTILINE | re.IGNORECASE)          # what begins a part
MARKS = re.compile(rb"^</?x-(?:flowed|rich)>[ \t]*\r?(?:\n|\Z)", re.MULTILINE)          # Eudora's own, alone on a line: a sender's text stays
SAVED = re.compile(rb"^Attachment Converted: *\"?([^\"\r\n]{1,1000})", re.MULTILINE)
MAX_HEAD = 1 << 20              # bytes of headers
MAX_SAVED = 20                  # attachments named in a note


def is_eudora(data: bytes) -> bool:
    """Whether a mailbox begins as Eudora begins each message. One whose first line only looks like it is an mbox like others."""
    return data.startswith(STARTS) and SEPARATOR.match(data) is not None


def _still_encoded(how: str, body: bytes) -> bool:
    """Whether all of a text has the look of the encoding that its header names: Eudora keeps text decoded, and to decode it
    again would make other text of it."""
    if how == "quoted-printable":
        return re.search(rb"=\r?$", body, re.MULTILINE) is not None and re.search(rb"=(?![0-9A-Fa-f]{2}|[ \t]*\r?\n|[ \t\r]*\Z)", body) is None
    if how != "base64":
        return False
    lines = body.rstrip().splitlines()
    width = len(lines[0]) if lines else 0
    return width >= 60 and width % 4 == 0 and len(lines[-1]) <= width and len(lines[-1]) % 4 == 0 and \
        all(len(line) == width for line in lines[:-1]) and re.fullmatch(rb"[A-Za-z0-9+/]*+={0,2}", b"".join(lines)) is not None


def _html(body: bytes) -> bytes | None:
    """What Eudora marks as HTML, where that is all of the text but for the lines of the attachments that it saved."""
    text = body.strip()
    end = text.find(b"</x-html>")
    if not text.startswith(b"<x-html>") or end < 0 or any(line.strip() and not line.startswith(b"Attachment Converted: ") for line in text[end + 9:].splitlines()):
        return None
    return text[8:end]


def _of_bytes(charset: str) -> bool:
    """Whether text of this character set can be in a mailbox as it is, so that what is ASCII there stays so: not UTF-16, which
    Eudora turned into bytes, nor UTF-7."""
    plain = bytes(range(32, 92)) + bytes(range(93, 127)) + rb"\x41 \u0041 +AEE- ~{VP~}"
    name = codepages.codec(charset)                 # as mbox._text asks for it
    return name is not None and codepages.text(plain, name) == plain.decode("ascii")


def _asked(ask):
    try:
        return ask()
    except Exception:           # noqa: BLE001 - one parameter that cannot be read costs no other
        return None


def as_kept(raw: bytes) -> tuple[bytes, list[str], str | None]:
    """(a message with headers that tell of what is there, what to say of it, the type that its headers gave). One whose parts are
    in the mailbox as they were sent, or whose file is, is given as it is, with no type."""
    split = END_OF_HEADERS.search(raw)
    if split is None or split.start() > MAX_HEAD:
        return raw, [], None
    top, body = raw.find(b"\n") + 1, raw[split.end():]
    # by the parser that reads the message after this: another reading of the same headers could hide parts from it
    said = email.message_from_bytes(raw[top:split.start()] + b"\n", policy=email.policy.compat32)
    kind, how = said.get_content_type(), str(said.get("Content-Transfer-Encoding") or "").strip().lower()
    boundary, charset, name = _asked(said.get_boundary), _asked(said.get_content_charset), _asked(said.get_filename)
    encoded = _still_encoded(how, body)
    if encoded and said.get_content_maintype() not in ("text", "multipart", "message"):
        return raw, [], None
    # whether the parts are there is what the parser finds: a line that only begins like a boundary is text
    if kind.startswith("multipart/") and boundary and boundary in body.decode("ascii", "surrogateescape") and \
            email.message_from_bytes(raw[top:], policy=email.policy.compat32).is_multipart():
        return raw, [], None
    html = None if encoded else _html(body)
    # put before the message's own headers, of which none is taken away: the parser goes by the first of each
    first = b"Content-Type: text/" + (b"html" if html is not None else b"plain")
    if charset and re.fullmatch(r"[A-Za-z0-9_.:+-]{1,60}", charset) and _of_bytes(charset):
        first += b"; charset=" + charset.encode("ascii")
    first += b"\nContent-Transfer-Encoding: " + (how.encode("ascii") if encoded else b"8bit") + b"\nContent-Disposition: inline\n"
    line = raw[:top].decode("ascii", "replace").strip()
    notes, saved = [f"Eudora put it here at {line.split(None, 2)[-1][:60]}, by the computer's own clock, whose zone it does not give"], []
    for found in SAVED.finditer(body):
        saved.append(found[1].decode("utf-8", "replace").strip())
        if len(saved) > MAX_SAVED:
            break
    if saved:
        notes.append("its text says that Eudora saved attachments apart, as (a sender can write such a line too): " +
                     ", ".join(saved[:MAX_SAVED]) + (" and more" if len(saved) > MAX_SAVED else ""))
    if name:
        notes.append(f"its headers name a file: {str(name)[:300]}")
    if encoded:
        notes.append(f"its text has the look of {how}, and is given decoded")
    if PART.search(body):
        notes.append("its text has lines that begin a part of a message, which its headers do not account for: read it whole")
    if html is not None:
        body = html + b"\n" + body.strip()[body.strip().find(b"</x-html>") + 9:]
    return raw[:top] + first + raw[top:split.end()] + MARKS.sub(b"", body), notes, kind[:100]
