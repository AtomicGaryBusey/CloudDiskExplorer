"""Eudora's mailboxes (In.mbx, Out.mbx, ...): an mbox by its lines, but not what a mail program expects in one. Eudora takes a
"From " line for the start of a message only where a date follows, and puts a ">" before no other. It takes a message apart
as it arrives: the text is kept decoded, the attachments go to files of their own, and the headers still tell of both.
From Eudora 7.1's own source (Computer History Museum, 2016): GetTimeMT in services.cpp, pop.cpp, mime.cpp, msgutils.cpp."""

from __future__ import annotations

import email
import email.policy
import re

STARTS = b"From ???@??? "
# GetTimeMT(line, TRUE): any one word, a weekday, a month
SEPARATOR = re.compile(rb"^From [ \t]{0,20}[^ \t\r\n]{0,300}[ \t]{1,20}(?:Sun|Mon|Tue|Wed|Thu|Fri|Sat)[^ \t\r\n]{0,20}[ \t]{1,20}"
                       rb"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[^\r\n]*\r?\n", re.MULTILINE | re.IGNORECASE)
END_OF_HEADERS = re.compile(rb"(?:\r\n|\n|\r(?!\n)){2}")          # the parser ends a line at any of them
PART = re.compile(rb"^--[^\r\n]{1,200}\r?\nContent-", re.MULTILINE | re.IGNORECASE)          # what begins a part
MARKS = re.compile(rb"^</?x-(?:html|flowed|rich)(?:[ \t][^>\r\n]{0,300})?>[ \t]*\r?\n?", re.MULTILINE | re.IGNORECASE)
SAVED = re.compile(rb"^Attachment Converted: *\"?([^\"\r\n]{1,1000})", re.MULTILINE)
MAX_HEAD = 1 << 20              # bytes of headers
MAX_SAVED = 20                  # attachments named in a note


def is_eudora(data: bytes) -> bool:
    """Whether a mailbox begins as Eudora begins each message. One whose first line only looks like it is an mbox like others."""
    return data.startswith(STARTS) and SEPARATOR.match(data) is not None


def _decoded(value: bytes, body: bytes) -> bool:
    """Whether the text that the header calls encoded is encoded no more."""
    how = value.strip().lower()
    if how == b"quoted-printable":
        return re.search(rb"=\r?$", body, re.MULTILINE) is None
    if how == b"base64":
        lines = body[:1 << 16].split()          # a short word is base64 too, by its letters: only text of its shape is
        return not lines or len(lines[0]) < 60 or re.fullmatch(rb"[A-Za-z0-9+/=]*", b"".join(lines)) is None
    return True


def _of_bytes(charset: str) -> bool:
    """Whether text of this character set can be in a mailbox as it is: not UTF-16, which Eudora turned into bytes."""
    try:
        return b"Az 09".decode(charset, "replace") == "Az 09"          # as mbox._text asks for it
    except (LookupError, ValueError):
        return False


def as_kept(raw: bytes) -> tuple[bytes, list[str], str | None]:
    """(a message with headers that tell of what is there, what to say of it, the type that its headers gave). One whose parts are
    in the mailbox as they were sent is given as it is, with no type."""
    split = END_OF_HEADERS.search(raw)
    if split is None:
        return raw, [], None
    head, body = raw[:split.start()] + b"\n", raw[split.end():]
    if len(head) > MAX_HEAD:
        return raw, [], None
    # by the parser that reads the message after this: another reading of the same headers could hide parts from it
    said = email.message_from_bytes(head[head.find(b"\n") + 1:], policy=email.policy.compat32)
    kind, boundary = said.get_content_type(), None
    try:
        boundary, charset = said.get_boundary(), said.get_content_charset()
    except Exception:           # noqa: BLE001 - a parameter that cannot be read
        charset = None
    # whether the parts are there is what the parser finds: a line that only begins like a boundary is text
    if kind.startswith("multipart/") and boundary and boundary in raw[split.end():].decode("ascii", "surrogateescape") and \
            email.message_from_bytes(raw[raw.find(b"\n") + 1:], policy=email.policy.compat32).is_multipart():
        return raw, [], None
    encoding = str(said.get("Content-Transfer-Encoding") or "").encode("ascii", "replace")[:100]
    html = re.search(rb"^<x-html", body, re.MULTILINE | re.IGNORECASE) or kind == "text/html"
    # put before the message's own headers, of which none is taken away: the parser goes by the first of each
    first = b"Content-Type: text/" + (b"html" if html else b"plain")
    if charset and re.fullmatch(r"[A-Za-z0-9_.:+-]{1,60}", charset) and _of_bytes(charset):
        first += b"; charset=" + charset.encode("ascii")
    first += b"\nContent-Transfer-Encoding: " + (b"8bit" if _decoded(encoding, body) else b" ".join(encoding.split())) + b"\n"
    top = raw.find(b"\n") + 1
    line = raw[:top].decode("ascii", "replace").strip()
    notes, saved = [f"Eudora put it here at {line.split(None, 2)[-1][:60]}, by the computer's own clock, whose zone it does not give"], []
    for found in SAVED.finditer(body):
        saved.append(found[1].decode("utf-8", "replace").strip())
        if len(saved) > MAX_SAVED:
            break
    if saved:
        notes.append("its text says that Eudora saved attachments apart, as (a sender can write such a line too): " +
                     ", ".join(saved[:MAX_SAVED]) + (" and more" if len(saved) > MAX_SAVED else ""))
    if PART.search(body):
        notes.append("its text has lines that begin a part of a message, which its headers do not account for: read it whole")
    return raw[:top] + first + raw[top:split.end()] + MARKS.sub(b"", body), notes, kind[:100]
