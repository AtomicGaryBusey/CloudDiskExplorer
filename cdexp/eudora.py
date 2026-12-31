"""Eudora's mailboxes (In.mbx, Out.mbx, ...): an mbox by its lines, but not what a mail program expects in one. Eudora takes a
"From " line for the start of a message only where a date follows, and puts a ">" before no other. It takes a message apart
as it arrives: the text is kept decoded, the attachments go to files of their own, and the headers still tell of both.
From Eudora 7.1's own source (Computer History Museum, 2016): GetTimeMT in services.cpp, pop.cpp, mime.cpp, msgutils.cpp."""

from __future__ import annotations

import re

STARTS = b"From ???@??? "
# GetTimeMT(line, TRUE): any one word, a weekday, a month
SEPARATOR = re.compile(rb"^From [ \t]{0,20}[^ \t\r\n]{0,300}[ \t]{1,20}(?:Sun|Mon|Tue|Wed|Thu|Fri|Sat)[^ \t\r\n]{0,20}[ \t]{1,20}"
                       rb"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[^\r\n]*\r?\n", re.MULTILINE | re.IGNORECASE)
END_OF_HEADERS = re.compile(rb"\r?\n\r?\n")
FIELD = re.compile(rb"^(Content-Type|Content-Transfer-Encoding)[ \t]*:((?:[^\r\n]|\r?\n[ \t])*)(?:\r?\n|\Z)", re.MULTILINE | re.IGNORECASE)
BOUNDARY = re.compile(rb"boundary[ \t]*=[ \t]*\"?([^\"\r\n;]{1,200})", re.IGNORECASE)
CHARSET = re.compile(rb"charset[ \t]*=[ \t]*\"?([A-Za-z0-9_.:+-]{1,60})", re.IGNORECASE)
MARKS = re.compile(rb"^</?x-(?:html|flowed|rich)(?:[ \t][^>\r\n]{0,300})?>[ \t]*\r?\n?", re.MULTILINE | re.IGNORECASE)
SAVED = re.compile(rb"^Attachment Converted: *\"?([^\"\r\n]{1,1000})", re.MULTILINE)
MAX_SAVED = 20                  # attachments named in a note


def _decoded(value: bytes, body: bytes) -> bool:
    """Whether the text that the header calls encoded is encoded no more."""
    how = value.strip().lower()
    if how == b"quoted-printable":
        return re.search(rb"=\r?$", body, re.MULTILINE) is None
    if how == b"base64":
        return re.fullmatch(rb"[A-Za-z0-9+/=\s]*", body[:1 << 16]) is None
    return True


def as_kept(raw: bytes) -> tuple[bytes, list[str], str | None]:
    """(a message with headers that tell of what is there, what to say of it, the type that its headers gave). One whose parts are
    in the mailbox as they were sent is given as it is, with no type."""
    split = END_OF_HEADERS.search(raw)
    if split is None:
        return raw, [], None
    head, body = raw[:split.start()] + b"\n", raw[split.end():]
    fields = {m[1].lower(): m[2] for m in reversed(list(FIELD.finditer(head)))}        # the first of each
    kind = fields.get(b"content-type", b"")
    boundary = BOUNDARY.search(kind)
    if boundary and re.search(rb"^--" + re.escape(boundary[1]), body, re.MULTILINE):
        return raw, [], None
    encoding = fields.get(b"content-transfer-encoding")
    keep = encoding is not None and not _decoded(encoding, body)
    html = re.search(rb"^<x-html", body, re.MULTILINE | re.IGNORECASE) or not boundary and kind.strip().lower().startswith(b"text/html")
    charset = CHARSET.search(kind)
    kept = FIELD.sub(b"", head) + b"Content-Type: text/" + (b"html" if html else b"plain") + (b"; charset=" + charset[1] if charset else b"") + b"\n"
    if keep:
        kept += b"Content-Transfer-Encoding: " + encoding.strip() + b"\n"
    line = raw[:raw.find(b"\n")].decode("ascii", "replace").strip()
    notes, saved = [f"Eudora put it here at {line.split(None, 2)[-1][:60]}, by the computer's own clock, whose zone it does not give"], []
    for found in SAVED.finditer(body):
        saved.append(found[1].decode("utf-8", "replace").strip())
        if len(saved) > MAX_SAVED:
            break
    if saved:
        notes.append("its text says that Eudora saved attachments apart, as (a sender can write such a line too): " +
                     ", ".join(saved[:MAX_SAVED]) + (" and more" if len(saved) > MAX_SAVED else ""))
    return kept + b"\n" + MARKS.sub(b"", body), notes, kind.split(b";")[0].decode("ascii", "replace").strip()[:100].lower() or "text/plain"
