"""Mailbox files (mbox): Thunderbird's and Netscape's mail folders, and any other file of messages each starting with a
"From " line. Thunderbird keeps each folder as one such file (Profiles/*/Mail/ACCOUNT/Inbox) beside its index
(Inbox.msf); a message deleted there is only marked (X-Mozilla-Status 0x0008) and stays in the file until the folder
is compacted, so it is listed, marked deleted.

Messages are parsed by Python's email package (pure Python: no separate process is needed) into the same fields as
mailstore.py gives for Outlook: headers, recipients, attachments' names and sizes, and the body as text (plain, or
HTML turned into text), with its whole text only when asked for.
"""

from __future__ import annotations

import email
import email.policy
import email.utils
import re

from . import mailstore

MAX_MBOX = 2 << 30              # bytes of an mbox read
MAX_MESSAGES = 200_000
MAX_MESSAGE = 64 << 20          # bytes of one message parsed (the rest of a larger one is not)
MAX_PARTS = 1_000
MOZILLA_DELETED = 0x0008        # X-Mozilla-Status: MSG_FLAG_EXPUNGED, deleted but not yet compacted away
FROM_LINE = re.compile(rb"^From [^\r\n]*\r?\n", re.MULTILINE)


def is_mbox(data: bytes) -> bool:
    return data.startswith(b"From ")


def bounds(data: bytes) -> list[tuple[int, int]]:
    """(start, end) of each message: from one "From " line at a line's start to the next. A body line that starts
    with "From " is written ">From " by mail programs, so it does not split a message."""
    starts = []
    for found in FROM_LINE.finditer(data, 0, MAX_MBOX):
        starts.append(found.start())
        if len(starts) > MAX_MESSAGES:
            break
    return list(zip(starts, starts[1:] + [len(data)]))[:MAX_MESSAGES]


def _addresses(value) -> list[dict]:
    try:
        pairs = email.utils.getaddresses([str(value)])
    except Exception:
        return []
    return [{"name": name or None, "address": address or None} for name, address in pairs if name or address]


def _date(value) -> tuple[str | None, int | None]:
    if not value:
        return None, None
    try:
        when = email.utils.parsedate_to_datetime(str(value))
    except Exception:
        return None, None
    if when.tzinfo is None:
        return None, None
    seconds = when.timestamp()
    return when.astimezone(__import__("datetime").timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), int(seconds * 1e9)


def _text(part) -> str:
    try:
        payload = part.get_payload(decode=True) or b""
    except Exception:
        return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, "replace")
    except LookupError:
        return payload.decode("cp1252", "replace")


def message(raw: bytes, folder: str, number: int, offset: int, bodies: bool = False) -> dict:
    """One message's row, as mailstore.py makes them for Outlook."""
    head, _, rest = raw.partition(b"\n")          # the "From " line: the envelope sender and the time it arrived
    msg = email.message_from_bytes(rest[:MAX_MESSAGE], policy=email.policy.compat32)
    headers = {name: " ".join(str(msg.get(name) or "").split()) or None for name in ("From", "To", "Cc", "Date",
                                                                                        "Message-ID", "Subject")}
    date_utc, date_ns = _date(msg.get("Date"))
    plain = html = None
    attachments = []
    for count, part in enumerate(msg.walk()):
        if count >= MAX_PARTS:
            break
        if part.is_multipart():
            continue
        name = part.get_filename()
        if name or (part.get("Content-Disposition") or "").lower().startswith("attachment"):
            try:
                size = len(part.get_payload(decode=True) or b"")
            except Exception:
                size = None
            attachments.append({"name": name, "size": size})
        elif part.get_content_type() == "text/plain" and plain is None:
            plain = _text(part)
        elif part.get_content_type() == "text/html" and html is None:
            html = _text(part)
    form, body = ("plain", mailstore._lines(plain)) if plain else ("html", mailstore.html_text(html)) if html else \
        (None, "")
    status = msg.get("X-Mozilla-Status")
    try:
        flags = int(str(status).strip(), 16) if status else 0
    except ValueError:
        flags = 0
    sender = _addresses(headers["From"])
    recipients = [dict(r, type=kind) for kind in ("To", "Cc") for r in _addresses(msg.get(kind) or "")]
    notes = []
    if flags & MOZILLA_DELETED:
        notes.append("deleted (X-Mozilla-Status 0x0008): still in the file, as the folder was not compacted since")
    if len(rest) > MAX_MESSAGE:
        notes.append(f"{len(rest)} bytes: only the first {MAX_MESSAGE} parsed")
    return {"folder": folder, "orphan": bool(flags & MOZILLA_DELETED), "identifier": number,
            "subject": headers["Subject"], "sender": (sender[0]["name"] or sender[0]["address"]) if sender else None,
            "header_from": headers["From"], "header_to": headers["To"], "header_cc": headers["Cc"],
            "header_date": headers["Date"], "header_date_utc": date_utc, "header_message_id": headers["Message-ID"],
            "recipients": [{"name": r["name"], "address": r["address"], "type": r["type"].lower()}
                           for r in recipients],
            "delivered": None, "submitted": date_ns, "created": None, "modified": None,
            "conversation_topic": None, "attachments": attachments, "body_format": form, "body_length": len(body),
            "body_preview": " ".join(body[:mailstore.PREVIEW * 4].split())[:mailstore.PREVIEW] or None,
            "body": body[:mailstore.MAX_BODY] if bodies else None,
            "offset": offset, "envelope": head.decode("utf-8", "replace").strip()[5:][:200] or None,
            "note": "; ".join(notes) or None}


def read(data: bytes, folder: str, bodies: bool = False) -> tuple[list[dict], list[str]]:
    """The messages of an mbox file, and notes. A message that cannot be parsed becomes a note."""
    notes = []
    if len(data) > MAX_MBOX:
        notes.append(f"{len(data)} bytes: only the first {MAX_MBOX} read")
        data = data[:MAX_MBOX]
    spans = bounds(data)
    if len(spans) >= MAX_MESSAGES:
        notes.append(f"more than {MAX_MESSAGES} messages: the rest are not listed")
    out = []
    for number, (offset, end) in enumerate(spans, 1):
        try:
            out.append(message(data[offset:end], folder, number, offset, bodies))
        except Exception as exc:
            notes.append(f"message {number} at byte {offset}: not parsed ({type(exc).__name__})")
    return out, notes
