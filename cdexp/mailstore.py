"""Outlook mail stores (PST, OST, PAB): the messages in each folder, and the orphan items (deleted messages libpff
still finds), read with libpff (Joachim Metz, LGPL-3.0; the `libpff-python` wheels).

libpff is native code reading evidence that may be crafted, so it never runs in cdexp's own process: the file's
bytes go over a pipe to a separate Python process (`python -I -m cdexp.mailstore`), which writes one JSON line per
message back, and is ended after a time limit. A crash or a hang there costs that run, nothing else. The evidence is
never written to a file.

Per message: the folder path, subject, sender, the From, To, Cc and Date the transport headers give (received
mail), the recipients' names and addresses from the message's recipient table (sent mail has no headers), the
delivery, client submit, creation and modification times (FILETIMEs, UTC), the conversation topic, the number of
attachments with their names and sizes, and the body: which form it is kept in (plain text, HTML or RTF, the first
there), the length of its text, and the text's first characters. HTML and RTF bodies are turned into text here (tags,
styles and RTF control words dropped). The whole text is returned only when asked for (`bodies`): a mail body is
personal data, and long.
"""

from __future__ import annotations

import email.parser
import email.utils
import html
import html.parser
import json
import re
import subprocess
import sys

from . import bulkhash
from . import seeking

MAX_STORE = 2 << 30            # bytes of a mail store read into memory and passed to the worker
MAX_MESSAGES = 200_000
MAX_FOLDERS = 20_000
MAX_DEPTH = 64
MAX_ATTACHMENTS = 200          # listed per message
MAX_ATTACHMENT_HASHED = 256 << 20   # bytes of one attachment hashed at most; a larger one's sha256 is not given
# A body that speaks of an attachment (the MCP server's round r1110, carried over: a Sent copy with attachment_count 0
# whose text said documents were attached)
# (also "Here are those documents...", which names no attachment by that word: the MCP server's round r1112, a sent
# message with none, missed. A thing sent is named within a few words of "here is/are"; "here is my answer" is not.)
SENT_THINGS = r"(?:documents?|docs?|files?|pdfs?|photos?|pictures?|images?|spreadsheets?|reports?|scans?|copies|copy)"
ATTACH_WORDS = re.compile(r"\b(?:attach(?:ed|ment|ments|ing)?|enclosed|see the files?|here (?:is|are)\b[^.!?\n]{0,40}?\b"
                          + SENT_THINGS + r")\b", re.IGNORECASE)


NO_ATTACHMENT_SAID = "no attachment in this copy, though its text says"


def attachment_mentioned(note: str | None, count: int | None) -> bool | None:
    """The mail table's attachment_mentioned (the MCP server's round r1205, item 9: a Sent copy's missing attachment
    in a column, not only in the note): True when the message has no attachment and its text speaks of one, False
    when it has none and does not, None when it has some or how many is not known."""
    if count != 0:
        return None
    return bool(note) and NO_ATTACHMENT_SAID in note


def attachment_note(body: str | None, count: int, structure: str | None = None) -> str | None:
    """A note when a message has no attachment and its text speaks of one: none was attached, or the parts were taken
    out of this copy. `structure`: the message's own MIME type where it is kept as sent (mbox) and was read whole; it
    says which is likelier, as a mail program that attaches a file makes the message multipart/mixed (the MCP server's
    round r1224, a repeat). None where the store keeps no such structure."""
    if count or not body:
        return None
    found = ATTACH_WORDS.search(body)
    if not found:
        return None
    if structure is not None and structure != "multipart/mixed" and structure.startswith("multipart/"):
        # not "no room for one": a real message has two files in its multipart/alternative
        return (f"{NO_ATTACHMENT_SAID} {found.group(0)!r}: likely none was attached when it was written, as the message "
                f"is {structure[:80]}, not the multipart/mixed most mail programs make to attach a file, and nothing "
                f"here marks an attachment deleted or detached. Not certain: some programs attach files to such a "
                f"message, or another one rewrote this copy; a received or sent copy elsewhere may show it")
    if structure is not None and structure != "multipart/mixed":
        return (f"{NO_ATTACHMENT_SAID} {found.group(0)!r}: most likely none was attached when it was written, as the "
                f"message is {structure[:80]}, with no part an attachment could have been in (a mail program that "
                f"attaches a file makes it multipart/mixed, and Thunderbird leaves a marked part where it deletes or "
                f"detaches one). Not certain: another program could have rewritten this copy; a received or sent copy "
                f"elsewhere may show it")
    return (f"{NO_ATTACHMENT_SAID} {found.group(0)!r}: none was attached when it was "
            f"written, or its parts were taken out of this copy (nothing here marks an attachment deleted or "
            f"detached); a received or sent copy elsewhere may have them")


def sha256_of(read, size: int | None) -> tuple[str | None, int]:
    """(the SHA-256 of an attachment read by `read(length)` in pieces, or None when it is larger than
    MAX_ATTACHMENT_HASHED or cannot be read whole; how many of its bytes could be read)."""
    if size is None or size > MAX_ATTACHMENT_HASHED:
        return None, 0
    digest, left = bulkhash.sha256(), size
    try:
        while left > 0:
            chunk = read(min(left, 4 << 20))
            if not chunk:
                return None, size - left
            digest.update(chunk)
            left -= len(chunk)
    except Exception:
        return None, size - left
    return digest.hexdigest(), size


def _cut_store(data: bytes) -> str | None:
    """A note where a PST or OST is shorter than its own header says ([MS-PST] 2.2.2.5, ROOT's ibFileEof), or None.
    libpff opens such a file and says nothing: of a test PST cut at 40% it gave no message and no error."""
    if data[:4] != b"!BDN" or len(data) < 0xC0:
        return None
    wide = int.from_bytes(data[10:12], "little") >= 23
    whole = int.from_bytes(data[0xB8:0xC0] if wide else data[0xA8:0xAC], "little")
    if whole <= len(data):
        return None
    return (f"cut short, not the whole file: its header gives {whole} bytes, and {len(data)} are here, so messages, or "
            f"parts of those listed, may be missing")


MAX_RECIPIENTS = 200           # listed per message
PREVIEW = 300                  # characters of the body's text shown (at most; cut at a word, then "…")
MAX_BODY = 1 << 20             # characters of a body's text returned when the bodies are asked for
MAX_BODY_SOURCE = 8 << 20      # bytes of an HTML or RTF body turned into text
TIMEOUT = 600                  # seconds the worker may take
FILETIME_EPOCH = 116_444_736_000_000_000
MAX_OUTPUT_LINE = 1 << 20
MAX_OUTPUT = 512 << 20         # bytes the worker may write back in all

# MAPI properties of a recipient row
PR_DISPLAY_NAME = 0x3001
PR_EMAIL_ADDRESS = 0x3003
PR_SMTP_ADDRESS = 0x39FE
PR_INTERNET_MESSAGE_ID = 0x1035     # the Message-ID, on sent and draft mail too (they have no transport headers)
PR_RECIPIENT_TYPE = 0x0C15
PR_ADDRTYPE = 0x3002
RECIPIENT_TYPES = {1: "to", 2: "cc", 3: "bcc"}
# and of a message ([MS-OXOMSG]): who sent it, and the To and Cc lines as Outlook shows them
PR_SENDER_NAME = 0x0C1A
PR_SENDER_ADDRTYPE = 0x0C1E
PR_SENDER_EMAIL_ADDRESS = 0x0C1F
PR_SENDER_SMTP_ADDRESS = 0x5D01
PR_SENT_REPRESENTING_SMTP_ADDRESS = 0x5D02
PR_DISPLAY_TO = 0x0E04
PR_DISPLAY_CC = 0x0E03


def preview(text: str | None, limit: int = PREVIEW) -> str | None:
    """The start of a body's text on one line, cut at a word and marked "…" where it goes on (a preview cut mid-word,
    "planning a hei", left agents unsure what it said, so they did not report it: the cdexp MCP session's evals)."""
    if not text:
        return None
    line = " ".join(text[:limit * 4].split())
    if len(line) <= limit and len(text) <= limit * 4:
        return line or None
    cut = line[:limit]
    space = cut.rfind(" ")
    return (cut[:space] if space > limit // 2 else cut).rstrip(" ,;:") + "…"


class MailstoreError(Exception):
    pass


class ReaderMissing(MailstoreError):
    """libpff is not installed: the store is evidence not read, not a store that is broken."""


def _ns(filetime) -> int | None:
    if not isinstance(filetime, int) or filetime <= 0 or filetime >= 0x7FFFFFFFFFFFFFFF:
        return None
    return (filetime - FILETIME_EPOCH) * 100


def _call(obj, name, default=None):
    try:
        value = getattr(obj, name)
        return value() if callable(value) else value
    except Exception:
        return default


def _text(value, limit: int = 4096) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return str(value)[:limit]


def _recipients(message) -> list[dict]:
    found = []
    table = _call(message, "recipients")
    count = _call(table, "number_of_record_sets", 0) or 0 if table is not None else 0
    for i in range(min(count, MAX_RECIPIENTS)):
        try:
            record = table.get_record_set(i)
        except Exception:
            continue
        row = {"name": None, "address": None, "type": None}
        smtp = email = kind_of_address = None
        for j in range(min(_call(record, "number_of_entries", 0) or 0, 512)):
            try:
                entry = record.get_entry(j)
                kind = entry.entry_type
            except Exception:
                continue
            if kind == PR_DISPLAY_NAME:
                row["name"] = _text(_call(entry, "data_as_string"), 512)
            elif kind == PR_SMTP_ADDRESS:
                smtp = _text(_call(entry, "data_as_string"), 512)
            elif kind == PR_EMAIL_ADDRESS:
                email = _text(_call(entry, "data_as_string"), 512)
            elif kind == PR_ADDRTYPE:
                kind_of_address = _text(_call(entry, "data_as_string"), 32)
            elif kind == PR_RECIPIENT_TYPE:
                row["type"] = RECIPIENT_TYPES.get(_call(entry, "data_as_integer"))
        # an Exchange recipient's PR_EMAIL_ADDRESS is its Exchange DN: the SMTP address, where kept, is the address
        row["address"] = smtp or email
        if email and email != row["address"]:
            row["exchange_dn"] = email if (kind_of_address or "").upper() == "EX" or email.startswith("/") else None
        if any(row.values()):
            found.append(row)
    return found


def _properties(message, wanted: dict) -> dict:
    """{name: string} of the message's own properties in `wanted` ({property id: name})."""
    found = {}
    for i in range(min(_call(message, "number_of_record_sets", 0) or 0, 4)):
        try:
            record = message.get_record_set(i)
        except Exception:
            continue
        for j in range(min(_call(record, "number_of_entries", 0) or 0, 4096)):
            try:
                entry = record.get_entry(j)
                name = wanted.get(entry.entry_type)
            except Exception:
                continue
            if name and name not in found:
                value = _text(_call(entry, "data_as_string"), 2048)
                if value:
                    found[name] = value
    return found


SENDER_PROPERTIES = {PR_SENDER_ADDRTYPE: "sender_addrtype", PR_SENDER_EMAIL_ADDRESS: "sender_email",
                     PR_SENDER_SMTP_ADDRESS: "sender_smtp", PR_SENT_REPRESENTING_SMTP_ADDRESS: "sent_representing_smtp",
                     PR_DISPLAY_TO: "display_to", PR_DISPLAY_CC: "display_cc",
                     PR_INTERNET_MESSAGE_ID: "internet_message_id"}


def message_id(m: dict) -> str | None:
    """A message's Message-ID, as mail diff matches it: the property Outlook keeps (sent mail has no headers), else
    the transport headers'; without its angle brackets and spaces. None when it has none."""
    for value in (m.get("internet_message_id"), m.get("header_message_id")):
        if isinstance(value, str) and value.strip():
            return value.strip().strip("<>").strip()[:998] or None
    return None


def _headers(text) -> dict:
    if not text:
        return {}
    try:
        parsed = email.parser.Parser().parsestr(str(text)[:1 << 20], headersonly=True)
    except Exception:
        return {}
    out = {}
    for name in ("From", "To", "Cc", "Date", "Message-ID"):
        value = parsed.get(name)
        if value:
            out[name.lower().replace("-", "_")] = _text(" ".join(str(value).split()), 2048)
    if out.get("date"):
        try:
            when = email.utils.parsedate_to_datetime(out["date"])
            # a Date: with no offset (or -0000, "zone unknown" in RFC 5322) names no instant: astimezone would read it
            # in the examiner's own zone and write that as UTC (the engineering review's D-413); left without
            # date_utc, as mbox._date leaves it, the Date: itself kept as written
            if when.tzinfo is not None:
                out["date_utc"] = when.astimezone(__import__("datetime").timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except Exception:
            pass
    return out


class _HtmlText(html.parser.HTMLParser):
    """The text of an HTML body: no tags, no styles or scripts, a line break for each paragraph, row and break. A page may leave
    out </head> and still have a body (until 2026-12-31 such a message was given as empty), so nothing is left out for being in
    the head but what its own tags close. What an element that is never closed would hide is given last."""

    SKIP = {"style", "script", "title", "xml"}
    BREAK = {"p", "br", "div", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "table", "blockquote", "hr"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self.skipped, self.within = [], [], None

    def handle_starttag(self, tag, attrs):
        if self.within is None and tag in self.SKIP:
            self.within, self.skipped = tag, []
        elif tag in self.BREAK:
            (self.parts if self.within is None else self.skipped).append("\n")

    def handle_endtag(self, tag):
        if tag == self.within:
            self.within, self.skipped = None, []
        elif tag in self.BREAK:
            (self.parts if self.within is None else self.skipped).append("\n")

    def handle_data(self, data):
        (self.parts if self.within is None else self.skipped).append(data)

    def text(self) -> str:
        return "".join(self.parts + (["\n"] + self.skipped if self.within is not None else []))


def _lines(text: str) -> str:
    """Text with each line's spaces collapsed and runs of blank lines made one."""
    lines = [" ".join(line.replace("\xa0", " ").split()) for line in text.splitlines()]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


def html_text(raw) -> str:
    if isinstance(raw, (bytes, bytearray)):
        raw = bytes(raw[:MAX_BODY_SOURCE])
        found = re.search(rb"charset=[\"']?([A-Za-z0-9_-]{1,40})", raw[:4096])
        try:
            raw = raw.decode(found.group(1).decode() if found else "utf-8")
        except (LookupError, UnicodeDecodeError):
            raw = raw.decode("cp1252", "replace")
    parser = _HtmlText()
    try:
        parser.feed(str(raw)[:MAX_BODY_SOURCE])
        parser.close()
    except Exception:
        pass
    return _lines(parser.text())


RTF_TOKEN = re.compile(rb"\\([a-z]{1,32})(-?\d{1,10})? ?|\\'([0-9a-fA-F]{2})|\\([^a-z])|([{}])|[\r\n]+|([^\\{}\r\n]+)")
RTF_SKIP = {b"fonttbl", b"colortbl", b"stylesheet", b"info", b"pict", b"header", b"footer", b"listtable",
            b"listoverridetable", b"rsidtbl", b"generator", b"xmlnstbl", b"themedata", b"datastore", b"latentstyles"}


def rtf_text(raw) -> str:
    """The text of an RTF body (Outlook's own, decompressed): \\par and \\line as line breaks, \\'hh as Windows-1252,
    \\uN as Unicode; font, colour and style tables, pictures, and \\* destinations dropped."""
    if isinstance(raw, str):
        raw = raw.encode("cp1252", "replace")
    raw = bytes(raw[:MAX_BODY_SOURCE])
    out, stack, skip, uc, pending = [], [], False, 1, 0
    star = False
    for m in RTF_TOKEN.finditer(raw):
        word, number, hexa, symbol, brace, text = m.groups()
        if brace == b"{":
            stack.append((skip, uc))
            star = False
            continue
        if brace == b"}":
            skip, uc = stack.pop() if stack else (False, 1)
            continue
        if symbol == b"*":
            star = True
            skip = True
            continue
        if word is not None:
            if word in RTF_SKIP or star:      # \* makes the group of the control word after it one to skip
                skip = True
            star = False
            if skip:
                pass
            elif word == b"uc" and number:
                uc = max(0, min(int(number), 4))
            elif word in (b"par", b"line", b"row", b"sect", b"page"):
                out.append("\n")
            elif word == b"tab" or word == b"cell":
                out.append("\t")
            elif word == b"u" and number:
                out.append(chr(int(number) % 65536))
                pending = uc
            continue
        if skip:
            continue
        if hexa is not None:
            if pending:
                pending -= 1
            else:
                out.append(bytes.fromhex(hexa.decode()).decode("cp1252", "replace"))
        elif symbol is not None:
            if symbol in (b"\\", b"{", b"}"):
                out.append(symbol.decode())
            elif symbol == b"~":
                out.append(" ")
        elif text is not None:
            chunk = text.decode("cp1252", "replace")
            if pending:
                chunk, pending = chunk[pending:], max(0, pending - len(chunk))
            out.append(chunk)
    return _lines("".join(out))


def _body_unread(message) -> bool:
    """Whether libpff fails to read a form of the body: an error, where a form the message lacks is None."""
    for name in ("plain_text_body", "html_body", "rtf_body"):
        try:
            getattr(message, name, None)
        except Exception:
            return True
    return False


def body_of(message) -> tuple[str | None, str]:
    """(the form the body is kept in: plain, html or rtf; its text), from the first form the message has."""
    plain = _call(message, "plain_text_body")
    if plain:
        text = plain.decode("utf-8", "replace") if isinstance(plain, (bytes, bytearray)) else str(plain)
        return "plain", _lines(text[:MAX_BODY_SOURCE])
    source = _call(message, "html_body")
    if source:
        return "html", html_text(source)
    source = _call(message, "rtf_body")
    if source:
        return "rtf", rtf_text(source)
    return None, ""


def _message(message, folder: str, orphan: bool = False, bodies: bool = False) -> dict:
    attachments = []
    recorded = _call(message, "number_of_attachments", 0) or 0
    unread = 0              # attachments the message records that could not be opened
    not_whole = []          # what of the message could not be read whole: the row's cut_short
    for i in range(min(recorded, MAX_ATTACHMENTS)):
        try:
            item = message.get_attachment(i)
        except Exception:
            unread += 1
            continue
        size = _call(item, "size")
        if size is None:
            size = _call(item, "get_size")

        def read(length, item=item):
            return item.read_buffer(length)
        name = _text(_call(item, "name") or _call(item, "get_name"), 512)
        try:
            item.seek_offset(0)
            digest, got = sha256_of(read, size) if size else (None, 0)    # none for an empty one (an embedded message,
        except Exception:                                                 # a link): the hash of nothing is no file's
            digest, got = None, 0
        partial = {}
        if size and digest is None and size <= MAX_ATTACHMENT_HASHED:
            partial = {"cut": "cut short"}
            if len(not_whole) < 10:
                not_whole.append(f"{str(name or 'an attachment')[:200]}: cut short, not the whole file: only {got} of its "
                                 f"{size} bytes could be read, so it is not hashed")
        attachments.append({"name": name, "size": size, "sha256": digest, **partial})
    form, body = body_of(message)
    if form is None and _body_unread(message):
        not_whole.insert(0, "the message: cut short: its body could not be read")
    props = _properties(message, SENDER_PROPERTIES)
    smtp = props.get("sender_smtp") or props.get("sent_representing_smtp")
    email = props.get("sender_email")
    return {"folder": folder, "orphan": orphan, "identifier": _call(message, "identifier"),
            "subject": _text(_call(message, "subject"), 2048), "sender": _text(_call(message, "sender_name"), 512),
            "sender_address": smtp or email,
            "sender_exchange_dn": email if email and email != smtp and (
                (props.get("sender_addrtype") or "").upper() == "EX" or email.startswith("/")) else None,
            "display_to": props.get("display_to"), "display_cc": props.get("display_cc"),
            "internet_message_id": props.get("internet_message_id"),
            **{f"header_{k}": v for k, v in _headers(_call(message, "transport_headers")).items()},
            "recipients": _recipients(message),
            "delivered": _ns(_call(message, "get_delivery_time_as_integer")),
            "submitted": _ns(_call(message, "get_client_submit_time_as_integer")),
            "created": _ns(_call(message, "get_creation_time_as_integer")),
            "modified": _ns(_call(message, "get_modification_time_as_integer")),
            "conversation_topic": _text(_call(message, "conversation_topic"), 2048),
            "attachments": attachments, "body_format": form, "body_length": len(body),
            "body_preview": preview(body),
            "body": body[:MAX_BODY] if bodies else None, "cut_short": "; ".join(not_whole) or None,
            # attachments recorded and not opened are said, never "no attachment" (the adversarial review of
            # 2026-11-12: the note claimed none was there)
            "note": (f"{unread} of the {recorded} attachment(s) the message records could not be opened: not listed, "
                     f"and not hashed") if unread else
                    (f"{recorded} attachments recorded: the first {MAX_ATTACHMENTS} are listed"
                     if recorded > MAX_ATTACHMENTS else attachment_note(body, len(attachments)))}


def _walk(store, emit, bodies: bool = False) -> None:
    """Every message of every folder (bounded), then the orphan items."""
    counts = {"messages": 0, "folders": 0}
    stack = [(_call(store, "get_root_folder"), "", 0)]
    folders: dict = {}
    while stack:
        folder, path, depth = stack.pop()
        if folder is None or counts["folders"] >= MAX_FOLDERS:
            continue
        counts["folders"] += 1
        identifier = _call(folder, "identifier")
        if isinstance(identifier, int):
            folders[identifier & 0xFFFFFFFF] = path or "/"
        for i in range(_call(folder, "number_of_sub_messages", 0) or 0):
            if counts["messages"] >= MAX_MESSAGES:
                emit({"note": f"more than {MAX_MESSAGES} messages: the rest are not listed"})
                return
            try:
                emit(_message(folder.get_sub_message(i), path or "/", bodies=bodies))
                counts["messages"] += 1
            except Exception as exc:
                emit({"note": f"{path or '/'}: message {i} not read ({type(exc).__name__})"})
        if depth < MAX_DEPTH:
            subs = []
            for j in range(_call(folder, "number_of_sub_folders", 0) or 0):
                try:
                    sub = folder.get_sub_folder(j)
                except Exception:
                    continue
                subs.append((sub, f"{path}/{_text(_call(sub, 'name'), 512) or '(unnamed)'}", depth + 1))
            stack.extend(reversed(subs))
    emit({"folders": {str(k): v for k, v in folders.items()}})   # node IDs: a recovered message's folder by its parent
    orphans = _call(store, "number_of_orphan_items", 0) or 0
    for i in range(min(orphans, MAX_MESSAGES)):
        try:
            item = store.get_orphan_item(i)
        except Exception:
            continue
        if _call(item, "subject") is None and _call(item, "sender_name") is None:
            continue           # not a message (a recipient table, an attachment, ...)
        try:
            emit({**_message(item, "(orphan item)", orphan=True, bodies=bodies),
                  "orphan_basis": "an orphan item: no folder lists it"})
        except Exception:
            continue


def worker() -> int:
    """The worker process: a mail store's bytes on stdin, JSON lines on stdout."""
    import io

    import pypff

    data = seeking.read_at_most(sys.stdin.buffer, MAX_STORE + 1)
    out = sys.stdout

    def emit(row):
        out.write(json.dumps(row, default=str) + "\n")
    store = pypff.file()
    try:
        store.open_file_object(io.BytesIO(data))
    except Exception as exc:
        emit({"error": f"not a PST/OST/PAB file libpff can open: {type(exc).__name__}: {exc}"[:500]})
        return 0
    emit({"store": {"content_type": _text(_call(store, "content_type")),
                    "encryption": _text(_call(store, "encryption_type")), "size": _call(store, "size")}})
    _walk(store, emit, bodies="--bodies" in sys.argv[1:])
    out.flush()
    return 0


def read(data: bytes, timeout: int = TIMEOUT, bodies: bool = False) -> tuple[dict, list[dict], list[str]]:
    """(the store's description, its messages, notes) from a mail store's bytes, parsed by the worker process."""
    if len(data) > MAX_STORE:
        raise MailstoreError(f"{len(data)} bytes: larger than the {MAX_STORE} read")
    try:
        import pypff  # noqa: F401  (installed? the worker would fail less clearly)
    except ImportError:
        raise ReaderMissing('libpff-python is not installed (pip install -e ".[mail]" in the checkout)') from None
    import threading

    process = subprocess.Popen([sys.executable, "-I", "-m", "cdexp.mailstore"] + (["--bodies"] if bodies else []),
                               stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    timer = threading.Timer(timeout, process.kill)
    timer.start()

    def feed():
        try:
            process.stdin.write(data)
            process.stdin.close()
        except OSError:
            pass                      # the worker ended (or was stopped) before reading it all
    writer = threading.Thread(target=feed, daemon=True)
    writer.start()
    lines, total, overflow = [], 0, False
    for line in process.stdout:
        total += len(line)
        if total > MAX_OUTPUT:
            overflow = True
            process.kill()
            break
        lines.append(line)
    process.stdout.close()
    returncode = process.wait()
    timed_out = not timer.is_alive() and returncode != 0 and not overflow
    timer.cancel()
    writer.join(5)
    if timed_out and not lines:
        raise MailstoreError(f"libpff took more than {timeout} s on this file: stopped")
    store, messages = {}, []
    notes = list(filter(None, [_cut_store(data)]))
    if overflow:
        notes.append(f"libpff's output passed {MAX_OUTPUT >> 20} MiB: the rest of the file was not read")
    elif timed_out:
        notes.append(f"libpff took more than {timeout} s: stopped after what it had listed")
    for line in lines:
        if len(line) > MAX_OUTPUT_LINE:
            notes.append("a message's description was too long and is left out")
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if "store" in row:
            store = row["store"]
        elif "folders" in row:
            store["folders"] = {int(k): v for k, v in row["folders"].items() if str(k).isdigit()}
        elif "error" in row:
            raise MailstoreError("; ".join(filter(None, [row["error"], _cut_store(data)])))
        elif set(row) == {"note"}:
            # a note of the worker's own: a row holding a note and nothing else. A message's row has a "note" too
            # (null, or why its attachments are not all there): taken for a note, every message libpff read was
            # dropped (f7d61f42, 2026-11-11, to 2026-12-13, found on a real PST)
            notes.append(str(row["note"]))
        else:
            messages.append(row)
    resolve_exchange(messages, notes)
    if returncode != 0 and not (overflow or timed_out):
        notes.append(f"libpff's process ended with code {returncode} after {len(messages)} message(s): the "
                     f"rest of the file was not read")
    return store, messages, notes


def resolve_exchange(messages: list[dict], notes: list[str]) -> None:
    """Put SMTP addresses in place of Exchange DNs where the same store pairs that DN with one: Outlook keeps a sent
    message's sender only as its Exchange DN, and other messages' recipient rows (or senders) give both."""
    known: dict = {}
    for m in messages:
        pairs = [(r.get("exchange_dn"), r.get("address")) for r in m.get("recipients") or []]
        pairs.append((m.get("sender_exchange_dn"), m.get("sender_address")))
        for dn, address in pairs:
            if dn and address and address != dn and "@" in address:
                known.setdefault(dn.lower(), set()).add(address)
    resolved = 0
    for m in messages:
        dn = m.get("sender_exchange_dn")
        if dn and m.get("sender_address") == dn:
            address = known.get(dn.lower())
            if address and len(address) == 1:
                m["sender_address"] = next(iter(address))
                m["sender_resolved"] = True
                resolved += 1
        for r in m.get("recipients") or []:
            dn = r.get("exchange_dn")
            if dn and r.get("address") == dn:
                address = known.get(dn.lower())
                if address and len(address) == 1:
                    r["address"] = next(iter(address))
                    resolved += 1
    if resolved:
        notes.append(f"{resolved} Exchange address(es) (an Exchange DN, which is all Outlook keeps for a sent "
                     f"message's sender) put as the SMTP address the same store pairs with that DN elsewhere")


if __name__ == "__main__":
    sys.exit(worker())
