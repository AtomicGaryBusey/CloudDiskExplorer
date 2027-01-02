"""Mailbox files (mbox): Thunderbird's and Netscape's mail folders, and any other file of messages each starting with a
"From " line. Thunderbird keeps each folder as one such file (Profiles/*/Mail/ACCOUNT/Inbox) beside its index
(Inbox.msf); a message deleted there is only marked (X-Mozilla-Status 0x0008) and stays in the file until the folder
is compacted, so it is listed, marked deleted.

Messages are parsed by Python's email package (pure Python: no separate process is needed) into the same fields as
mailstore.py gives for Outlook: headers, recipients, attachments' names and sizes, and the body as text (plain, or
HTML turned into text), with its whole text only when asked for.
"""

from __future__ import annotations

import binascii
import itertools
import email
import email.policy
import email.utils
import datetime
import re

from . import codepages, eudora, mailstore

MAX_MBOX = 2 << 30              # bytes of an mbox read
MAX_MESSAGES = 200_000
MAX_MESSAGE = 64 << 20          # bytes of one message parsed (the rest of a larger one is not)
BASE64_TEXT = re.compile(r"[A-Za-z0-9+/]*={0,2}")
MAX_TYPES = 50                 # parts named in mime_parts, each by at most MAX_TYPE characters
MAX_TYPE = 100
MAX_PARTS = 1_000
MAX_HEADER = 4096               # characters of a header kept (and parsed for addresses)
MAX_ENVELOPE = 1024             # bytes of the "From " line looked at
MOZILLA_DELETED = 0x0008        # X-Mozilla-Status: MSG_FLAG_EXPUNGED, deleted but not yet compacted away
FROM_LINE = re.compile(rb"^From [^\r\n]*\r?\n", re.MULTILINE)


def is_mbox(data: bytes) -> bool:
    return data.startswith(b"From ")


def bounds(data: bytes) -> list[tuple[int, int]]:
    """(start, end) of each message: from one "From " line at a line's start to the next. A body line that starts
    with "From " is written ">From " by mail programs, so it does not split a message."""
    starts = []
    for found in (eudora.SEPARATOR if eudora.is_eudora(data) else FROM_LINE).finditer(data, 0, MAX_MBOX):
        starts.append(found.start())
        if len(starts) > MAX_MESSAGES:
            break
    return list(zip(starts, starts[1:] + [len(data)]))[:MAX_MESSAGES]


ONE_ADDRESS = re.compile(r"([^<>,\"]*)<([^<>,\"\s]+@[^<>,\"\s]+)>\s*")


def _addresses(value) -> list[dict]:
    if value is None:                   # no such header: no one (str(None) was parsed as an address "None")
        return []
    try:
        pairs = email.utils.getaddresses([str(value)])
    except Exception:
        return []
    if not any(name or address for name, address in pairs) and (one := ONE_ADDRESS.fullmatch(str(value))):
        pairs = [(one[1].strip(), one[2])]          # Python takes none where the name is an address with no quotes, which many programs write
    return [{"name": codepages.words(name) or None, "address": address or None} for name, address in pairs if name or address]


QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
IN_TEXT = re.compile(r"""(?<![^\s<>,;:"()\[\]])[^\s<>,;:"()\[\]@]+@[^\s<>,;:"()\[\]]+""")          # each tried once: from where a word begins


def _bare(address: str) -> str:
    """An address without the single quotes that some programs put around it. No domain ends in one, and a name can begin with one."""
    return address[1:-1] if address.startswith("'") and address.endswith("'") else address.rstrip("'")


def _sender_address(pairs: list[dict], stored: str | None) -> str:
    """The address of a message's sender from its From header as it is stored: the first that is parsed; where none is, the last one between < and >,
    or the only one there is; else "", so that nobody looks for one in the decoded text, where a name can have one. A word with two @ is no address,
    and no part of it is taken for one."""
    if pairs and IN_TEXT.fullmatch(pairs[0]["address"] or ""):
        found = [pairs[0]["address"]]
    else:
        text = QUOTED.sub(" ", stored or "")
        found = re.findall(r"<\s*([^<>\s]+@[^<>\s]+)\s*>", text)[-1:] or list({_bare(a) for a in IN_TEXT.findall(codepages.WORD.sub(" ", text))})
    return _bare(found[0]) if len(found) == 1 and found[0].count("@") == 1 else ""


def _date(value) -> tuple[str | None, int | None]:
    if not value:
        return None, None
    try:
        when = email.utils.parsedate_to_datetime(str(value))
        if when.tzinfo is None:
            return None, None
        return when.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), int(when.timestamp() * 1e9)
    except Exception:           # noqa: BLE001 - no date, or one that is outside the calendar as UTC (the last hours of year 9999)
        return None, None


BASE64_LINE = re.compile(r"[A-Za-z0-9+/]+={0,2}")


def _unbased(stored: str, charset: str) -> bytes:
    """The text of a part that its header calls base64, with nothing of it lost: what decodes to text, or has the look that
    encoders give it, is decoded, and lines that are no base64 (a mailing list's, below it) stay. All other stays as it is stored:
    words decode to noise."""
    lines = stored.splitlines()
    end = next((at for at, line in enumerate(lines) if line.strip() and BASE64_LINE.fullmatch(line.strip()) is None), len(lines))
    end = next((at + 1 for at, line in enumerate(lines[:end]) if "=" in line), end)          # nothing after the padding is decoded
    coded = [line.strip() for line in lines[:end] if line.strip()]
    whole, kept = "".join(coded), stored.encode("utf-8", "surrogateescape")
    if not whole or len(whole.rstrip("=")) % 4 == 1:
        return kept
    text = binascii.a2b_base64(whole + "=" * (-len(whole) % 4))
    width = len(coded[0])
    if width < 60 or len(coded[-1]) > width or any(len(line) != width for line in coded[:-1]):
        try:
            if not all(c.isprintable() or c.isspace() for c in text.decode(charset)):
                return kept
        except (LookupError, ValueError):
            return kept
    rest = "\n".join(lines[end:])
    return text + (b"\n" + rest.encode("utf-8", "surrogateescape") if rest.strip() else b"")


def _stored(part) -> str | None:
    """A part's text as it is stored, a byte outside ASCII as a surrogate; None where it has parts. Not by get_payload(), which
    decodes such bytes by the character set that the part names, and raises where that is none."""
    stored = getattr(part, "_payload", None)
    return stored if isinstance(stored, str) else None


def _raw(part, name: str) -> str | None:
    """A header as it is stored, a byte outside ASCII as half of a surrogate pair: get() gives U+FFFD for each such byte."""
    return next((str(value) for key, value in part.raw_items() if key.lower() == name.lower()), None)


def _charset(part) -> str | None:
    try:
        return part.get_content_charset()
    except Exception:           # noqa: BLE001 - one that is none, in RFC 2231's form
        return None


def _header(part, name: str, charset: str | None, decoded: bool = True, guess: list | None = None) -> str | None:
    """A header's text. Not `decoded`: its encoded words stay, as what is in them is no part of how an address is written. `guess` gets a text whose
    character set is one (codepages.unescaped)."""
    value = _raw(part, name)
    if value is None:
        return None
    value = " ".join(codepages.unescaped(value[:MAX_HEADER], charset, guess).split())
    return " ".join(codepages.words(value).split()) if decoded else value


def _text(part, said: list | None = None) -> str:
    """`said` gets what there is to say of its character set."""
    try:
        named = _charset(part)
        charset = codepages.codec(named) or "utf-8"
        how, stored = str(part.get("Content-Transfer-Encoding") or "").strip().lower(), _stored(part)
        if stored is not None and how == "base64":
            payload = _unbased(stored, charset)
        else:
            payload = part.get_payload(decode=True) or b""
            if stored is not None and "uue" in how and payload != stored.encode("utf-8", "surrogateescape"):
                payload += b"\n" + stored.encode("utf-8", "surrogateescape")          # what the decoder leaves out is in it
    except Exception:
        return ""
    text, note = codepages.body(payload, named, part.get_content_type() == "text/html")
    if note and said is not None and note not in said:
        said.append(note)
    return text


def _parts(msg):
    """The message's parts in order, as walk() gives them, but a forwarded message (message/rfc822) is one part, an
    attachment, never entered: its own text is not this message's body (the engineering review's D-414: under
    compat32 it is multipart, so it was skipped as an attachment and its text became the body)."""
    yield msg
    if msg.get_content_type() == "message/rfc822" or not msg.is_multipart():
        return
    for sub in msg.get_payload():
        if hasattr(sub, "get_content_type"):
            yield from _parts(sub)


# what writers put before the first part for programs older than MIME
USUAL_OUTSIDE = re.compile(r"(?:This is (?:a|an) (?:cryptographically signed |OpenPGP/MIME signed |S/MIME signed |multi-?part |MIME-encapsulated )?message"
                           r"(?: in MIME format| \(RFC 4880(?: and 3156)?\))?\.?)?", re.IGNORECASE)
OUTSIDE = "[text outside the message's parts, which mail programs do not show]"


def _attached(part) -> bool:
    """Whether a part is given as a file: one that names it or says so, and one that is no text, with a name or without."""
    return bool(_name(part)) or str(part.get("Content-Disposition") or "").strip().lower().startswith("attachment") or \
        not part.is_multipart() and part.get_content_maintype() not in ("text", "multipart")


def _name(part, guess: list | None = None) -> str | None:
    """`guess` gets a name whose character set is one."""
    try:
        plain, stored, guesses = email.message.Message(), email.message.Message(), []       # with its bytes outside ASCII as the letters they are, and as Latin-1
        for header in ("Content-Disposition", "Content-Type"):
            if value := _raw(part, header):
                value = re.sub(r"\r?\n(?=[ \t])", "", value)             # a long header goes on in the next line
                plain[header] = codepages.unescaped(value, None, guesses)
                stored[header] = re.sub("[\udc80-\udcff]", lambda byte: chr(ord(byte[0]) - 0xDC00), value)
        value = plain.get_param("filename", None, "content-disposition")
        bare = stored.get_param("filename", None, "content-disposition")
        if value is None:
            value, bare = plain.get_param("name", None, "content-type"), stored.get_param("name", None, "content-type")
        if isinstance(value, tuple):                # RFC 2231: (character set, language, text), its bytes as Latin-1
            value = bare if isinstance(bare, tuple) else value
            name, guessed = codepages.body(value[2].encode("latin-1"), value[0]) if max(value[2], default="") <= "\xff" else (value[2], None)
        elif value is None:
            return None
        else:
            name, guessed = codepages.words(email.utils.unquote(value)[:MAX_HEADER]), guesses and not value.isascii()
        if guessed and guess is not None:
            guess.append(name)
        return name.strip()
    except Exception:           # noqa: BLE001 - one in no form that there is
        return "(a name that cannot be read)"


WORD = re.compile(r"\w{2,}|\d")
MAX_WORDS = 10                  # of another form of the text, named in a note


def _texts(msg, said: list | None = None) -> tuple[list[tuple[str, str]], list[str], list[tuple[str, str]]]:
    """([("plain" or "html", text)] of the message's parts in order, [text that is outside its parts], [the other forms of a text
    that is given in one]). Of the forms of one text
    (multipart/alternative) one is given, the plain one if there is one; every other text part is. Until 2026-12-31 only
    the first of a message was, and nothing said that there were more."""
    outside, others, left = [], [], [MAX_PARTS]

    def walk(node):
        left[0] -= 1
        kind = node.get_content_type()
        if left[0] < 0 or kind == "message/rfc822":
            return []
        if node.is_multipart():
            if node.get_content_maintype() == "multipart":
                outside.extend(text for text in (node.preamble, node.epilogue) if text)
            found = [walk(sub) for sub in node.get_payload() if hasattr(sub, "get_content_type")]
            if node.get_content_maintype() == "message":        # a report's fields are the headers of what is in it
                found = [[("plain", "\n".join(f"{name}: {codepages.words(codepages.unescaped(str(value)[:MAX_HEADER]))}" for name, value in sub.raw_items()))] + texts
                         for sub, texts in zip(node.get_payload(), found)]
            if kind != "multipart/alternative":
                return [text for texts in found for text in texts]
            filled = [texts for texts in found if any(text.strip() for _, text in texts)]
            chosen = next((texts for texts in filled if any(form == "plain" and text.strip() for form, text in texts)), filled[0] if filled else [])
            others.extend(form for texts in filled if texts is not chosen for form in texts)
            return chosen
        if node.get_content_maintype() == "multipart":          # its parts are not found: all of it is outside them
            outside.append(_text(node, said))
            return []
        if node.get_content_maintype() != "text" or _attached(node) and kind != "text/x-moz-deleted":
            return []
        return [("html" if kind == "text/html" else "plain", _text(node, said))]

    texts = walk(msg)
    told = [str(text).encode("utf-8", "surrogateescape").decode("utf-8", "replace").strip() for text in outside]
    return texts, [text for text in told if not USUAL_OUTSIDE.fullmatch(" ".join(text.split()))], others


def mime_parts(msg, cut_short: bool) -> str:
    """The types of a message's parts in order, containers before what they hold: "multipart/mixed; text/plain;
    application/pdf". An attachment sent leaves its part here, and one Thunderbird deleted its text/x-moz-deleted."""
    kinds = [part.get_content_type()[:MAX_TYPE] for part in itertools.islice(_parts(msg), MAX_TYPES + 1)]
    more = "; ..." if len(kinds) > MAX_TYPES else ""
    return "; ".join(kinds[:MAX_TYPES]) + more + (" (as far as parsed)" if cut_short else "")


CUT = "cut short, not the whole file"


def _cut_at(msg):
    """(whether the message ends before its closing boundary, the part it ends in, or None between two parts), from what
    Python's parser noted: followed down the last parts only, as a part another one follows was not cut there."""
    node, cut = msg, False
    while True:
        defects = {type(d).__name__ for d in node.defects}
        if "StartBoundaryNotFoundDefect" in defects:            # it ends before its first part
            return True, None
        if node.get_content_type() == "message/rfc822" or not node.is_multipart():
            return cut, node if cut else None
        if "CloseBoundaryNotFoundDefect" not in defects or not node.get_payload():
            return cut, None
        node, cut = node.get_payload()[-1], True


UUENCODED = re.compile(r"^begin [0-7]{3} \S", re.MULTILINE)


def message(raw: bytes, folder: str, number: int, offset: int, bodies: bool = False, size: int | None = None,
            lost: str | None = None, everywhere: bool = False, envelope: bool = True, kept: tuple | None = None) -> dict:
    """One message's row, as mailstore.py makes them for Outlook. `raw` may be cut short (`size` is its whole
    length): at most the "From " line and MAX_MESSAGE bytes after it are given. `lost`: why the store no longer has all
    of the message, in words (dbx.py), which are missing at its end, or `everywhere` in it.
    `envelope`: whether it begins with that line (a message in a file of its own does not). `kept`: of a message that
    Eudora took apart, (what to say of it, the type that its headers gave)."""
    cut = raw.find(b"\n", 0, MAX_ENVELOPE)       # the "From " line: the envelope sender and the time it arrived
    head, rest = (b"", raw) if not envelope else (raw[:cut], raw[cut + 1:]) if cut >= 0 else (raw[:MAX_ENVELOPE], raw[MAX_ENVELOPE:])
    parsed = (len(head) + 1 if envelope else 0) + MAX_MESSAGE         # how far into it
    msg = email.message_from_bytes(rest[:MAX_MESSAGE], policy=email.policy.compat32)
    charset = next((named for part in itertools.islice(_parts(msg), MAX_PARTS) if (named := _charset(part))), None)
    guesses: list[str] = []         # texts of headers, and names of attachments, in no character set that is named
    headers = {name: _header(msg, name, charset, guess=guesses) or None
               for name in ("From", "To", "Cc", "Date", "Message-ID", "Subject")}
    date_utc, date_ns = _date(msg.get("Date"))
    attachments, of_files = [], 0
    altered = []            # Thunderbird's marks of an attachment deleted or detached from this copy
    # A message longer than MAX_MESSAGE is parsed to there: an attachment in it may be cut, and one with damaged
    # encoding decodes to other bytes than were sent. Neither gets a hash, which would match nothing and look like
    # the file's (the adversarial review of 2026-11-12)
    cut_short = (size if size is not None else len(raw)) > parsed
    unhashed = []
    ends_early, last = _cut_at(msg)
    if lost and not everywhere and not msg.is_multipart():
        last = msg
    unclosed = "the message ends inside it, with no closing boundary (or its writer left that out)"
    not_whole = []          # what of the message is not all here, and why: the row's cut_short
    for count, part in enumerate(_parts(msg)):
        if count >= MAX_PARTS:
            break
        forwarded = part.get_content_type() == "message/rfc822"
        if part.is_multipart() and not forwarded:
            continue
        name = _name(part, guesses)
        if forwarded and not name:
            inner = part.get_payload(0) if isinstance(part.get_payload(), list) and part.get_payload() else None
            subject = (_header(inner, "Subject", _charset(inner), guess=guesses) or "")[:200] if inner is not None else ""
            name = f"{subject or 'forwarded message'}.eml"
        external = part.get("X-Mozilla-External-Attachment-URL")
        apart = part.get("X-Apple-Content-Length") is not None and not part.is_multipart() and not str(part.get_payload() or "").strip()
        if part.get_content_type() == "text/x-moz-deleted":
            altered.append(f"{name or 'an attachment'} deleted in Thunderbird (text/x-moz-deleted: its name kept, "
                           f"its contents gone: what its place holds is in the body)")
        elif external:
            altered.append(f"{name or 'an attachment'} detached by Thunderbird, saved outside the message at "
                           f"{str(external)[:300]}")
        if forwarded or _attached(part):
            try:
                if forwarded:           # the forwarded message as it was attached: its bytes, an .eml
                    inner = part.get_payload(0)
                    payload = inner.as_bytes(policy=email.policy.compat32) if inner is not None else b""
                else:
                    payload = part.get_payload(decode=True) or b""
                length = len(payload)
            except Exception:
                payload, length = None, None
            digest = None
            # damaged: base64 text with a character base64 does not have. Missing padding, and spaces or line ends
            # anywhere, decode to the same bytes and are not damage (the parser's own defect list has both: the
            # second adversarial review of 2026-11-12: such attachments lost their hash)
            damaged = False
            if str(part.get("Content-Transfer-Encoding") or "").strip().lower() == "base64":
                text = _stored(part)
                damaged = not part.is_multipart() if text is None else BASE64_TEXT.fullmatch("".join(text.split())) is None
            if payload is not None and not external and part.get_content_type() != "text/x-moz-deleted":
                if cut_short or damaged or not length:
                    if cut_short or damaged:
                        unhashed.append(f"{name or 'an attachment'} "
                                        f"({'the message is cut short' if cut_short else 'its encoding is damaged'})")
                    if cut_short or damaged:
                        length = None           # the size decoded is not the file's either
                else:
                    import hashlib
                    digest = hashlib.sha256(payload).hexdigest()
            partial = {"cut": "kept by Mail in a file of its own"} if apart else {}
            if apart:                   # no bytes of it are here: 0 would be said of the file
                length = digest = None
            if part is last or lost and everywhere:
                partial = {"cut": "not whole" if part is not last else "cut short"}
                if len(not_whole) < 10:
                    not_whole.append(f"{str(name or 'an attachment')[:200]}: "
                                     + (f"{CUT}: {lost or unclosed}" if part is last else f"not the whole file: {lost}")
                                     + ("; its size and sha256 are of what is there" if digest else ""))
            of_files += 1
            if len(attachments) < mailstore.MAX_ATTACHMENTS:
                attachments.append({"name": name, "size": length, "sha256": digest, **partial})
    of_charset: list[str] = []
    texts, outside, others = _texts(msg, of_charset)
    form = next((kind for kind, text in texts if text), None)
    shown, room = [], mailstore.MAX_BODY_SOURCE         # HTML costs time to read: so much of a message, not of each part
    for kind, text in texts:
        shown.append(mailstore._lines(text) if kind == "plain" else mailstore.html_text(text[:room]))
        room -= min(len(text), room) if kind == "html" else 0
    body = "\n\n".join(text for text in shown if text)
    last_text = OUTSIDE + "\n" + mailstore._lines("\n\n".join(outside)) if outside else ""
    given = body[:mailstore.MAX_BODY]
    if outside:         # it has a place within the limit, however long the body is
        form, place = form or "plain", max(mailstore.MAX_BODY - len(last_text), mailstore.MAX_BODY // 2)
        given = (body[:place] + "\n\n" if body else "") + last_text[:mailstore.MAX_BODY - min(len(body), place)]
        body = (body + "\n\n" if body else "") + last_text
    status = msg.get("X-Mozilla-Status")
    try:
        flags = int(str(status).strip(), 16) if status else 0
    except ValueError:
        flags = 0
    of_sender = _header(msg, "From", charset, decoded=False)
    sender = _addresses(of_sender)
    address = _sender_address(sender, of_sender)
    recipients = [dict(r, type=kind) for kind in ("To", "Cc")
                  for r in _addresses(_header(msg, kind, charset, decoded=False))][:mailstore.MAX_RECIPIENTS]
    notes = []
    if flags & MOZILLA_DELETED:
        notes.append("deleted (X-Mozilla-Status 0x0008): still in the file, as the folder was not compacted since")
    if others:              # mail programs show the HTML form, and what is given here is the plain one
        here, there, room = set(WORD.findall(body.casefold())), {}, max(room, 0)
        for kind, text in others:
            shown_there = text if kind == "plain" else mailstore.html_text(text[:room])
            room -= min(len(text), room) if kind == "html" else 0
            there.update(dict.fromkeys(word for word in WORD.findall(shown_there.casefold()) if word not in here))
        if there:
            notes.append(f"another form of its text (mail programs show the HTML one) has words that the text given here has not ({len(there)}): "
                         + ", ".join(word[:40] for word in itertools.islice(there, MAX_WORDS)) + (", ..." if len(there) > MAX_WORDS else ""))
    if not address and "@" in (of_sender or ""):
        notes.append("the address of its sender could not be read from its From header")
    if address and {a.casefold().strip(".'") for a in IN_TEXT.findall(headers["From"] or "")} - {address.casefold().strip(".'")}:
        notes.append(f"its From header has another address in it too, in a name or as a second author: the sender's is taken to be {address[:200]!r}")
    notes.extend(of_charset[:3])
    if guesses:
        notes.append(f"{len(guesses)} of its headers or names of attachments name no character set that is known for their letters: read as Windows-1252, which is a guess. "
                     f"The first is {guesses[0][:100]!r}")
    if outside:
        notes.append(f"it has text outside its parts, which mail programs do not show: {sum(map(len, outside))} characters, "
                     f"at the end of the body, under a line that says so. It begins {outside[0][:100]!r}")
    if sum(1 for _ in itertools.islice(_parts(msg), MAX_PARTS + 1)) > MAX_PARTS:
        notes.append(f"it has more than {MAX_PARTS} parts: the text and the attachments of the rest are not given")
    if of_files > len(attachments):
        notes.append(f"it has {of_files} attachments: {len(attachments)} are listed")
    if sum(len(text) for kind, text in texts + others if kind == "html") > mailstore.MAX_BODY_SOURCE:
        notes.append(f"its HTML is longer than {mailstore.MAX_BODY_SOURCE} characters: the text of the rest is not given")
    notes.extend(altered)
    notes.extend(kept[0] if kept else ())
    if unhashed:
        notes.append("not hashed, as the bytes here are not the whole file: " + ", ".join(unhashed[:10]))
    if msg.get("X-Mozilla-Altered") and not altered:
        notes.append(f"X-Mozilla-Altered: {str(msg.get('X-Mozilla-Altered'))[:200]} (Thunderbird changed this copy)")
    if not altered and not kept:
        # the message's type says whether it ever had room for an attachment: not of a message cut short, nor of one
        # whose text holds a uuencoded file, the way before MIME
        kinds = {part.get_content_type() for part in itertools.islice(_parts(msg), MAX_PARTS)}
        structure = None if cut_short or ends_early or lost or UUENCODED.search(body) else \
            "multipart/mixed" if "multipart/mixed" in kinds else msg.get_content_type()
        said = mailstore.attachment_note(body, len(attachments), structure)
        if said and (ends_early or lost):
            said += "; not all of the message is here, so one may have been in what is missing"
        if said:
            notes.append(said + ("; the profile's global-messages-db.sqlite (messagesText_content, attachmentNames) "
                                 "lists the attachment names Thunderbird indexed for a message" if status else ""))
    whole = size if size is not None else len(raw)
    if whole > parsed:
        notes.append(f"{whole} bytes: only the first {MAX_MESSAGE}{' after its From line' if envelope else ''} parsed")
    if lost:
        not_whole.insert(0, f"the message: {'not whole' if everywhere else 'cut short'}: {lost}")
    elif whole > parsed:
        not_whole = [f"the message: not whole here: only the first {MAX_MESSAGE} of its {whole} bytes are read, and none "
                     f"of its attachments is hashed"]
    elif ends_early:
        not_whole.insert(0, "the message: cut short: it ends with no closing boundary (or its writer left that out), so "
                            "parts of it may be missing")
    # orphan here is Thunderbird's deleted mark, with orphan_basis saying so: "orphan" beside the note's "deleted
    # (X-Mozilla-Status 0x0008)" read as two states (the MCP server's round r1217, Drafts)
    return {"folder": folder, "orphan": bool(flags & MOZILLA_DELETED),
            "orphan_basis": "marked deleted (X-Mozilla-Status 0x0008), not yet compacted away"
            if flags & MOZILLA_DELETED else None, "identifier": number,
            # attachments Thunderbird marks as deleted or detached from this copy: 0 says none is marked, so a Sent
            # copy with none was not stripped by Thunderbird's own commands (the MCP server's round r1217)
            "attachments_removed": len(altered),
            "mime_parts": f"{kept[1]} (its headers; Eudora keeps the text alone)" if kept else
            mime_parts(msg, cut_short or ends_early or bool(lost) and not everywhere),
            "cut_short": "; ".join(not_whole) or None,
            "subject": headers["Subject"], "sender": (sender[0]["name"] or sender[0]["address"]) if sender else None,
            # from the header as it is stored: a name that is decoded can have another address in it
            "sender_address": address,
            "header_from": headers["From"], "header_to": headers["To"], "header_cc": headers["Cc"],
            "header_date": headers["Date"], "header_date_utc": date_utc, "header_message_id": headers["Message-ID"],
            "recipients": [{"name": r["name"], "address": r["address"], "type": r["type"].lower()}
                           for r in recipients],
            "delivered": None, "submitted": date_ns, "created": None, "modified": None,
            "conversation_topic": None, "attachments": attachments, "body_format": form, "body_length": len(body),
            "body_preview": mailstore.preview(body),
            "body": given if bodies else None,
            "offset": offset, "envelope": head.decode("utf-8", "replace").strip()[5:][:200] or None,
            # A news post names its groups (RFC 5536); a mail message does not
            "newsgroups": str(msg.get("Newsgroups") or "").strip()[:MAX_HEADER] or None,
            "note": "; ".join(notes) or None, **(codepages.GUESS if of_charset or guesses else {})}


def read(data: bytes, folder: str, bodies: bool = False) -> tuple[list[dict], list[str]]:
    """The messages of an mbox file, and notes. A message that cannot be parsed becomes a note."""
    notes = []
    if len(data) > MAX_MBOX:
        notes.append(f"{len(data)} bytes: only the first {MAX_MBOX} read")
        data = data[:MAX_MBOX]
    spans = bounds(data)
    if len(spans) >= MAX_MESSAGES:
        notes.append(f"more than {MAX_MESSAGES} messages: the rest are not listed")
    if data and not spans:
        notes.append("no message is read: its first line is not whole")
    out, of_eudora = [], eudora.is_eudora(data)
    for number, (offset, end) in enumerate(spans, 1):
        try:
            # Sliced to what is parsed, so a huge message is not copied whole
            raw, kept = data[offset:min(end, offset + MAX_ENVELOPE + MAX_MESSAGE)], None
            size = end - offset
            if of_eudora:
                try:
                    restored, said, kind = eudora.as_kept(raw)
                except Exception:       # noqa: BLE001 - the message is given as it is stored
                    kind = None
                if kind is not None:
                    if size == len(raw):        # what is parsed is not what is stored; one longer than is read stays so
                        size = len(restored)
                    raw, kept = restored, (said, kind)
            out.append(message(raw, folder, number, offset, bodies, size=size, kept=kept))
        except Exception as exc:
            notes.append(f"message {number} at byte {offset}: not parsed ({type(exc).__name__})")
    return out, notes
