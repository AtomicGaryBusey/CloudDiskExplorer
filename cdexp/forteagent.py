"""Forté Agent, the Windows newsreader (and mail client): its account, the newsgroups subscribed to, and the articles
kept, from the files in its Data folder. The MCP server's round r1204, ask 3 (the CFReDS Hacking Case laptop's
newsreader). Agent's formats are not published; what is read here was worked out from that laptop's Agent 1.93
(2004) and is said as such:

- AGENT.INI, an INI file: [Profile] FullName, EMailAddress, UserName; [Servers] NewsServer, MailServer, NNTPPort.
  A saved password is said as saved, never given: Agent keeps it obfuscated, not encrypted.
- GROUPS.DAT, the server's group names one after another; GROUPS.IDX, 16 bytes a group: the name's offset (3 bytes,
  little-endian) and flags (1 byte), 4 bytes of order, the group's ID (3 bytes), the name's length (1 byte), 4 more.
  The flag 0x80 marks the groups the user subscribed to: an inference from the Hacking Case, where the 18 groups that
  carry it are the hacking groups, all the groups with an article store among them, and 16 of them are in NIST's
  answer for the groups Mr. Evil subscribed to (NIST's list also holds Outlook Express's). The flag 0x08 marks
  Agent's own folders (Trash, and where kept, Outbox and Sent).
- A group's articles: the file named for its ID in hex (00000152.DAT for 0x152) and its .IDX. A store holds full
  articles (headers, Agent's own X-Agent-Group among them, then the body) or only overview records Agent keeps in a
  binary form, which are not read: such a store is counted, never given as empty.

Every count and length comes from the files and is bounded: GROUPS.IDX up to MAX_GROUPS records, MAX_ARTICLES
articles a store, MAX_BODY characters of a body.
"""

from __future__ import annotations

import configparser
import quopri
import re

from . import codepages, mbox

MAX_GROUPS = 1_000_000
MAX_ARTICLES = 100_000
MAX_BODY = 2000
GIVEN = {"from", "subject", "date", "message-id", "newsgroups", "x-agent-group", "lines", "x-newsreader", "user-agent"}       # headers that a row shows
MAX_BODY_LINES = 200            # lines of a body looked at
MAX_HEADER_LINES = 500          # header lines of one article
MAX_HEADER = 4096               # characters of one header value
SUBSCRIBED = 0x80
FOLDER = 0x08
HEADER_LINE = re.compile(rb"^([A-Za-z][A-Za-z0-9-]{0,63}): ?(.*)$")
BINARY = re.compile(rb"[\x00-\x08\x0e-\x1a\x1c-\x1f]|\x1b(?![$(])")        # (ESC $ and ESC ( begin letters of Japanese and Korean text)
CHARSET = re.compile(r"""charset\s{0,9}=\s{0,9}["']?([A-Za-z0-9_.:-]{1,64})""", re.IGNORECASE)


def account(ini_text: str) -> dict:
    """The INI's account: who, which address, which servers, and whether passwords are saved (not their values)."""
    parser = configparser.RawConfigParser(strict=False, interpolation=None)
    try:
        parser.read_string(ini_text)
    except configparser.Error:
        return {}

    def value(section, key):
        try:
            text = parser.get(section, key).strip().strip('"')
        except (configparser.Error, KeyError):
            return None
        return text or None

    saved = [key for key in ("Password", "SMTPPassword", "POPPassword")
             if value("Profile", key) or value("EMail", key)]
    return {"name": value("Profile", "FullName"), "address": value("Profile", "EMailAddress"),
            "user": value("Profile", "UserName"), "news_server": value("Servers", "NewsServer"),
            "news_port": value("Servers", "NNTPPort"), "mail_server": value("Servers", "MailServer"),
            "pop_server": value("Servers", "POPServer"),
            "passwords_saved": ", ".join(saved) or None}


def groups(idx: bytes, dat: bytes) -> list[dict]:
    """Each group or folder GROUPS.IDX lists: its name, flags, ID and store file name, and whether subscribed."""
    out = []
    for k in range(0, min(len(idx) // 16, MAX_GROUPS) * 16, 16):
        r = idx[k:k + 16]
        offset = r[0] | r[1] << 8 | r[2] << 16
        length = r[11]
        if offset + length > len(dat) or not length:
            continue
        name = codepages.guessed(dat[offset:offset + length])[0]
        gid = r[8] | r[9] << 8 | r[10] << 16
        out.append({"name": "".join(c if c.isprintable() else "?" for c in name), "flags": r[3],
                    "subscribed": bool(r[3] & SUBSCRIBED) and not r[3] & FOLDER, "folder": bool(r[3] & FOLDER),
                    "order": int.from_bytes(r[4:8], "little"), "id": gid, "store": f"{gid:08X}"})
    return out


def _body(data: bytes, how: str | None, label: str | None, html: bool) -> tuple[str, str | None]:
    """codepages.body of the text of an article, which can be stored in an encoding for the way (quoted-printable or base64)."""
    how = (how or "").strip().lower()
    if how == "quoted-printable":
        data = quopri.decodestring(data)
    elif how == "base64":
        data = mbox._unbased(data.decode("ascii", "surrogateescape"), codepages.codec(label) or "utf-8")
    return codepages.body(data, label, html)


def articles(data: bytes, limit: int = MAX_ARTICLES) -> list[dict]:
    """The full articles in a group's store: each block of header lines (with a Message-ID) and the body after it,
    up to the next binary byte. Overview-only records (no header lines) are not read."""
    out = []
    lines = data.split(b"\n")
    i = 0
    while i < len(lines) and len(out) < min(limit, MAX_ARTICLES):
        line = lines[i].rstrip(b"\r")
        binary = list(BINARY.finditer(line))
        if binary:              # an article's first header line straight after the record before it, no newline
            line = line[binary[-1].end():]
            lines[i] = line
        start = HEADER_LINE.match(line)
        if not start or start.group(1).lower() not in (b"path", b"from", b"newsgroups", b"subject", b"message-id",
                                                       b"date", b"xref", b"x-agent-group", b"relay-version"):
            i += 1
            continue
        headers: dict = {}
        last = None
        j = i
        while j < len(lines) and j - i < MAX_HEADER_LINES:
            text = lines[j].rstrip(b"\r")
            if not text:
                break
            match = HEADER_LINE.match(text)
            if match:
                last = match.group(1).decode("latin-1").lower()
                headers.setdefault(last, match.group(2).decode("ascii", "surrogateescape").strip()[:MAX_HEADER])
            elif text[:1] in (b" ", b"\t") and last:
                if len(headers[last]) < MAX_HEADER:     # a folded value, up to its cap
                    headers[last] = (headers[last] + " " + text.strip().decode("ascii", "surrogateescape"))[:MAX_HEADER]
            else:
                break
            j += 1
        if "message-id" not in headers or len(headers) < 3:
            # not an article: look again at the line that ended it, which may be the next article's first header
            # behind a record's binary bytes. Skipping it lost that article's From: (the engineering review's D-443)
            i = max(j, i + 1)
            continue
        # a running count, each line's end included (the commit security review: an empty line added nothing to a
        # sum re-taken each line), and at most MAX_BODY_LINES lines
        body, k, size = [], j + 1, 0
        while k < len(lines) and size < MAX_BODY and k - j <= MAX_BODY_LINES:
            chunk = lines[k].rstrip(b"\r")
            cut = BINARY.search(chunk)
            if cut:
                body.append(chunk[:cut.start()])
                break
            body.append(chunk[:MAX_BODY])
            size += min(len(chunk), MAX_BODY) + 1
            k += 1
        kind = headers.get("content-type") or ""
        label = found[1] if (found := CHARSET.search(kind)) else None
        charset = codepages.codec(label)
        text, guess = _body(b"\n".join(body), headers.get("content-transfer-encoding"), label, "html" in kind.lower())
        text = text.strip()
        stored, guesses = codepages.unescaped(headers.get("from") or "", charset), []
        headers = {name: codepages.words(codepages.unescaped(value, charset, guesses if name in GIVEN else None)) for name, value in headers.items()}
        if guesses:
            guess = "; ".join([*([guess] if guess else []), f"{len(guesses)} of its headers name no character set for their letters: read as Windows-1252, which is a guess"])
        out.append({"from": headers.get("from"), "address": mbox._sender_address(mbox._addresses(stored), stored), "note": guess,
                    "subject": headers.get("subject"), "date": headers.get("date"),
                    "message_id": headers.get("message-id"), "newsgroups": headers.get("newsgroups"),
                    "group": headers.get("x-agent-group"), "lines": headers.get("lines"),
                    "newsreader": headers.get("x-newsreader") or headers.get("user-agent"),
                    "body": text[:MAX_BODY] or None, **(codepages.GUESS if guess else {})})
        i = k
    return out
