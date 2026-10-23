"""Outlook mail stores (PST, OST, PAB): the messages in each folder, and the orphan items (deleted messages libpff
still finds), read with libpff (Joachim Metz, LGPL-3.0; the `libpff-python` wheels).

libpff is native code reading evidence that may be crafted, so it never runs in cdexp's own process: the file's
bytes go over a pipe to a separate Python process (`python -I -m cdexp.mailstore`), which writes one JSON line per
message back, and is ended after a time limit. A crash or a hang there costs that run, nothing else. The evidence is
never written to a file.

Per message: the folder path, subject, sender, the From, To, Cc and Date the transport headers give (received
mail), the recipients' names and addresses from the message's recipient table (sent mail has no headers), the
delivery, client submit, creation and modification times (FILETIMEs, UTC), the conversation topic, the number of
attachments with their names and sizes, the body's length and its first characters. Bodies themselves are not
returned: a mail body is personal data, read with `cat` or the GUI when needed.
"""

from __future__ import annotations

import email.parser
import email.utils
import json
import subprocess
import sys

MAX_STORE = 2 << 30            # bytes of a mail store read into memory and passed to the worker
MAX_MESSAGES = 200_000
MAX_FOLDERS = 20_000
MAX_DEPTH = 64
MAX_ATTACHMENTS = 200          # listed per message
MAX_RECIPIENTS = 200           # listed per message
PREVIEW = 120                  # characters of the plain-text body shown
TIMEOUT = 600                  # seconds the worker may take
FILETIME_EPOCH = 116_444_736_000_000_000
MAX_OUTPUT_LINE = 1 << 20
MAX_OUTPUT = 512 << 20         # bytes the worker may write back in all

# MAPI properties of a recipient row
PR_DISPLAY_NAME = 0x3001
PR_EMAIL_ADDRESS = 0x3003
PR_SMTP_ADDRESS = 0x39FE
PR_RECIPIENT_TYPE = 0x0C15
RECIPIENT_TYPES = {1: "to", 2: "cc", 3: "bcc"}


class MailstoreError(Exception):
    pass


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
        for j in range(min(_call(record, "number_of_entries", 0) or 0, 512)):
            try:
                entry = record.get_entry(j)
                kind = entry.entry_type
            except Exception:
                continue
            if kind == PR_DISPLAY_NAME:
                row["name"] = _text(_call(entry, "data_as_string"), 512)
            elif kind in (PR_SMTP_ADDRESS, PR_EMAIL_ADDRESS) and not row["address"]:
                row["address"] = _text(_call(entry, "data_as_string"), 512)
            elif kind == PR_RECIPIENT_TYPE:
                row["type"] = RECIPIENT_TYPES.get(_call(entry, "data_as_integer"))
        if any(row.values()):
            found.append(row)
    return found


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
            out["date_utc"] = email.utils.parsedate_to_datetime(out["date"]).astimezone(
                __import__("datetime").timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except Exception:
            pass
    return out


def _message(message, folder: str, orphan: bool = False) -> dict:
    attachments = []
    for i in range(min(_call(message, "number_of_attachments", 0) or 0, MAX_ATTACHMENTS)):
        try:
            item = message.get_attachment(i)
        except Exception:
            continue
        attachments.append({"name": _text(_call(item, "name") or _call(item, "get_name"), 512),
                            "size": _call(item, "size")})
    body = _text(_call(message, "plain_text_body"), 1 << 20) or ""
    return {"folder": folder, "orphan": orphan, "identifier": _call(message, "identifier"),
            "subject": _text(_call(message, "subject"), 2048), "sender": _text(_call(message, "sender_name"), 512),
            **{f"header_{k}": v for k, v in _headers(_call(message, "transport_headers")).items()},
            "recipients": _recipients(message),
            "delivered": _ns(_call(message, "get_delivery_time_as_integer")),
            "submitted": _ns(_call(message, "get_client_submit_time_as_integer")),
            "created": _ns(_call(message, "get_creation_time_as_integer")),
            "modified": _ns(_call(message, "get_modification_time_as_integer")),
            "conversation_topic": _text(_call(message, "conversation_topic"), 2048),
            "attachments": attachments, "body_length": len(body),
            "body_preview": " ".join(body[:PREVIEW * 4].split())[:PREVIEW] or None}


def _walk(store, emit) -> None:
    """Every message of every folder (bounded), then the orphan items."""
    counts = {"messages": 0, "folders": 0}
    stack = [(_call(store, "get_root_folder"), "", 0)]
    while stack:
        folder, path, depth = stack.pop()
        if folder is None or counts["folders"] >= MAX_FOLDERS:
            continue
        counts["folders"] += 1
        for i in range(_call(folder, "number_of_sub_messages", 0) or 0):
            if counts["messages"] >= MAX_MESSAGES:
                emit({"note": f"more than {MAX_MESSAGES} messages: the rest are not listed"})
                return
            try:
                emit(_message(folder.get_sub_message(i), path or "/"))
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
    orphans = _call(store, "number_of_orphan_items", 0) or 0
    for i in range(min(orphans, MAX_MESSAGES)):
        try:
            item = store.get_orphan_item(i)
        except Exception:
            continue
        if _call(item, "subject") is None and _call(item, "sender_name") is None:
            continue           # not a message (a recipient table, an attachment, ...)
        try:
            emit(_message(item, "(orphan item)", orphan=True))
        except Exception:
            continue


def worker() -> int:
    """The worker process: a mail store's bytes on stdin, JSON lines on stdout."""
    import io

    import pypff

    data = sys.stdin.buffer.read(MAX_STORE + 1)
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
    _walk(store, emit)
    out.flush()
    return 0


def read(data: bytes, timeout: int = TIMEOUT) -> tuple[dict, list[dict], list[str]]:
    """(the store's description, its messages, notes) from a mail store's bytes, parsed by the worker process."""
    if len(data) > MAX_STORE:
        raise MailstoreError(f"{len(data)} bytes: larger than the {MAX_STORE} read")
    try:
        import pypff  # noqa: F401  (installed? the worker would fail less clearly)
    except ImportError:
        raise MailstoreError("libpff-python is not installed: pip install libpff-python") from None
    import threading

    process = subprocess.Popen([sys.executable, "-I", "-m", "cdexp.mailstore"], stdin=subprocess.PIPE,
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
    store, messages, notes = {}, [], []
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
        elif "error" in row:
            raise MailstoreError(row["error"])
        elif "note" in row:
            notes.append(str(row["note"]))
        else:
            messages.append(row)
    if returncode != 0 and not (overflow or timed_out):
        notes.append(f"libpff's process ended with code {returncode} after {len(messages)} message(s): the "
                     f"rest of the file was not read")
    return store, messages, notes


if __name__ == "__main__":
    sys.exit(worker())
