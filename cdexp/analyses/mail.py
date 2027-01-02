"""Mail analyses, moved from ops.py with no change of behaviour (the owner's lifecycle choice of 2026-12-19: ops.py split into a module per analysis, a group at a time): mail and mail-diff. ops re-exports their names."""

from __future__ import annotations

from .. import ops as _ops
from ..unread import failed_because

from .. import cli, codepages
from .. import norows
from ..norows import Looked
from .. import registry
from collections import Counter
import argparse
import contextlib
import re
from ..ops import (MAIL_COLUMNS, MAIL_DIFF_COLUMNS, MATCH_SECONDS, MAX_ADDRESS_TEXT, MAX_MAIL_DIFF_MESSAGES, MAX_OE_ACCOUNTS, MAX_STORES_SUMMARISED, OE_ACCOUNTS, OE_ADDRESS_VALUES, Result, UNREAD_MAIL, _mail_address, _ns_text, _search_person, _simple_result)


# mbox files with no index of Thunderbird beside them, by name (an export of Apple Mail is NAME.mbox/mbox) or folder (each
# user's mail on Linux and other Unix systems; the last two on a volume that is /var alone). Those that begin as one are read.
MBOX_NAMED = ("name LIKE '%.mbox' OR name LIKE '%.mbx' OR name = 'mbox' OR parent_path LIKE '%/var/mail' OR parent_path LIKE '%/var/spool/mail' "
              "OR parent_path IN ('/mail', '/spool/mail')")
MAPI_STORE = re.compile(r"mapi[0-9]{0,4}", re.IGNORECASE)     # an indexed Outlook item's store: mapi15, mapi16, ...


def _oe_accounts(session, user: str | None, cache: dict, problems: list) -> tuple[set, str | None]:
    """(the addresses of the user's Outlook Express mail and news accounts, the hive they are from): its NTUSER.DAT's
    Internet Account Manager (the MCP server's round r1212: from_owner was null on every OE store of the Hacking
    Case laptop, whose news posts are in no Sent folder)."""
    from .. import registry, timezone, winsys

    if not user:
        return set(), None
    if user in cache:
        return cache[user]
    cache[user] = (set(), None)
    for base in ("/Documents and Settings", "/Users"):
        rows = [r for r in session.index.lookup_all(f"{base}/{user}/NTUSER.DAT", case_insensitive=True)
                if not r["deleted"] and r["kind"] == "file"]
        if not rows:
            continue
        path = rows[0]["path"]
        try:
            hive, _replayed, _logs = timezone.load_hive(session.volume, session.disk, session.index, rows[0])
            try:
                root = registry.open_path(hive, OE_ACCOUNTS)
            except KeyError:            # no Outlook Express accounts set up: none to match, not a problem
                root = None
            found = set()
            for sub in list(root.subkeys())[:MAX_OE_ACCOUNTS] if root is not None else []:
                for name in OE_ADDRESS_VALUES:
                    try:
                        value = registry.value(sub, name)
                    except Exception:
                        continue
                    if isinstance(value, str) and "@" in value:
                        found.add(value.strip()[:MAX_ADDRESS_TEXT].casefold())
            problems.extend(f"{cli._printable(path)}: {cli._printable(n)}" for n in registry.lookup_notes(hive))
            cache[user] = (found, path)
        except Exception as exc:
            problems.append(f"{cli._printable(path)}: Outlook Express's accounts not read: "
                            f"{cli._printable(winsys._hive_error(path, exc))}")
        break
    return cache[user]


def _indexed_messages(session, log) -> dict:
    """Outlook's messages in Windows Search's index on this volume: Windows.edb, or Windows 11's Windows.db (both, where
    an upgrade left both; the items whose store is mapi15, mapi16, ...), each with its `database` and the attachment
    items under it. {"path": the databases read, None where there is none, "messages": [...], "other": kinds counted,
    "notes": which were looked at, and what of them was not read}."""
    from .. import files, winsearch

    messages, other, read, notes, gone = [], Counter(), [], [], []
    accounts, more = winsearch.of_accounts(session.index)
    if more:
        notes.append(f"Windows Search's index: more than {winsearch.MAX_ACCOUNTS} accounts have one of their own: the rest are not read")
    for place in (winsearch.DEFAULT, winsearch.DEFAULT_SQLITE, *(row["path"] for row in accounts)):
        rows = [e for e in session.index.lookup_all(place, case_insensitive=session.case_insensitive)
                if e["kind"] == "file"]
        row = next((e for e in rows if not e["deleted"]), None)
        if row is None:
            gone += [cli._printable(e["path"]) for e in rows[:1]]
            continue
        path, attached, told, held = row["path"], {}, [], []
        log(f"reading Windows Search's index ({cli._printable(path)}) to compare Outlook's messages with")
        items = 0
        try:
            for item in winsearch.read_entry(files, session.volume, session.index, row, told):
                items += 1
                url = item["url"] or ""
                if not MAPI_STORE.fullmatch(item["store"] or ""):
                    continue
                if "/at=" in url:
                    attached.setdefault(url.split("/at=", 1)[0], []).append(item)
                elif item["sent"] is not None or item["received"] is not None:
                    held.append(item)
                elif (item["item_type"] or "") != "Outlook Folder":
                    # Outlook items of other kinds (appointments, contacts, tasks, notes): counted, as `mail` lists
                    # messages only (the cdexp MCP server's round 31)
                    other[cli._printable(item["item_type"] or "(no type)")[:80]] += 1
        except Exception as exc:
            told.append(f"{f'read only to its item {items}' if items else 'not read'}: "
                        f"{cli._printable(failed_because(exc))}")
        for item in held:
            item["attached"] = attached.get(item["url"] or "", [])
            item["database"] = path
        if items or not any(t.startswith("not read: ") for t in told):
            read.append(path)
            messages += held
            notes.append(f"Windows Search's index looked at: {cli._printable(path)}, {items} item(s), {len(held)} of them "
                         f"Outlook messages")
        notes += [f"Windows Search's index {cli._printable(path)}: {cli._printable(t)}" for t in told]
    if not notes:
        notes.append("Windows Search's index: none found (Windows.edb, or Windows 11's Windows.db, in "
                     + winsearch.DEFAULT.rsplit("/", 1)[0] + ", or an account's own in its profile)"
                     + (f", but a deleted entry, not read here: {', '.join(gone)}" if gone else "")
                     + ", so no message was compared with it")
    return {"path": ", ".join(read) or None, "messages": messages, "other": dict(other.most_common(20)), "notes": notes}


def _index_there(session) -> str | None:
    """The paths of the volume's Windows Search databases, in words, or None."""
    from .. import winsearch

    try:
        return ", ".join(cli._printable(e["path"]) for place in (winsearch.DEFAULT, winsearch.DEFAULT_SQLITE,
                                                                 *(row["path"] for row in winsearch.of_accounts(session.index)[0][:20]))
                         for e in session.index.lookup_all(place, case_insensitive=session.case_insensitive)[:1]
                         if e["kind"] == "file" and not e["deleted"]) or None
    except Exception:
        return None


def _indexed_only(session, outlook: dict, indexed: dict, log) -> list | None:
    """The Outlook messages Windows Search's index holds that match none of `outlook` ({subject: [(submitted,
    delivered)]}, every Outlook message listed), or None when there is no index to ask."""
    if not indexed:
        try:
            indexed.update(_indexed_messages(session, log))
        except Exception as exc:           # never at the cost of the messages
            said = f"Windows Search's index not compared: {cli._printable(failed_because(exc))}"
            log(said)
            indexed.update(path=None, messages=[], notes=[said])
            return None
    if not indexed.get("path"):
        return None
    window = MATCH_SECONDS * 1_000_000_000

    def near(a, b):
        return a is not None and b is not None and abs(a - b) <= window
    only = []
    for item in indexed["messages"]:
        times = outlook.get((item["subject"] or "").casefold(), [])
        if not any(near(sent, item["sent"]) or near(got, item["received"]) for sent, got in times):
            only.append(item)
    return only


def _indexed_only_row(index_path: str, item: dict) -> dict:
    """A message only Windows Search's index holds, as a mail row: what the index says of it, the store named as the
    index, and a note saying so (the cdexp MCP server's round 28: the count alone left the gap unseen)."""
    files_named = [f"{a['path'].rsplit(' : ', 1)[-1] if ' : ' in (a['path'] or '') else a['subject']} "
                   f"({a['size']} bytes)" for a in item["attached"]] or ([item["attachments"]] if item["attachments"]
                                                                         else [])
    folder = item["path"].rsplit("/", 1)[0] or "/" if item["path"] else None
    text = " ".join((item["text"] or "")[:480].split())[:200] if item.get("text") else None
    return {"store": index_path, "store_index": None, "user": None, "deleted": None, "folder": folder,
            "orphan": None,
            "orphan_basis": None, "kind": "mail",
            "newsgroups": None, "subject": item["subject"],
            "sender": _search_person(item["from_name"], item["from_address"]),
            "from": _search_person(item["from_name"], item["from_address"]), "sender_address": item["from_address"] or None,
            "to": _search_person(item["to_name"], item["to_address"]), "cc": item["cc_address"] or None,
            "date": None, "recipients": None, "delivered": _ns_text(item["received"]),
            "submitted": _ns_text(item["sent"]), "created": None, "modified": None, "conversation_topic": None,
            "attachments": "; ".join(files_named) or None, "attachment_count": len(item["attached"]) or None,
            "attachment_sha256": None,
            "attachment_mentioned": None,      # not known: the index holds no body or attachments
            "attachments_removed": None, "mime_parts": None,
            "body_format": None, "body_length": None, "body_preview": text, "identifier": item["url"], "file_ref": None,
            "from_owner": None, "message_id": None, "filled_from_index": "every field (only in the index)",
            "note": "only in Windows Search's index: no store listed here holds it (indexed from a store since gone, "
                    "or from a part of these stores not read); its fields are the index's",
            "body": None, "cut_short": None}


def _mail_preview(text):
    from ..mailstore import preview

    return preview(text)


def _cross_reference_search_index(session, carved: list, indexed: dict, log) -> None:
    """For each message recovered from a store's unused space, the message Windows Search indexed with the same
    subject and sent (or received) time, named in its note with what the index says of it: where it was, its
    recipients and attachments, and its text where the recovered body is gone. The recovered columns stay the
    recovered message's own."""
    if not indexed:
        try:
            indexed.update(_indexed_messages(session, log))
        except Exception as exc:           # never at the cost of the messages: they are listed without it
            said = f"Windows Search's index not cross-referenced: {cli._printable(failed_because(exc))}"
            log(said)
            indexed.update(path=None, messages=[], notes=[said])
    window = MATCH_SECONDS * 1_000_000_000

    def near(a, b):
        return a is not None and b is not None and abs(a - b) <= window
    for m in carved:
        subject = (m.get("subject") or "").casefold()
        if not subject:
            continue
        for item in indexed["messages"]:
            sent = near(m.get("submitted"), item["sent"])
            if (item["subject"] or "").casefold() != subject or not (sent or near(m.get("delivered"), item["received"])):
                continue
            said = [f"in {item['path'].rsplit('/', 1)[0] or '/'} when indexed" if item["path"] else None,
                    f"from {_search_person(item['from_name'], item['from_address'])}"
                    if item["from_name"] or item["from_address"] else None,
                    f"to {_search_person(item['to_name'], item['to_address'])}"
                    if item["to_name"] or item["to_address"] else None,
                    f"cc {item['cc_address']}" if item["cc_address"] else None]
            files_named = [f"{a['path'].rsplit(' : ', 1)[-1] if ' : ' in (a['path'] or '') else a['subject']} "
                           f"({a['size']} bytes)" for a in item["attached"]] or (
                [item["attachments"]] if item["attachments"] else [])
            if files_named:
                said.append("attachments " + "; ".join(files_named))
            if m.get("body") is None and m.get("body_preview") is None and item["text"]:
                said.append(f'its indexed text: "{" ".join(item["text"][:480].split())[:200]}"')
            # Fields the recovered message lost, filled from the item, and named as filled (round 26: rows with
            # null to and attachments though the note had them)
            filled = []
            to = _search_person(item["to_name"], item["to_address"]) if item["to_name"] or item["to_address"] else None
            current = (m.get("display_to") or "").strip("; ")
            # with no recipient rows: when the store kept no To line, or only a bare name the index gives an address for
            if to and not m.get("recipients") and "@" not in current and ("@" in to or not current):
                m["display_to"] = to
                filled.append("to")
            if item["cc_address"] and not m.get("display_cc"):
                m["display_cc"] = item["cc_address"]
                filled.append("cc")
            if m.get("attachments_unknown") and item["attached"]:
                m["attachments"] = [{"name": a["path"].rsplit(" : ", 1)[-1] if " : " in (a["path"] or "")
                                     else a["subject"], "size": a["size"]} for a in item["attached"]]
                m["attachments_unknown"] = False
                filled.append("attachments")
            if m.get("body") is None and m.get("body_preview") is None and item["text"]:
                text = item["text"]
                m.update(body_format="text (Windows Search's index)", body_length=len(text),
                         body_preview=_mail_preview(text))
                filled.append("body_preview")
            # the fields taken from the index, as a column of their own (the MCP server's round r1221: an attachment
            # named from the index read as the store's, the note saying so only at its end)
            if filled:
                m["filled_from_index"] = filled
            m["note"] = (m.get("note") or "") + (
                f"; Windows Search's index ({item.get('database') or indexed['path']}, item {item['doc_id']}, indexed "
                f"{_ns_text(item['indexed'])}) holds a message with this subject and the same "
                f"{'sent' if sent else 'received'} time (within {MATCH_SECONDS} s): "
                + ", ".join(filter(None, said))
                + (f"; {', '.join(filled)} filled from that item, not from the store" if filled else ""))


def _number_ranges(numbers: list[int]) -> str:
    """Store numbers as ranges: 1-13, 15, 17-18."""
    out, run = [], []
    for n in sorted(numbers):
        if run and n == run[-1] + 1:
            run.append(n)
            continue
        if run:
            out.append(f"{run[0]}-{run[-1]}" if len(run) > 1 else str(run[0]))
        run = [n]
    if run:
        out.append(f"{run[0]}-{run[-1]}" if len(run) > 1 else str(run[0]))
    return ", ".join(out)


def _user_of(path: str) -> str | None:
    """Whose store it is, by where it is: a profile folder of Windows or macOS, a home of Linux, a mailbox in /var/mail."""
    from .. import shortcuts

    found = re.match(r"/(?:home|(?:var/)?(?:spool/)?mail)/([^/]+)/|/(root)/", path + "/")
    return shortcuts.user_of(path) or (found[1] or found[2] if found else None)


def run_mail(session, opts, log) -> Result:
    """Mail stores: Outlook's .pst and .ost (mailstore.py, libpff in a separate process), Outlook Express's .dbx
    folders (dbx.py), mbox files such as
    Thunderbird's folders (mbox.py), Maildir folders (maildir.py), and .eml and .emlx files (mailfiles.py), each named, or under each folder named, or with none every one the index has,
    live and deleted: one row per message. An mbox is a file with a Thunderbird index (.msf) beside it, one whose name or
    folder says so and that begins as one (MBOX_NAMED), or any file
    named that starts with a "From " line."""
    import re as _re

    from .. import dbx, files, maildir, mailfiles, mailstore, mbox, pstcarve, shortcuts

    index = session.index
    # --message IDENTIFIER: one message's whole body without every other message's text (the MCP server's eval round
    # r1203: the body was wanted for the rows shown, and --bodies gives all of a store's)
    # as given, and without the spaces around it: a Maildir's file name can end in one
    wanted = {str(i).strip(): str(i) for i in getattr(opts, "message", None) or () if str(i).strip()}
    wanted = {key: short for short, given in wanted.items() for key in (short, given)}
    by_name = {*wanted, *(key.split("#", 1)[1] for key in wanted if _re.match(r"[0-9]+#", key))}      # N#IDENTIFIER, without its N
    matched: set = set()
    found, missing = _ops._artifact_files(session, opts, _re.compile(r".*\.(pst|ost|dbx)$", _re.IGNORECASE),
                                     lambda name: name.lower().endswith((".pst", ".ost", ".dbx")))
    found = {key: row for key, row in found.items() if not key[0].lower().endswith("/folders.dbx")}   # the folder list
    folders = None
    if opts.path:
        folders = [e[0]["path"].rstrip("/") + "/" for e in (index.lookup_all(p, case_insensitive=session.case_insensitive)
                                                             for p in opts.path) if e and e[0]["kind"] == "dir"]
    if folders is None or folders:          # with no path, or folders named: the mbox files beside a .msf in them
        for row in index.db.execute("SELECT path FROM entries WHERE kind = 'file' AND name LIKE '%.msf'"):
            box = row["path"][:-4]
            if folders is not None and not any(box.lower().startswith(f.lower()) for f in folders):
                continue
            entry = next((e for e in index.lookup_all(box, case_insensitive=session.case_insensitive)
                          if e["kind"] == "file"), None)
            if entry is not None:
                found.setdefault((entry["path"], entry["deleted"]), entry)
        for row in list(index.db.execute(f"SELECT * FROM entries WHERE kind = 'file' AND size > 0 AND ({MBOX_NAMED})")):
            if folders is not None and not any(row["path"].lower().startswith(f.lower()) for f in folders):
                continue
            try:
                with contextlib.closing(files.stream(session.volume, session.disk, row)) as chunks:
                    begins = mbox.is_mbox(next(chunks, b""))
            except Exception:       # why it cannot be read is said where the stores are read, not here
                begins = True
            if begins:
                found.setdefault((row["path"], row["deleted"]), row)
    # a Maildir is a store by its folder; a message of one, named as PATH, is read as one and not as a store
    inside = {key for key, row in found.items() if key[0].rsplit("/", 2)[-2] in maildir.PARTS and not maildir.is_store(session, row)} if opts.path else set()
    boxes = maildir.asked(index, folders, [path for path, _ in inside])
    parts = {part for held, _ in boxes.values() for each in held.values() for part in each}
    found = {key: row for key, row in found.items() if key not in inside or key[0].rsplit("/", 1)[0] not in parts}
    # and those of .eml and .emlx files, one in each: a store is a folder of them
    single = {key for key, row in found.items() if key[0].lower().endswith(mailfiles.SUFFIXES) and not maildir.is_store(session, row)} if opts.path else set()
    loose, over = mailfiles.asked(index, folders, [path for path, _ in single], parts)
    found = {key: row for key, row in found.items() if key not in single}
    used = [0]                      # bytes of them read in this run
    readers: dict = {}              # store -> what reads it: a folder can be a Maildir and hold .eml files too
    for store, box in boxes.items():
        readers.setdefault(store, []).append(lambda bodies, store=store, box=box: maildir.read(session, store, *box, bodies, log, by_name))
    for store, numbers in loose.items():
        readers.setdefault(store, []).append(lambda bodies, store=store, numbers=numbers: mailfiles.read(session, store, numbers, used, bodies, log, by_name))
    # apart from `found`: a deleted folder can have the path of a file, and both are read
    stores = sorted([(key, row) for key, row in found.items()] + [((store, 0), tuple(each)) for store, each in readers.items()], key=lambda s: s[0])
    log(f"reading {len(stores)} mail store(s); libpff runs in a separate process")
    problems = [f"more than {mailfiles.MAX_FILES} .eml and .emlx files: the rest are not listed"] if over else []
    not_read, no_reader = [], []    # stores whose messages are missing; of them, Outlook's with no libpff here
    empty, owners = [], []          # stores read that hold no message; each store's own address and its basis
    oe_cache: dict = {}             # user -> (Outlook Express account addresses, NTUSER.DAT read)
    indexed: dict = {}          # Windows Search's messages on this volume, read once when a message is recovered

    def rows(result):
        messages = cut_short = 0
        per_store: list[dict] = []  # the summary's stores: one line each (the MCP server's round r1205, item 9)
        outlook: dict = {}          # subject (casefolded) -> [(submitted, delivered)] of every Outlook message listed
        # Each store numbered, in this order (sorted, so the same run numbers them alike): per_store gives the number,
        # a message can be named N#IDENTIFIER, and the per-store notes name "store N" rather than its whole path, which
        # filled a job's message (the MCP server's round r1216: 12 KB of a 13 KB status was paths)
        numbered: list = []
        kinds, from_owner = Counter(), Counter()
        unjudged = [0]
        for (path, deleted), row in stores:
            numbered.append(path)
            number = len(numbered)
            bodies = bool(getattr(opts, "bodies", False)) or bool(wanted)
            is_outlook = False
            try:
                box = row if isinstance(row, tuple) else None          # messages in files of their own: what reads them
                data = b"" if box else _ops._read_capped(session, row, mailstore.MAX_STORE)
                if not data and not box:
                    empty.append(path)      # an empty mbox: a folder with nothing in it
                    continue
                if box:
                    items, notes, failed = [], [], None
                    for read in box:
                        try:
                            some, said = read(bodies)
                        except ValueError as exc:       # none of its messages: the other reader's are given
                            failed = exc
                            notes.append(cli._printable(failed_because(exc)))
                            continue
                        items, notes = items + some, notes + said
                    if failed and not items:
                        raise failed
                elif mbox.is_mbox(data):
                    items, notes = mbox.read(data, "/".join(path.rsplit("/", 2)[-2:]), bodies)
                elif data.startswith(dbx.MAGIC):
                    items, notes = dbx.read(data, path.rsplit("/", 1)[-1][:-4], bodies)
                else:
                    is_outlook = True
                    store, items, notes = mailstore.read(data, bodies=bodies)
                    carved = pstcarve.as_messages(pstcarve.unaccounted(pstcarve.read(data, notes), items), bodies,
                                                  store.get("folders"))
                    if carved:
                        _cross_reference_search_index(session, carved, indexed, log)
                        mailstore.resolve_exchange(items + carved, notes)
                        notes.append(f"{len(carved)} message(s) recovered from the store's unused space, folder "
                                     f"(unused space): their property blocks, which no folder points to")
                        items = items + carved
            except Exception as exc:
                # a store Windows took out of the shadow copy as it made it (FilesNotToSnapshot's OutlookOST) is not a
                # damaged file (the cdexp MCP server's round r1109: libpff's "unsupported index node type: 0x00")
                from ..vssexclude import removed_from_snapshot

                why = None if isinstance(row, tuple) else removed_from_snapshot(session, row)      # of a file, not a Maildir
                problems.append(f"{cli._printable(path)}: not read: " + (
                    f"{why} (the reader said: {cli._printable(failed_because(exc))})" if why else
                    cli._printable(failed_because(exc))))
                not_read.append(path)
                if isinstance(exc, mailstore.ReaderMissing):
                    no_reader.append(path)
                continue
            problems.extend(f"store {number}: {cli._printable(n)}" for n in notes)
            if not items:
                empty.append(path)
            owner, basis = _ops._store_owner(items, path) if items else (None, None)
            owned = {owner} if owner else set()
            if items and path.lower().endswith((".dbx", ".mbx")) and not mbox.is_mbox(data):
                # Outlook Express: the accounts its user set up, mail and news, in place of the inference
                accounts, hive_path = _oe_accounts(session, shortcuts.user_of(path), oe_cache, problems)
                if accounts:
                    owned, owner = accounts, ", ".join(sorted(accounts))
                    basis = f"Outlook Express's accounts in {hive_path} (Internet Account Manager)"
            if owner:
                owners.append((number, owner, basis))
            if len(per_store) < MAX_STORES_SUMMARISED:
                times = [t for m in items for t in (m.get("delivered") or m.get("submitted"),)
                         if isinstance(t, int)]
                per_store.append({
                    "index": number, "store": path, "deleted": bool(deleted), "messages": len(items),
                    "folders": len({m.get("folder") for m in items}),
                    "orphans": sum(1 for m in items if m.get("orphan")),
                    "news": sum(1 for m in items if m.get("newsgroups")),
                    "first": _ns_text(min(times)) if times else None, "last": _ns_text(max(times)) if times else None,
                    "owner": owner})
            for m in items:
                messages += 1
                cut_short += bool(m.get("cut_short"))
                kinds["news" if m.get("newsgroups") else "mail"] += 1
                address = _mail_address(m) if owned else None
                from_owner["unknown" if address is None else "yes" if address in owned else "no"] += 1
                if not owned:
                    unjudged[0] += 1            # a store whose account is not known: none of its told either way
                # every message of the store goes to the index cross-check, asked for or not: compared with the
                # asked-for rows alone, every other message read as "only in Windows Search's index" (the MCP
                # server's round r1214: 13 such rows with `message` on the Data Leakage PC)
                if is_outlook:
                    outlook.setdefault((m.get("subject") or "").casefold(), []).append(
                        (m.get("submitted"), m.get("delivered")))
                if wanted:
                    # an identifier is a store's own (an mbox message's number restarts in each store): asked for
                    # alone it names that number in every store, and as STORE#ID in that store only (the MCP
                    # server's round r1214)
                    names = [str(name) for name in (m.get("identifier"), m.get("file_ref")) if name is not None]
                    key = next((wanted[k] for name in names for k in (f"{path}#{name}", f"{number}#{name}", name) if k in wanted), None)
                    if key is None:
                        continue        # --message: only the messages asked for, and no other message's text
                    matched.add(key)
                recipients = "; ".join(
                    f"{r.get('name') or ''} <{r.get('address') or ''}>" + (f" ({r['type']})" if r.get("type") else "")
                    for r in m.get("recipients") or [])

                def person(name, address):
                    return f"{name or ''} <{address}>".strip() if address else name

                def addressed(kind, m=m):     # sent mail has no headers: its own recipient rows, else Outlook's line
                    rows = [r for r in m.get("recipients") or [] if r.get("type") == kind]
                    if rows:
                        return "; ".join(filter(None, (person(r.get("name"), r.get("address")) for r in rows))) or None
                    return m.get(f"display_{kind}")
                header_from = m.get("header_from") or person(m.get("sender"), m.get("sender_address"))
                attachments = m.get("attachments") or []
                # the store's number, as summary.per_store's `index` and a message's N#IDENTIFIER give it (the MCP
                # server's round r1218: rows matched to per_store by their whole path only)
                yield {"store": path, "store_index": number, "user": _user_of(path),
                       "deleted": bool(deleted or m.get("file_deleted")),
                       "folder": m.get("folder"), "orphan": m.get("orphan"),
                       # why it is an orphan, in each store's terms (the MCP server's round r1217)
                       "orphan_basis": m.get("orphan_basis") if m.get("orphan") else None,
                       "kind": "news" if m.get("newsgroups") else "mail", "newsgroups": m.get("newsgroups"),
                       "subject": m.get("subject"),
                       "sender": m.get("sender"), "from": header_from,
                       # "" where one was looked for and none could be read; None where the store was not looked at so
                       "sender_address": m.get("sender_address"),
                       "to": m.get("header_to") or addressed("to"), "cc": m.get("header_cc") or addressed("cc"),
                       "date": m.get("header_date_utc"), "recipients": recipients or None,
                       "delivered": _ns_text(m.get("delivered")), "submitted": _ns_text(m.get("submitted")),
                       "created": _ns_text(m.get("created")), "modified": _ns_text(m.get("modified")),
                       "conversation_topic": m.get("conversation_topic"),
                       "attachments": "; ".join(f"{a.get('name')} ({a.get('size')} bytes{', ' + a['cut'] if a.get('cut') else ''})"
                                                for a in attachments)
                       or None, "attachment_count": None if m.get("attachments_unknown") else len(attachments),
                       # in the order of attachments; "-" for one not hashed (detached, deleted, or too large)
                       "attachment_sha256": "; ".join(a.get("sha256") or "-" for a in attachments) or None,
                       "attachment_mentioned": mailstore.attachment_mentioned(
                           m.get("note"), None if m.get("attachments_unknown") else len(attachments)),
                       # mbox only: attachments Thunderbird marks as deleted or detached here (the MCP server's
                       # round r1217: a Sent copy with none, stripped or sent without?)
                       "attachments_removed": m.get("attachments_removed"),
                       # mbox and .dbx: what parts this copy has (the MCP server's round r1225: whether a sent
                       # message had parts removed or never had any)
                       "mime_parts": m.get("mime_parts"),
                       "body_format": m.get("body_format"),
                       "body_length": m.get("body_length"), "body_preview": m.get("body_preview"),
                       "identifier": m.get("identifier"), "file_ref": m.get("file_ref"), "message_id": mailstore.message_id(m),
                       "from_owner": None if not owned or (address := _mail_address(m)) is None
                       else address in owned,
                       "filled_from_index": ", ".join(m.get("filled_from_index") or ()) or None,
                       "note": m.get("note"), "body": m.get("body"), "cut_short": m.get("cut_short"),
                       **{k: m[k] for k in codepages.GUESS if k in m}}
        # The folder the stores share, given once, each store named from it: Outlook Express keeps every folder of an
        # identity as a store of its own under one long path, which the note gave in full for each (the MCP server's
        # round r1217: 27 times on the Hacking Case). per_store and the rows keep the whole paths (a caller matches a
        # row's store to per_store's), with per_store_folder beside them for a shorter display
        import posixpath

        shared = None
        if len(numbered) > 1:
            try:
                shared = posixpath.commonpath([posixpath.dirname(p) for p in numbered])
            except ValueError:
                shared = None
            shared = shared if shared and shared != "/" else None

        def named(path: str) -> str:
            return posixpath.relpath(path, shared) if shared and path.startswith(shared + "/") else path
        result.summary.update(stores=len(stores), messages=messages, problems=len(problems),
                              stores_not_read=len(not_read), empty_stores=len(empty), per_store=per_store,
                              **({"per_store_folder": shared} if shared else {}),
                              kinds=dict(kinds), from_owner=dict(from_owner))
        if owners:
            # the headline first: how many the owner sent, of how many (the MCP server's round r1220: 2,035 rows,
            # mostly news headers, to see whether the user posted anything; from_owner's counts helped, a line saying
            # it outright would be clearer)
            result.summary["sent_by_owner"] = from_owner.get("yes", 0)
            judged = sum(from_owner.values()) - unjudged[0]
            result.notes.insert(0, f"sent by the stores' own account: {from_owner.get('yes', 0)} of {judged} "
                                   f"message(s) in stores whose account is known ({from_owner.get('no', 0)} from "
                                   f"others, {from_owner.get('unknown', 0) - unjudged[0]} with no sender to tell"
                                   + (f"; {messages - judged} more in stores whose account is not" if messages > judged
                                      else "") + "; from_owner, inferred per store)")
        if numbered:
            # the numbers as a field, the note short: a client cut the list out of the note's words to keep its status
            # message short (the MCP server's list of notes it matched by their words, 2026-12-19); the command line
            # prints the list from the field (cli.cmd_mail)
            result.summary["store_numbers"] = [{"number": n, "store": named(p)}
                                               for n, p in enumerate(numbered[:MAX_STORES_SUMMARISED], 1)]
            result.notes.append(f"{len(numbered)} store(s) numbered (summary.store_numbers, as per_store's index; name a "
                                f"message N#IDENTIFIER)"
                                + (f", in {cli._printable(shared)} (per_store_folder)" if shared else ""))
        if len(stores) > MAX_STORES_SUMMARISED:
            result.notes.append(f"per_store lists the first {MAX_STORES_SUMMARISED} stores read of {len(stores)}")
        unread_clients = {}
        if not opts.path:           # the whole volume searched: say what other mail programs left, which is not read
            for what, patterns in UNREAD_MAIL:
                where = " OR ".join("name LIKE ?" for _ in patterns)
                found_there = list(index.db.execute(
                    f"SELECT path, deleted, size FROM entries WHERE kind = 'file' AND ({where}) LIMIT 100001", patterns))
                if ".mbx" in what:          # of these, the ones that begin as an mbox are read
                    read_here = {key for key, _ in stores}
                    found_there = [r for r in found_there if (r["path"], r["deleted"]) not in read_here and r["size"]]
                hits, gone = [r["path"] for r in found_there], sum(1 for r in found_there if r["deleted"])
                if hits:
                    unread_clients[what] = len(hits)
                    folders = list(dict.fromkeys(h.rsplit("/", 1)[0] or "/" for h in hits))
                    result.notes.append(f"not read: {what}, {len(hits) if len(hits) <= 100000 else 'more than 100000'} "
                                        f"file(s){f' ({gone} deleted)' if gone else ''}, in {cli._printable(', '.join(folders[:3]))}"
                                        + (f" and {len(folders) - 3} other folder(s)" if len(folders) > 3 else "")
                                        + ": mail does not parse them")
            # Forté Agent (news and mail; the Hacking Case laptop's newsreader): AGENT.INI with GROUPS.DAT in its Data
            # folder, and numbered .DAT and .IDX files there (the MCP server's eval round r1104: two runs saw it in
            # the files, and clients_not_read said nothing)
            agent_dirs = []
            for found_ini in index.db.execute("SELECT parent_path FROM entries WHERE kind = 'file' AND deleted = 0 AND "
                                              "name = 'agent.ini' COLLATE NOCASE LIMIT 1000"):
                folder_path = found_ini["parent_path"] or "/"
                stored = index.db.execute("SELECT count(*) AS n FROM entries WHERE kind = 'file' AND deleted = 0 AND "
                                          "parent_path = ? AND lower(name) LIKE '%.dat'", (folder_path,)).fetchone()
                groups = index.db.execute("SELECT 1 FROM entries WHERE kind = 'file' AND parent_path = ? AND "
                                          "name = 'groups.dat' COLLATE NOCASE LIMIT 1", (folder_path,)).fetchone()
                if groups is not None:
                    agent_dirs.append((folder_path, stored["n"] if stored else 0))
            if agent_dirs:
                what = "Forté Agent (news and mail: AGENT.INI, GROUPS.DAT and numbered .DAT and .IDX files)"
                unread_clients[what] = sum(n for _, n in agent_dirs)
                result.notes.append(f"not read here: {what}, {unread_clients[what]} .DAT file(s), in "
                                    + ", ".join(cli._printable(p) for p, _ in agent_dirs[:3])
                                    + ": its news (account, subscribed groups, articles) is read by forte-agent")
        result.summary["clients_not_read"] = unread_clients
        if no_reader:
            result.summary["missing_readers"] = ["libpff-python"]
        if outlook:
            only = _indexed_only(session, outlook, indexed, log)
            if only is not None:
                result.summary["indexed_only"] = len(only)
                for item in only:
                    if wanted and str(item.get("url")) not in wanted:
                        continue        # --message: an index-only row is listed only when it is the one asked for
                    if wanted:
                        matched.add(str(item.get("url")))
                    yield _indexed_only_row(item.get("database") or indexed["path"], item)
                if only:
                    result.notes.append(
                        f"Windows Search's index ({cli._printable(indexed['path'])}) holds {len(only)} Outlook "
                        f"message(s) that match none in the stores (by subject and sent or received time, within "
                        f"{MATCH_SECONDS} s): listed last, their store the index and their note \"only in Windows "
                        f"Search's index\". `cdexp search-index` gives all the index holds of them")
                other = indexed.get("other") or {}
                result.summary["indexed_other"] = other
                if other:
                    result.notes.append(
                        f"Windows Search's index also holds {sum(other.values())} Outlook item(s) of other kinds, "
                        f"which mail does not list and so cannot compare with the stores: "
                        + ", ".join(f"{kind} {n}" for kind, n in other.items())
                        + ". `cdexp search-index` lists them")
        if indexed:
            result.summary["search_index"] = indexed.get("path")
            result.notes.extend(indexed.get("notes") or [])
        elif unasked := _index_there(session):
            result.notes.append(f"Windows Search's index not looked at, as no Outlook message is listed to compare with it: "
                                f"{unasked}. `cdexp search-index` lists the messages it holds")
        if wanted:     # after the index's rows, which can be asked for too
            asked = sorted(set(wanted.values()))
            result.summary["messages_asked"] = asked
            result.notes.append(f"--message: only the rows whose identifier is {', '.join(asked)}, each with "
                                f"its whole body; an identifier is a store's own (a PST node, an mbox message's "
                                f"number), so name one message as STORE#IDENTIFIER or N#IDENTIFIER (N its store's "
                                f"number in per_store), or give the store as PATH"
                                + (f"; not found: {', '.join(sorted(set(asked) - matched))}" if set(asked) - matched else ""))
        # news counted apart from mail in the headline, as in summary.kinds (the MCP server's round r1224: an XP case's
        # Outlook Express held mostly news headers, which the one total hid)
        split = f" ({kinds['mail']} mail, {kinds['news']} news)" if kinds.get("news") else ""
        result.notes.append(f"{len(stores)} mail store(s), {messages} message(s){split}; times are UTC (delivered, "
                            f"submitted, created, modified from the store; date from the transport headers); "
                            f"from, to and cc are the transport headers' where a message has them (received mail), "
                            f"else the message's own sender and recipients (sent and draft mail have no headers); "
                            f"orphan items are messages libpff found outside every folder (deleted), or messages "
                            f"an mbox file marks deleted (Thunderbird's X-Mozilla-Status) but still holds")
        result.notes.extend(_ops.not_read_paths(session, missing))
        if empty:
            result.notes.append(f"{len(empty)} mail store(s) read that hold no message: "
                                + ", ".join(cli._printable(p) for p in empty[:50])
                                + (f" and {len(empty) - 50} more" if len(empty) > 50 else ""))
        if owners:
            # stores of one owner and basis in one line, by their numbers: each store's line repeated the basis's
            # whole path (13 times on the Hacking Case: the MCP server's round r1218)
            grouped: dict = {}
            for number, owner, basis in owners:
                grouped.setdefault((owner, basis), []).append(number)
            result.notes.append("from_owner: whether a message's sender is the store's own account, inferred per "
                                "store (null where none could be): " + "; ".join(
                                    f"{'stores' if len(numbers) > 1 else 'store'} {_number_ranges(numbers)}: "
                                    f"{cli._printable(owner)}, from {basis}"
                                    for (owner, basis), numbers in list(grouped.items())[:50]))
        result.notes.extend(problems)
        if cut_short:
            result.summary["cut_short"] = cut_short
            result.notes.insert(0, f"{cut_short} message(s) cut short, not whole: the size, SHA-256 or body given is of "
                                   f"what is there, not of the whole file or message (cut_short says of what, and why)")
        if not_read:      # evidence left out is said first, not as one note among many
            result.notes.insert(0, f"{len(not_read)} of {len(stores)} mail store(s) not read: their messages are "
                                   f"missing from these results (the notes below name each store and why)"
                                   + (f"; {len(no_reader)} of them Outlook stores, because libpff-python is not "
                                      f'installed: pip install -e ".[mail]" in the checkout and run it again'
                                      if no_reader else ""))

    result = _simple_result("mail", MAIL_COLUMNS, rows)
    return norows.explained(session, result, lambda: [
        Looked("mail stores", len(stores), problems, result.summary.get("messages", 0), missing=missing,
               places=opts.path or None, asked="the messages named" if wanted else None),
        *(Looked(what, n, ["mail does not read them"]) for what, n in result.summary["clients_not_read"].items())])


def run_mail_diff(a, b, opts, log) -> Result:
    """Two volumes' mail (run_mail on each: Outlook, Outlook Express, mbox), compared message by message: by
    Message-ID, else by subject, sender and time. Each message added, removed, moved (its stores or folders differ) or
    deleted (live in A, only an orphaned or deleted copy in B); the unchanged counted (the cdexp MCP server's
    carried-over ask: mail diff by Message-ID)."""
    import argparse

    side_opts = argparse.Namespace(**{**vars(opts), "bodies": False})
    sides, said = [], []
    for name, session in (("A", a), ("B", b)):
        log(f"reading side {name}'s mail")
        result = _ops.run_mail(session, side_opts, log)
        messages: dict = {}
        for count, row in enumerate(result.rows):
            if count >= MAX_MAIL_DIFF_MESSAGES:
                said.append(f"{name}: more than {MAX_MAIL_DIFF_MESSAGES} messages: the rest are not compared")
                break
            if row.get("kind") not in ("mail", "news") or row.get("store") is None:
                continue
            ident = row.get("message_id")
            key = ("id", ident) if ident else ("guess", ((row.get("subject") or "").strip().casefold(),
                                                         (row.get("from") or row.get("sender") or "").casefold(),
                                                         row.get("date") or row.get("submitted") or row.get("delivered")))
            messages.setdefault(key, []).append(row)
        sides.append(messages)
        said += [f"{name}: {n}" for n in result.notes]
        if result.summary.get("stores_not_read"):
            said.insert(0, f"{name}: {result.summary['stores_not_read']} mail store(s) not read: their messages are "
                           f"missing from this comparison (the notes from {name} below say which and why)")

    def where(rows) -> str:
        # which "deleted": the mail analysis's `deleted` is the store file's, and a message deleted in its folder
        # (or left outside every folder) is its `orphan`; one word for both read as a disagreement with the mail
        # rows (the MCP server's round r1112: a Drafts copy "(deleted)" beside `deleted: false`)
        def mark(r) -> str:
            if r.get("orphan"):
                return " (deleted: the message is marked deleted in its folder or is outside every folder; " \
                       "`orphan` in the mail rows)"
            return " (deleted: the store file is a deleted one)" if r.get("deleted") else ""
        return "; ".join(sorted({f"{r['store']} :: {r.get('folder') or ''}" + mark(r) for r in rows}))

    def live(rows) -> bool:
        return any(not r.get("deleted") and not r.get("orphan") for r in rows)

    counts = {c: 0 for c in ("added", "removed", "moved", "deleted", "unchanged")}

    def rows(result):
        old, new = sides
        for key in sorted(set(old) | set(new), key=lambda k: (k[0], str(k[1]))):
            in_a, in_b = old.get(key, []), new.get(key, [])
            first = (in_a or in_b)[0]
            if in_a and not in_b:
                change, detail = "removed", "in A, not in B"
            elif in_b and not in_a:
                change, detail = "added", "in B, not in A"
            elif live(in_a) and not live(in_b):
                change, detail = "deleted", "live in A; in B only as a deleted or orphaned copy"
            elif where(in_a) != where(in_b):
                change, detail = "moved", "in both, in other stores or folders"
            else:
                counts["unchanged"] += 1
                continue
            counts[change] += 1
            yield {"change": change, "message_id": key[1] if key[0] == "id" else None,
                   "matched_by": "Message-ID" if key[0] == "id" else "subject, sender and time (no Message-ID)",
                   "subject": first.get("subject"), "from": first.get("from") or first.get("sender"),
                   "date": first.get("date") or first.get("submitted") or first.get("delivered"),
                   "in_a": where(in_a) or None, "in_b": where(in_b) or None, "detail": detail}
        result.summary.update(counts, a=len(old), b=len(new))
        result.notes.append(f"messages compared: {len(old)} in A, {len(new)} in B; {counts['added']} added, "
                            f"{counts['removed']} removed, {counts['moved']} moved, {counts['deleted']} deleted, "
                            f"{counts['unchanged']} unchanged (not listed). Matched by Message-ID (Outlook's own "
                            f"property, else the transport headers'); a message with none by subject, sender and "
                            f"time, which matched_by says. in_a and in_b give each copy's store :: folder")
        result.notes.extend(said)

    return _simple_result("mail-diff", MAIL_DIFF_COLUMNS, rows)
