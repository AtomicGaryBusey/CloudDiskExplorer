"""Explorer's most-recently-used lists in a user's NTUSER.DAT, and its disc burning setting.

Each list is a key whose values are its entries, ordered most recent first by an MRUListEx value (32-bit slot
numbers ended by 0xFFFFFFFF) or, in older lists, an MRUList value (one letter per value); the key's last-written
time is when its most recent entry was added or moved to the front. Under Software\\Microsoft\\Windows\\
CurrentVersion\\Explorer:

- WordWheelQuery: what the user typed in Explorer's search box (Windows 7 on), each value a UTF-16 string.
- TypedPaths: what the user typed in Explorer's address bar (url1 the most recent).
- RunMRU: what the user ran from the Run dialog (each ends in "\\1").
- RecentDocs: the documents and folders the user opened, and per extension (.docx, ...); each value the name in
  UTF-16, then the shell item of the shortcut Windows made in Recent.
- ComDlg32\\OpenSavePidlMRU (per extension, and *): the files chosen in Open and Save dialogs, each a shell item list;
  ComDlg32\\LastVisitedPidlMRU: the program, in UTF-16, then the folder it last used, as a shell item list. Windows
  XP's OpenSaveMRU and LastVisitedMRU keep plain strings.
- CD Burning: DefaultToMastered says how Windows burns a disc unless asked otherwise: 1 with a CD/DVD player
  (mastered), 0 like a USB flash drive (the Live File System); CD Recorder Drive names the writer. The key's
  last-written time is when one of its values was last written: the setting, the writer, or another.

Software\\Microsoft\\Internet Explorer\\TypedURLs (url1 the most recent) is listed too.

Microsoft Office's own lists, under Software\\Microsoft\\Office\\VERSION\\APP: File MRU (the documents opened) and
Place MRU (their folders), and from Office 2013 on the same per signed-in account under User MRU\\ACCOUNT. Each value
"Item N" (Item 1 the most recent) is the path after a "*", with fields before it in brackets: [T...] the time it was
last opened, a FILETIME in hex (UTC), given as `opened`; [F...] and [O...] flags, kept in the note as recorded. Office
2007 kept the path alone.
"""

from __future__ import annotations

import re
import struct

from . import registry, shellitems

EXPLORER = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer"
MAX_ENTRIES = 10_000
MAX_KEYS = 512


def _key(hive, path, notes: list | None = None):
    try:
        return registry.open_path(hive, path, notes)
    except Exception:
        return None


def _written(key):
    from . import registry

    try:
        return registry.key_written_ns(key)
    except Exception:
        return None


def _value(key, name):
    try:
        return registry.value(key, name)
    except Exception:
        return None


def _mru_ex(key) -> list[str]:
    raw = _value(key, "MRUListEx")
    if not isinstance(raw, (bytes, bytearray)):
        return []
    slots = [v for (v,) in struct.iter_unpack("<I", bytes(raw[:len(raw) // 4 * 4]))]
    return [str(s) for s in (slots[:slots.index(0xFFFFFFFF)] if 0xFFFFFFFF in slots else slots)][:MAX_ENTRIES]


def _utf16_prefix(raw) -> tuple[str | None, bytes]:
    """A UTF-16 string ended by a NUL at the start of `raw`, and what follows it."""
    raw = bytes(raw)
    for at in range(0, len(raw) - 1, 2):
        if raw[at:at + 2] == b"\x00\x00":
            return raw[:at].decode("utf-16-le", "replace") or None, raw[at + 2:]
    return raw.decode("utf-16-le", "replace") or None, b""


def _items_path(raw) -> tuple[str | None, str | None]:
    """(a shell item list's path, what its items could not be read for)"""
    try:
        items = list(shellitems.parse_shell_item_list(bytes(raw)))
        return shellitems.path_of(items) or None, "; ".join(i.problem for i in items if i.problem) or None
    except Exception as exc:
        return None, f"its shell items could not be read ({type(exc).__name__})"


def _folder(list_name: str, rest: bytes) -> tuple[str | None, str | None]:
    """The folder after the program in a LastVisited list, and a note on it: Windows XP's LastVisitedMRU keeps it as a
    UTF-16 string
    ("C:\\Documents and Settings\\Mr. Evil\\Desktop" on the Hacking Case, read as shell items before, which gave
    "<UNKNOWN ... type=0x3a>": the 0x3A was the string's colon), LastVisitedPidlMRU as a shell item list. A string
    is taken where the value has one, ended by a NUL with nothing but padding after it and no control character in
    it; else the bytes are read as shell items."""
    if list_name == "LastVisitedMRU":
        text, after = _utf16_prefix(rest)
        if text and not after.strip(b"\x00") and not any(ord(c) < 32 or c == "\ufffd" for c in text):
            return text, None
    return _items_path(rest)


def _row(list_name, key_path, key, position, value_name, text, target=None, note=None, opened=None):
    return {"list": list_name, "key": key_path, "position": position, "value": value_name, "text": text,
            "target": target, "key_written": _written(key), "opened": opened, "note": note}


def _ordered(key, order):
    try:
        found = registry.values(key)      # read once, not once a slot (the commit security review of a0143b3)
    except Exception:
        return
    for position, name in enumerate(order):
        raw = found.get(name)
        if raw is not None:
            yield position, name, raw


def entries(hive):
    """Each entry of each list the hive holds, as a dict (list, key, position, value, text, target, key_written,
    note)."""
    count = 0

    def bounded(rows):
        nonlocal count
        for row in rows:
            count += 1
            if count > MAX_ENTRIES:
                return
            yield row

    path = f"{EXPLORER}\\WordWheelQuery"
    key = _key(hive, path)
    if key is not None:
        yield from bounded(_row("WordWheelQuery", path, key, p, n, _utf16_prefix(raw)[0] if isinstance(raw, bytes)
                                else str(raw))
                           for p, n, raw in _ordered(key, _mru_ex(key)))
    for list_name, path in (("TypedPaths", f"{EXPLORER}\\TypedPaths"),
                            ("TypedURLs", "Software\\Microsoft\\Internet Explorer\\TypedURLs")):
        key = _key(hive, path)
        if key is not None:
            names = [f"url{i}" for i in range(1, 51)]
            yield from bounded(_row(list_name, path, key, p, n, str(raw))
                               for p, n, raw in _ordered(key, names) if isinstance(raw, str))
    path = f"{EXPLORER}\\RunMRU"
    key = _key(hive, path)
    if key is not None:
        order = list(str(_value(key, "MRUList") or ""))[:MAX_ENTRIES]
        yield from bounded(_row("RunMRU", path, key, p, n, str(raw)[:-2] if str(raw).endswith("\\1") else str(raw))
                           for p, n, raw in _ordered(key, order))
    yield from bounded(_recent_docs(hive))
    yield from bounded(_dialogs(hive))
    yield from bounded(_office(hive))
    path = f"{EXPLORER}\\CD Burning"
    key = _key(hive, path)
    if key is not None:
        mastered = _value(key, "DefaultToMastered")
        if isinstance(mastered, int):
            text = {1: "with a CD/DVD player (mastered)", 0: "like a USB flash drive (Live File System)"}.get(
                mastered, f"unknown ({mastered})")
            yield _row("CD Burning", path, key, None, "DefaultToMastered", f"burn {text}", None,
                       "how Windows burns a disc unless asked; key_written is when a value of the key was last written")
        drive = _value(key, "CD Recorder Drive")
        if isinstance(drive, str):
            yield _row("CD Burning", path, key, None, "CD Recorder Drive", drive, None, 
                       "the disc writer Windows is set to burn with (a setting, not a record that it burned)")


def _recent_docs(hive):
    base = f"{EXPLORER}\\RecentDocs"
    root = _key(hive, base)
    if root is None:
        return
    keys = [(base, root)]
    try:
        for sub in list(root.subkeys())[:MAX_KEYS]:
            keys.append((f"{base}\\{sub.name}", sub))
    except Exception:
        pass
    for path, key in keys:
        for position, name, raw in _ordered(key, _mru_ex(key)):
            if not isinstance(raw, (bytes, bytearray)):
                continue
            text, rest = _utf16_prefix(raw)
            yield _row("RecentDocs", path, key, position, name, text, *(_items_path(rest[:4096]) if rest else ()))


def _dialogs(hive):
    base = f"{EXPLORER}\\ComDlg32"
    for list_name in ("OpenSavePidlMRU", "OpenSaveMRU"):
        root = _key(hive, f"{base}\\{list_name}")
        if root is None:
            continue
        keys = []
        try:
            keys = [(f"{base}\\{list_name}\\{sub.name}", sub) for sub in list(root.subkeys())[:MAX_KEYS]]
        except Exception:
            pass
        for path, key in keys:
            order = _mru_ex(key) or list(str(_value(key, "MRUList") or ""))
            for position, name, raw in _ordered(key, order):
                if isinstance(raw, (bytes, bytearray)):
                    text, note = _items_path(raw)
                    yield _row(list_name, path, key, position, name, text, note=note)
                else:
                    yield _row(list_name, path, key, position, name, str(raw))
    for list_name in ("LastVisitedPidlMRU", "LastVisitedMRU"):
        path = f"{base}\\{list_name}"
        key = _key(hive, path)
        if key is None:
            continue
        order = _mru_ex(key) or list(str(_value(key, "MRUList") or ""))
        for position, name, raw in _ordered(key, order):
            if isinstance(raw, (bytes, bytearray)):
                program, rest = _utf16_prefix(raw)
                yield _row(list_name, path, key, position, name, program, *(_folder(list_name, rest) if rest else ()))
            else:
                yield _row(list_name, path, key, position, name, str(raw))


OFFICE = "Software\\Microsoft\\Office"
OFFICE_ITEM = re.compile(r"^((?:\[[A-Za-z][0-9A-Fa-f]{1,16}\])*)\*(.*)$", re.S)
MAX_OFFICE_ITEMS = 1000      # values "Item N" read from one list


def office_item(raw: str) -> tuple[str, int | None, str | None]:
    """(path, last opened as UTC ns or None, the bracketed fields as recorded or None) of an Office MRU value: Office
    2010 on write "[F00000000][T01D06717F2C7B8C0][O00000000]*C:\\path", Office 2007 the path alone."""
    found = OFFICE_ITEM.match(raw)
    if not found:
        return raw, None, None
    fields, path = found.group(1), found.group(2)
    opened = None
    stamp = re.search(r"\[T([0-9A-Fa-f]{16})\]", fields)
    if stamp:
        filetime = int(stamp.group(1), 16)
        if 116_444_736_000_000_000 <= filetime < 2_650_467_744_000_000_000:     # 1970 to 9999: a clock can show it
            opened = (filetime - 116_444_736_000_000_000) * 100
    return path, opened, fields or None


def _office_lists(hive):
    """(list name, key path, key) of each Office File MRU and Place MRU the hive holds."""
    root = _key(hive, OFFICE)
    if root is None:
        return
    try:
        versions = list(root.subkeys())[:MAX_KEYS]
    except Exception:
        return
    for version in versions:
        if not re.fullmatch(r"\d+\.\d+", version.name):
            continue
        try:
            apps = list(version.subkeys())[:MAX_KEYS]
        except Exception:
            continue
        for app in apps:
            base = f"{OFFICE}\\{version.name}\\{app.name}"
            places = [(base, app)]
            users = _key(hive, f"{base}\\User MRU")
            if users is not None:
                try:
                    places += [(f"{base}\\User MRU\\{u.name}", u) for u in list(users.subkeys())[:MAX_KEYS]]
                except Exception:
                    pass
            for where, _ in places:
                for kind in ("File MRU", "Place MRU"):
                    key = _key(hive, f"{where}\\{kind}")
                    if key is not None:
                        account = where.rsplit("\\", 1)[1] if "\\User MRU\\" in where else None
                        name = f"Office {kind} ({app.name} {version.name}" + (f", {account})" if account else ")")
                        yield name, f"{where}\\{kind}", key


def _office(hive):
    """Office's File MRU and Place MRU entries, Item 1 (the most recent) at position 0."""
    for list_name, path, key in _office_lists(hive):
        try:
            found = registry.values(key)
        except Exception:
            continue
        items = sorted((int(m.group(1)), name) for name in found
                       if (m := re.fullmatch(r"Item (\d{1,6})", name, re.I)))[:MAX_OFFICE_ITEMS]
        for number, name in items:
            raw = found.get(name)
            if not isinstance(raw, str):
                continue
            text, opened, fields = office_item(raw)
            yield _row(list_name, path, key, number - 1, name, text, None,
                       f"recorded as {fields}" if fields else None, opened)
