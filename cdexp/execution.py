"""Program execution evidence in the Windows registry: UserAssist, Shimcache (AppCompatCache) and Amcache.hve.

- UserAssist (each user's NTUSER.DAT, Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{GUID}\\
  Count): what Explorer started for that user (programs, shortcuts, Control Panel items), the name ROT13-encoded.
  Version 3 values (Windows 2000 to 2003, 16 bytes): session, count, last run (FILETIME); the count starts at 5,
  so the run count is count - 5. Version 5 values (Windows 7 on, 72 bytes): run count at 4, focus count at 8, focus
  time in ms at 12, last run at 60.
- Shimcache (SYSTEM, ControlSetNNN\\Control\\Session Manager\\AppCompatCache, or AppCompatibility on XP): the files
  Windows checked for compatibility shims, most recent first, with each file's last-modified time (from its $SI,
  not when it ran). The order is the evidence: Windows writes the cache at shutdown, newest entry first.
- Amcache.hve (Windows 8 on, and 7 with updates): InventoryApplicationFile (Windows 10 1709 on) and the older
  Root\\File\\{volume}\\{file} keys: the full path, the SHA-1 of the file's first 31,457,280 bytes (stored with
  four leading zeros, removed here), the size, the PE link date and when the key was written.

The Shimcache parser is ported from dissect.target's `ShimCache(fh, ntversion)` (Copyright (c) Fox-IT,
https://www.fox-it.com; AGPL-3.0-or-later), https://github.com/fox-it/dissect.target/blob/
b983c57245d9e5c09822a59ebe29f0311827205d/dissect/target/plugins/os/windows/regf/shimcache.py (commit b983c57245d9,
2026-10-20): the same signatures, header sizes and entry layouts, written as struct offsets, with the Target and
record wiring dropped. Added here: Windows XP 32-bit's format (0xDEADBEEF: 400-byte header with the LRU order, 552-
byte entries), Windows 7 32-bit's 32-byte entries (upstream reads every NT 6.1 cache as 64-bit), Windows 8.0's "00ts"
entries, and caps on every count and offset. The UserAssist layouts are those of dissect.target's
regf/userassist.py at the same commit.

Hives are opened with their transaction logs replayed (registry.open_hive, through timezone.load_hive).
"""

from __future__ import annotations

import codecs
import struct
import zlib

from . import bounded
from . import registry, timezone

FILETIME_EPOCH = 116_444_736_000_000_000
USERASSIST = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist"
MAX_ENTRIES = 100_000        # rows per hive at most
MAX_SHIM_ENTRIES = 4096      # Windows keeps 96 (XP) to 1,024 entries
MAX_USER_HIVES = 256
MAX_AMCACHE = 16

MAGIC_XP = 0xDEADBEEF
MAGIC_NT52 = 0xBADC0FFE     # Windows Server 2003, XP 64-bit, Vista
MAGIC_NT61 = 0xBADC0FEE     # Windows 7, Server 2008 R2
MAGIC_WIN8 = (b"00ts", b"10ts")   # entry signatures: Windows 8.0, 8.1 and 10 on


class ExecutionError(ValueError):
    pass


def filetime(value: int) -> int | None:
    if not value or value < FILETIME_EPOCH // 2 or value >= 0x7FFFFFFFFFFFFFFF:
        return None
    return (value - FILETIME_EPOCH) * 100


def _utf16(raw: bytes) -> str:
    return raw.decode("utf-16-le", "replace").split("\0", 1)[0]


# -- UserAssist -------------------------------------------------------------------------------------------

def userassist_value(data: bytes) -> dict | None:
    """{run_count, focus_count, focus_time_ms, last_run, format} of one UserAssist value, or None for a value of
    another size (XP's UEME_CTLSESSION and the like)."""
    if len(data) == 16:
        session, count, last = struct.unpack_from("<IIQ", data)
        # A count under 5 is not one Windows' start at 5 explains (70 of 122 on the Hacking Case's XP hive, mostly
        # 2): no run count is made of it; stored_count keeps it (the MCP server's round r1218)
        return {"run_count": count - 5 if count >= 5 else None, "focus_count": None, "focus_time_ms": None,
                "last_run": filetime(last), "format": "version 3", "session": session, "stored_count": count}
    if len(data) == 72:
        count, focus, focus_ms = struct.unpack_from("<III", data, 4)
        last, = struct.unpack_from("<Q", data, 60)
        return {"run_count": count, "focus_count": focus, "focus_time_ms": focus_ms, "last_run": filetime(last),
                "format": "version 5", "session": None, "stored_count": count}
    return None


def userassist(hive) -> tuple[list[dict], list[str]]:
    """(entries, notes) of one NTUSER.DAT hive."""
    entries, notes = [], []
    try:
        root = registry.open_path(hive, USERASSIST, notes)
        guids = list(root.subkeys())
    except Exception:
        return entries, [f"no {USERASSIST} key"]
    for guid in guids:
        try:
            count_key = registry.child(guid, "Count", notes)
            values = list(count_key.values())
        except Exception:
            continue
        written = registry.key_written_ns(count_key)
        for value in values:
            if len(entries) >= MAX_ENTRIES:
                notes.append(f"more than {MAX_ENTRIES} UserAssist values: only the first {MAX_ENTRIES} listed")
                return entries, notes
            try:
                data = value.value
            except Exception:
                notes.append(f"{guid.name}: value {value.name!r} cannot be read")
                continue
            decoded = userassist_value(data) if isinstance(data, (bytes, bytearray)) else None
            if decoded is None:
                continue
            entries.append({"path": codecs.decode(value.name, "rot-13"), "key": f"{USERASSIST}\\{guid.name}\\Count",
                            "written": written, **decoded})
    return entries, notes


# -- Shimcache --------------------------------------------------------------------------------------------

def _entry(position, path, modified, size=None, note=None):
    return {"position": position, "path": path, "last_modified": modified, "size": size, "note": note}


def _shim_xp(data: bytes) -> tuple[str, list[dict]]:
    count, = struct.unpack_from("<I", data, 8)
    if count > 96 or len(data) < 0x190 + count * 552:
        raise ExecutionError(f"Windows XP cache of {count} entries does not fit its {len(data)} bytes")
    lru = list(struct.unpack_from("<96i", data, 0x10))[:count]
    order = lru if sorted(lru) == list(range(count)) else list(range(count))
    found = []
    for position, slot in enumerate(order):
        at = 0x190 + slot * 552
        modified, size, _updated = struct.unpack_from("<QQQ", data, at + 528)
        name, note = _utf16(data[at:at + 528]), None
        if not name and any(data[at + 2:at + 528]):
            # Its first character zeroed and the rest of its name still there, its times and size zero (the MCP
            # server's round r1218: two Hacking Case rows with an empty path were WinPcap's npf_mgm.exe and
            # daemon_mgm.exe, "\??\C:\..." with the first backslash zeroed): the name read on, and said
            name = _utf16(data[at + 2:at + 528])
            note = ("its first character is zero, the rest of the name read after it"
                    + (", and no time or size is recorded" if not modified and not size else ""))
        found.append(_entry(position, name, filetime(modified), size, note))
    return "Windows XP (32-bit)", found


def _shim_nt(data: bytes, magic: int) -> tuple[str, list[dict]]:
    count, = struct.unpack_from("<I", data, 4)
    first = 8 if magic == MAGIC_NT52 else 0x80
    if count > MAX_SHIM_ENTRIES:
        raise ExecutionError(f"{count} entries: more than any cache holds")
    if len(data) < first + 8:
        return ("Windows Vista/2003" if magic == MAGIC_NT52 else "Windows 7"), []
    wide = struct.unpack_from("<I", data, first + 4)[0] == 0      # 64-bit: padding before an 8-byte offset
    if magic == MAGIC_NT52:
        size, what = (32, "Windows Vista/2003 (64-bit)") if wide else (24, "Windows Vista/2003 (32-bit)")
    else:
        size, what = (48, "Windows 7 (64-bit)") if wide else (32, "Windows 7 (32-bit)")
    found = []
    for position in range(count):
        at = first + position * size
        if at + size > len(data):
            raise ExecutionError(f"entry {position} runs past the end of the value")
        length, = struct.unpack_from("<H", data, at)
        offset, modified = struct.unpack_from("<QQ", data, at + 8) if wide else struct.unpack_from("<IQ", data, at + 4)
        if offset + length > len(data):
            found.append(_entry(position, None, filetime(modified), note="its path runs past the end of the value"))
            continue
        found.append(_entry(position, _utf16(data[offset:offset + length]), filetime(modified)))
    return what, found


def _shim_win8(data: bytes, first: int, what: str) -> tuple[str, list[dict]]:
    found, at = [], first
    while at + 12 <= len(data) and len(found) < MAX_SHIM_ENTRIES:
        magic, crc, length = struct.unpack_from("<4sII", data, at)
        if magic not in MAGIC_WIN8:
            break
        body = data[at + 12:at + 12 + length]
        if len(body) < length:
            found.append(_entry(len(found), None, None, note="entry cut short at the end of the value"))
            break
        note = None if zlib.crc32(body) == crc else "CRC32 mismatch"
        try:
            path_len, = struct.unpack_from("<H", body, 0)
            path = _utf16(body[2:2 + path_len])
            cursor = 2 + path_len
            if what.startswith("Windows 8"):
                pkg_len, = struct.unpack_from("<H", body, cursor)
                package = _utf16(body[cursor + 2:cursor + 2 + pkg_len])
                cursor += 2 + pkg_len + 8                 # flags, then a second set of flags
                path = path or package
            modified, = struct.unpack_from("<Q", body, cursor)
            found.append(_entry(len(found), path, filetime(modified), note=note))
        except struct.error:
            found.append(_entry(len(found), None, None, note="entry too short for its fields"))
        at += 12 + length
    return what, found


def shimcache(data: bytes) -> tuple[str, list[dict]]:
    """(the format, the entries in the cache's order) of an AppCompatCache value. Raises ExecutionError."""
    if len(data) < 8:
        raise ExecutionError("too short for a Shimcache")
    magic, = struct.unpack_from("<I", data, 0)
    try:
        if magic == MAGIC_XP:
            return _shim_xp(data)
        if magic in (MAGIC_NT52, MAGIC_NT61):
            return _shim_nt(data, magic)
        if magic in (0x30, 0x34) and data[magic:magic + 4] == b"10ts":
            return _shim_win8(data, magic, "Windows 10/11")
        if len(data) >= 0x84 and data[0x80:0x84] in MAGIC_WIN8:
            return _shim_win8(data, 0x80, "Windows 8.0" if data[0x80:0x84] == b"00ts" else "Windows 8.1")
    except struct.error:
        raise ExecutionError("cut short") from None
    raise ExecutionError(f"signature 0x{magic:08X} is not a known Shimcache format")


def shimcache_values(system) -> tuple[list[tuple[str, bytes]], list[str]]:
    """([(key path, AppCompatCache data)], notes) from the current control set of a SYSTEM hive."""
    current = _current_control_set(system)
    if current is None:
        return [], ["the SYSTEM hive has no Select\\Current value: Shimcache not read"]
    found = []
    for sub in ("AppCompatCache", "AppCompatibility"):
        path = f"ControlSet{current:03}\\Control\\Session Manager\\{sub}"
        try:
            data = registry.value(registry.open_path(system, path), "AppCompatCache")
        except Exception:
            continue
        if isinstance(data, (bytes, bytearray)):
            found.append((path, bytes(data)))
    return found, [] if found else [f"no AppCompatCache value in ControlSet{current:03}"]


# -- BAM and DAM -----------------------------------------------------------------------------------------

# The Background (and Desktop) Activity Moderator's keys in a control set: Windows 10 1709-1803 kept them under
# UserSettings, later builds under State\UserSettings. Each user's SID is a key; each program a value, named by its
# path (\Device\HarddiskVolumeN\...) or packaged app ID, whose data starts with the FILETIME it last ran. On Windows 11
# (build 26200, checked in a VM) the data is 24 bytes: that FILETIME, 8 zero bytes, a 32-bit 1 for a packaged app and
# 0 for a path, and a 32-bit 2. Each key also holds Version and SequenceNumber, which are no program. DAM keeps
# entries only on Modern Standby devices and was not seen on a machine here: it is read the same way.
BAM_KEYS = [(service, sub) for service in ("bam", "dam") for sub in ("State\\UserSettings", "UserSettings")]
BAM_CONTROL = {"version", "sequencenumber"}


def _current_control_set(system) -> int | None:
    try:
        return int(registry.values(registry.open_path(system, "Select"))["Current"])
    except Exception:
        return None


def bam(system) -> tuple[list[dict], list[str]]:
    """(entries, notes) of a SYSTEM hive's BAM and DAM keys, in its current control set: each program's last run per
    user SID."""
    current = _current_control_set(system)
    if current is None:
        return [], ["the SYSTEM hive has no Select\\Current value: BAM not read"]
    entries, notes, found = [], [], False
    for service, sub in BAM_KEYS:
        path = f"ControlSet{current:03}\\Services\\{service}\\{sub}"
        try:
            users = list(registry.open_path(system, path, notes).subkeys())
        except Exception:
            continue
        found = True
        for user in users:
            try:
                values = list(user.values())
            except Exception:
                notes.append(f"{path}\\{user.name}: its values cannot be read")
                continue
            for value in values:
                if value.name.lower() in BAM_CONTROL:
                    continue
                if len(entries) >= MAX_ENTRIES:
                    notes.append(f"more than {MAX_ENTRIES} BAM and DAM values: only the first {MAX_ENTRIES} listed")
                    return entries, notes
                try:
                    data = value.value
                except Exception:
                    notes.append(f"{path}\\{user.name}: value {value.name!r} cannot be read")
                    continue
                if not isinstance(data, (bytes, bytearray)) or len(data) < 8:
                    notes.append(f"{path}\\{user.name}: value {value.name!r} is not a BAM entry")
                    continue
                entries.append({"service": service.upper(), "sid": user.name, "path": value.name,
                                "last_run": filetime(struct.unpack_from("<Q", data)[0]),
                                "packaged": len(data) >= 20 and struct.unpack_from("<I", data, 16)[0] == 1,
                                "key": f"{path}\\{user.name}"})
    if not found:
        notes.append(f"no BAM key in ControlSet{current:03} (Windows 10 1709 and later keep one)")
    return entries, notes


# -- Amcache ----------------------------------------------------------------------------------------------

def _sha1(value) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip("\0").lower()
    return value[4:] if len(value) == 44 and value.startswith("0000") else value or None


def _values(key) -> registry.Values:
    return registry.values(key)


def amcache(hive) -> tuple[list[dict], list[str]]:
    """(files, notes) of an Amcache.hve: InventoryApplicationFile, then the older Root\\File keys."""
    found, notes = [], []
    try:
        inventory = list(registry.open_path(hive, "Root\\InventoryApplicationFile", notes).subkeys())
    except Exception:
        inventory = []
    for key in inventory:
        if len(found) >= MAX_ENTRIES:
            notes.append(f"more than {MAX_ENTRIES} Amcache files: only the first {MAX_ENTRIES} listed")
            return found, notes
        values = _values(key)
        path = values.get("lowercaselongpath")
        size = values.get("size")
        found.append({"path": path if isinstance(path, str) else None, "sha1": _sha1(values.get("fileid")),
                      "size": size if isinstance(size, int) else None,
                      "link_date": values.get("linkdate") if isinstance(values.get("linkdate"), str) else None,
                      "written": registry.key_written_ns(key),
                      "key": f"Root\\InventoryApplicationFile\\{key.name}",
                      "product": values.get("productname") if isinstance(values.get("productname"), str) else None})
    try:
        volumes = list(registry.open_path(hive, "Root\\File", notes).subkeys())
    except Exception:
        volumes = []
    for volume in volumes:
        try:
            keys = list(volume.subkeys())
        except Exception:
            continue
        for key in keys:
            if len(found) >= MAX_ENTRIES:
                notes.append(f"more than {MAX_ENTRIES} Amcache files: only the first {MAX_ENTRIES} listed")
                return found, notes
            values = _values(key)
            link = values.get("f")
            size = values.get("6")
            found.append({"path": values.get("15") if isinstance(values.get("15"), str) else None,
                          "sha1": _sha1(values.get("101")), "size": size if isinstance(size, int) else None,
                          "link_date": _link_date(link) if isinstance(link, int) and link else None,
                          "written": registry.key_written_ns(key),
                          "key": f"Root\\File\\{volume.name}\\{key.name}",
                          "product": values.get("0") if isinstance(values.get("0"), str) else None})
    if not inventory and not volumes:
        notes.append("neither Root\\InventoryApplicationFile nor Root\\File: not an Amcache.hve, or empty")
    return found, notes


def _link_date(seconds: int) -> str:
    """A PE link date (seconds since 1970, UTC) as ISO 8601."""

    try:
        return bounded.utc(seconds).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return str(seconds)


# -- finding the hives ------------------------------------------------------------------------------------

def user_hives(index) -> tuple[list, bool]:
    """(the live hives of accounts on the volume, whether more were left out): each NTUSER.DAT, shortest paths first, then SYSTEM's
    own, which is no NTUSER.DAT but System32\\config\\DEFAULT (what a program that runs as SYSTEM has as its HKEY_CURRENT_USER)."""
    rows = index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND name = 'ntuser.dat' COLLATE NOCASE "
                            "ORDER BY length(path), path LIMIT ?", (MAX_USER_HIVES + 1,)).fetchall()
    systems, more = timezone.config_hives(index, "default")
    return rows[:MAX_USER_HIVES] + systems, more or len(rows) > MAX_USER_HIVES


def hive_account(path: str) -> str | None:
    """The name of the account whose hive user_hives gave: SYSTEM for config\\DEFAULT, else the folder that an NTUSER.DAT is in
    (None: it is at the volume's root)."""
    if path.lower().endswith("/system32/config/default"):
        return "SYSTEM"
    parts = path.rsplit("/", 2)
    return parts[-2] if len(parts) == 3 and parts[-2] else None


def class_hives(index) -> tuple[list, bool]:
    """(the live UsrClass.dat files on the volume, whether more were left out), shortest paths first."""
    rows = index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND name = 'usrclass.dat' COLLATE NOCASE "
                            "ORDER BY length(path), path LIMIT ?", (MAX_USER_HIVES + 1,)).fetchall()
    return rows[:MAX_USER_HIVES], len(rows) > MAX_USER_HIVES


def amcache_hives(index) -> tuple[list, bool]:
    rows = index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND name = 'amcache.hve' COLLATE NOCASE "
                            "ORDER BY length(path), path LIMIT ?", (MAX_AMCACHE + 1,)).fetchall()
    return rows[:MAX_AMCACHE], len(rows) > MAX_AMCACHE


def load(volume, disk, index, row):
    """(hive, replay as JSON) for a hive file and its transaction logs."""
    hive, replayed, _logs = timezone.load_hive(volume, disk, index, row)
    return hive, timezone.replay_json(replayed)


# -- RecentFileCache.bcf (Windows 7) ---------------------------------------------------------------------------------

RFC_MAGIC = bytes.fromhex("feffeeff11220000")
RFC_HEADER = 20                  # the magic, two DWORDs (3, 1 on Windows 7) and a checksum
MAX_RFC_ENTRIES = 10_000         # paths read from one cache file (the rest counted in a note)
MAX_RFC_PATH = 32_767            # characters: Windows' own limit; a longer count is damage, and stops the read
MAX_RFC_FILE = 16 << 20          # bytes of one cache file read


def recentfilecache_files(index) -> list:
    """The live RecentFileCache.bcf files (Windows 7's AppCompat\\Programs), shortest path first."""
    return index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND "
                            "name = 'recentfilecache.bcf' COLLATE NOCASE ORDER BY length(path), path LIMIT 4").fetchall()


def recentfilecache(data: bytes) -> tuple[list[str], list[str]]:
    """(the paths, in the file's order; notes) of a RecentFileCache.bcf: Windows 7's list of programs the Application
    Experience service saw start since its last inventory run. A 20-byte header (magic FE FF EE FF 11 22 00 00), then
    each entry a DWORD count of UTF-16 characters, the path, and a NUL. No times are kept: the file's own last write
    is the only one (the MCP server's round r1221: the source was named and left unread)."""
    if len(data) < RFC_HEADER or not data.startswith(RFC_MAGIC):
        raise ValueError("not a RecentFileCache.bcf: its first bytes are not FE FF EE FF 11 22 00 00")
    from .bounded import Capped

    kept, notes, at = Capped(MAX_RFC_ENTRIES), [], RFC_HEADER
    while at + 4 <= len(data):
        count = int.from_bytes(data[at:at + 4], "little")
        if count == 0 or count > MAX_RFC_PATH:
            notes.append(f"an entry at byte {at} gives {count} characters: read stopped there")
            break
        end = at + 4 + 2 * count
        if end + 2 > len(data):
            notes.append(f"the entry at byte {at} runs past the end of the file: read stopped there")
            break
        if not kept.add(data[at + 4:end].decode("utf-16-le", "replace")):
            notes.append(f"more than {MAX_RFC_ENTRIES} entries: the first {MAX_RFC_ENTRIES} given")
            break
        at = end + 2
    return list(kept), notes
