"""What Windows remembers a user opened: shortcut (.lnk) files, jump lists, and shellbags.

- **Shortcuts** (MS-SHLLINK): a 76-byte header (flags, the target's created, accessed and modified FILETIMEs and its
  size), the target as shell items (LinkTargetIDList), LinkInfo (the volume's drive type, serial number and label,
  the local path, or the network share), string data (description, relative path, working folder, arguments, icon),
  and extra data blocks, of which the TrackerDataBlock gives the NetBIOS name of the machine the target was on and
  its distributed link tracking IDs ("droids"; a version 1 GUID's node is a MAC address of that machine), and the
  EnvironmentVariableDataBlock the target as it was typed (%windir%\\notepad.exe), which the Shell opens. Windows
  writes one to Recent each time a user opens a file (Office to Office\\Recent). The header is read by
  dissect.shellitem (Fox-IT, AGPL-3.0); the rest is read here, as dissect.shellitem 3.13 reads neither LinkInfo's
  Unicode fields nor a truncated block list, and its string data stops at a lone surrogate and takes a string's first
  character for a byte order mark.
- **Jump lists** (Windows 7 on), per application (its AppID is the file name): automaticDestinations-ms is an OLE
  compound file (read by dissect.ole, Fox-IT, AGPL-3.0) holding one shortcut per stream, named by its entry number in
  hex, and a DestList stream: per entry, its number, the NetBIOS name, droids, the last access FILETIME, the pin
  state, the path, and from version 2 on (Windows 10) an access count. The DestList parser is built here from Joachim
  Metz's "Jump lists format" (libyal dtformats, documentation/Jump lists format.asciidoc): version 1 entries are 114
  bytes plus the path; version 2 and later 130 plus the path and 4 trailing bytes, which are the size of a serialized
  property store that follows them (0 where there is none; seen filled in on Windows 11 build 28000, whose version is
  6). customDestinations-ms (pinned and
  application tasks) is a header and a run of shortcuts, each after the shell link CLSID: lifted from dissect.target's
  JumpListFile (dissect/target/plugins/os/windows/jumplist.py, commit b983c57245d9e5c09822a59ebe29f0311827205d,
  AGPL-3.0-or-later, Copyright (c) Fox-IT), without its Target and record wiring.
- **Shellbags**: Explorer's per-folder view settings, keyed by the folder's shell items under BagMRU in NTUSER.DAT
  (Software\\Microsoft\\Windows\\Shell and ShellNoRoam) and UsrClass.dat (Local Settings\\Software\\Microsoft\\Windows\\
  Shell). Each numbered value is one folder's shell item, its subkey of the same number holds that folder's
  children, and MRUListEx orders the values most recent first. The walk is dissect.target's (regf/shellbags.py, same
  commit), on this project's registry reader (transaction logs replayed); shell items are read by shellitems.py.

Every reader here takes bytes, caps what counts and offsets can make it read, and reports damage rather than raising.
Nothing here writes.
"""

from __future__ import annotations

import posixpath
import re
import struct
import uuid
from dataclasses import dataclass, field
from io import BytesIO

from . import registry, shellitems
from .names import decode_utf16, escape_lone_surrogates

MAX_LNK = 1 << 20            # a shortcut larger than this is not read (real ones are a few KB)
MAX_JUMPLIST = 16 << 20      # a jump list larger than this is not read
MAX_STREAMS = 10_000         # OLE directory entries walked in one jump list
MAX_SHORTCUTS = 10_000       # shortcuts read from one customDestinations-ms
MAX_EXTRA_BLOCKS = 64
DESTLIST_VERSIONS = (1, 2, 3, 4, 6)      # 6: Windows 11 build 28000
MAX_BAG_DEPTH = 64           # BagMRU nesting (one level per folder)
MAX_BAG_ROWS = 200_000       # shellbag rows from one hive
FILETIME_EPOCH = 116_444_736_000_000_000
HEADER_SIZE = 0x4C
LINK_CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
TRACKER_SIGNATURE = 0xA0000003
ENVIRONMENT_SIGNATURE = 0xA0000001
DRIVE_TYPES = {0: "unknown", 1: "no root directory", 2: "removable", 3: "fixed", 4: "remote", 5: "CD-ROM",
               6: "RAM disk"}

# Common AppIDs (the CRC-64 of the application's path or explicit AppUserModelID), from Eric Zimmerman's AppIDs.txt
# (https://github.com/EricZimmerman/JumpList/blob/master/JumpList/Resources/AppIDs.txt) as dissect.target's
# helpers/shell_application_ids.py carries it. The same program at another path or version has another AppID.
APP_IDS = {
    "1b4dd67f29cb1962": "Windows Explorer (pinned and recent)",
    "f01b4d95cf55d32a": "Windows Explorer (Windows 8.1)",
    "5f7b5f1e01b83767": "Quick Access",
    "9b9cdc69c1c24e2b": "Notepad (64-bit)",
    "918e0ecb43d17e23": "Notepad (32-bit)",
    "12dc1ea8e34b5a6": "Microsoft Paint 6.1",
    "7e4dca80246863e3": "Control Panel",
    "1bc392b8e104a00e": "Remote Desktop Connection",
    "bc0c37e84e063727": "Command Prompt (cmd.exe, 32-bit)",
    "adecfb853d77462a": "Microsoft Office Word 2007",
    "a7bd71699cd38d1c": "Microsoft Office Word 2010 (x86)",
    "9839aec31243a928": "Microsoft Office Excel 2010 (x86)",
    "9c7cc110ff56d1bd": "Microsoft Office PowerPoint 2010 (x86)",
    "fb3b0dbfee58fac8": "Microsoft Word 2016 (64-bit)",
    "b8ab77100df80ab2": "Microsoft Office Excel (x64)",
    "d00655d2aa12ff6d": "Microsoft PowerPoint 2016 (64-bit)",
    "5d696d521de238c3": "Google Chrome",
    "ccba5a5986c77e43": "Microsoft Edge (Chromium)",
    # Not a path's: the CRC-64 of IE's AppUserModelID, Microsoft.InternetExplorer.Default, which IE 8 (the first on a
    # Windows with jump lists, 7) to 11 all set, so the version is not in it (the MCP server's round r1110, item 8:
    # Internet Explorer 11 on the Data Leakage PC was named "Internet Explorer 8 / 9")
    "28c8b86deab549a1": "Internet Explorer 8 to 11 (its AppUserModelID, Microsoft.InternetExplorer.Default; the "
                        "version is not in it)",
    "6824f4a902c78fbd": "Firefox 64",
    "9fda41b86ddcf1db": "VLC media player",
    "74d7f43c1561fc1e": "Windows Media Player 12",
    "23646679aaccfae0": "Adobe Reader 9",
    "ee462c3b81abb6f6": "Adobe Reader X",
    "290532160612e071": "WinRAR (x64)",
    "b74736c2bd8cc8a5": "WinZip 15.5",
}


def filetime_ns(value: int) -> int | None:
    if not value or value >= 0x7FFFFFFFFFFFFFFF:
        return None
    return (value - FILETIME_EPOCH) * 100


def _ansi(raw: bytes) -> str:
    return shellitems.ansi(raw.split(b"\0", 1)[0])


def _wide(raw: bytes) -> str:
    end = 0
    while end + 1 < len(raw) and raw[end:end + 2] != b"\0\0":
        end += 2
    return decode_utf16(raw[:end])


# An AppID is a CRC-64 of the program's path (or of an explicit AppUserModelID), its folder written as a KNOWNFOLDERID
# GUID, upper-cased, in UTF-16LE: the reflected polynomial 0x92C64265D32139A4 (Hexacorn's "JumpLists file names and
# AppID calculator", 2013), initial value all ones, no final XOR. That reproduces Microsoft.InternetExplorer.Default
# (28c8b86deab549a1), Notepad as {1AC14E77-...}\notepad.exe (9b9cdc69c1c24e2b) and Word 2010 and 2013 (32-bit) from
# Eric Zimmerman's list, so the AppIDs of Office programs at their usual paths are computed rather than listed.
APP_ID_POLY = 0x92C64265D32139A4
PROGRAM_FOLDERS = {"{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": "32-bit",            # FOLDERID_ProgramFilesX86
                   "{6D809377-6AF0-444B-8957-A3773F02200E}": "64-bit",            # FOLDERID_ProgramFilesX64
                   "{905E63B6-C1BF-494E-B29C-65B732D3D21A}": "Program Files"}     # FOLDERID_ProgramFiles
OFFICE_PROGRAMS = {"WINWORD.EXE": "Word", "EXCEL.EXE": "Excel", "POWERPNT.EXE": "PowerPoint",
                   "OUTLOOK.EXE": "Outlook", "ONENOTE.EXE": "OneNote", "MSACCESS.EXE": "Access",
                   "MSPUB.EXE": "Publisher", "VISIO.EXE": "Visio", "INFOPATH.EXE": "InfoPath",
                   "LYNC.EXE": "Lync / Skype for Business"}
OFFICE_VERSIONS = {"11": "2003", "12": "2007", "14": "2010", "15": "2013", "16": "2016 or later"}
SYSTEM32 = "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}"                                # FOLDERID_System
# Other programs whose AppIDs were checked against the CFReDS Data Leakage PC's jump lists (each list's entries name
# the program it belongs to)
NAMED_APP_IDS = {"Microsoft.Windows.StickyNotes": "Sticky Notes", "Microsoft.Windows.GettingStarted": "Getting Started",
                 f"{SYSTEM32}\\xpsrchvw.exe": "XPS Viewer",
                 "{6D809377-6AF0-444B-8957-A3773F02200E}\\CCleaner\\CCleaner64.exe": "CCleaner (64-bit)",
                 # IE by its path, when it runs without its AppUserModelID; any version, as the path is the same
                 "{6D809377-6AF0-444B-8957-A3773F02200E}\\Internet Explorer\\iexplore.exe":
                     "Internet Explorer (64-bit, any version)",
                 "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}\\Internet Explorer\\iexplore.exe":
                     "Internet Explorer (32-bit, any version)"}
_APP_ID_TABLE: list[int] = []
_COMPUTED: dict[str, str] = {}


def app_id_of(name: str) -> str:
    """The AppID Windows gives a program at `name` (its folder as a KNOWNFOLDERID GUID) or an AppUserModelID."""
    if not _APP_ID_TABLE:
        for i in range(256):
            c = i
            for _ in range(8):
                c = (c >> 1) ^ APP_ID_POLY if c & 1 else c >> 1
            _APP_ID_TABLE.append(c)
    crc = 0xFFFFFFFFFFFFFFFF
    for byte in name.upper().encode("utf-16-le"):
        crc = _APP_ID_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return f"{crc:016x}"


def _computed_app_ids() -> dict:
    if not _COMPUTED:
        for name, program in NAMED_APP_IDS.items():
            _COMPUTED[app_id_of(name)] = f"{program} (computed from {name})"
        for number, year in OFFICE_VERSIONS.items():      # Office's own AppUserModelIDs (Outlook sets one)
            for exe, program in OFFICE_PROGRAMS.items():
                _COMPUTED.setdefault(app_id_of(f"Microsoft.Office.{exe}.{number}"),
                                     f"Microsoft {program} {year} (computed from its AppUserModelID)")
        for folder, bits in PROGRAM_FOLDERS.items():
            for number, year in OFFICE_VERSIONS.items():
                for sub in (f"Microsoft Office\\Office{number}", f"Microsoft Office\\root\\Office{number}",
                            f"Microsoft Office {number}\\root\\Office{number}"):
                    for exe, program in OFFICE_PROGRAMS.items():
                        where = "Click-to-Run, " if "root" in sub else ""
                        _COMPUTED.setdefault(app_id_of(f"{folder}\\{sub}\\{exe}"),
                                             f"Microsoft {program} {year} ({where}{bits}; computed from its path)")
    return _COMPUTED


def app_name(app_id: str) -> str:
    """The program an AppID stands for. A jump list's file name drops the AppID's leading zeros
    (69bacc0499d41c4), so both sides are compared as 16 digits."""
    key = app_id.lower().rjust(16, "0")
    listed = {k.rjust(16, "0"): v for k, v in APP_IDS.items()}
    return listed.get(key) or _computed_app_ids().get(key) or "unknown AppID"


def droid_mac(droid: uuid.UUID | None) -> str | None:
    """The MAC address in a version 1 GUID (a droid's file identifier), as Windows' link tracking writes them."""
    if droid is None or droid.version != 1:
        return None
    return ":".join(f"{droid.node:012x}"[i:i + 2] for i in range(0, 12, 2))


# -- shortcuts --------------------------------------------------------------------------------------------------

@dataclass
class Shortcut:
    target_path: str | None = None
    arguments: str | None = None
    working_dir: str | None = None
    relative_path: str | None = None
    description: str | None = None
    icon: str | None = None
    target_created: int | None = None    # ns since 1970, UTC
    target_modified: int | None = None
    target_accessed: int | None = None
    target_size: int | None = None
    attributes: int | None = None
    drive_type: str | None = None
    volume_serial: str | None = None
    volume_label: str | None = None
    local_path: str | None = None
    network_share: str | None = None
    device: str | None = None
    environment_path: str | None = None
    id_list_path: str | None = None
    machine_id: str | None = None
    droid_volume: str | None = None
    droid_file: str | None = None
    droid_mac: str | None = None
    problems: list[str] = field(default_factory=list)


def _info_text(info: bytes, at: int, wide: int | None, what: str, problems: list[str], first: int = 28,
               end: int | None = None) -> str:
    """A string of LinkInfo's: the UTF-16 one at `wide` where there is one, else the ANSI one at `at`. One that lies
    outside, or before `first` (in the sizes and offsets, whose bytes are no text), or has no NUL before the end, is
    said."""
    start, end = wide or at, len(info) if end is None else min(end, len(info))
    if not first <= start < end:
        problems.append(f"LinkInfo's {what} is outside it (offset {start} of {end})" if start >= end else
                        f"LinkInfo's {what} is given inside a header (offset {start}, before {first})")
        return ""
    raw = bytes(info[start:end])
    if b"\0" not in raw if not wide else all(raw[i:i + 2] != b"\0\0" for i in range(0, len(raw) - 1, 2)):
        problems.append(f"LinkInfo's {what} runs past its end")
    return _wide(raw) if wide else _ansi(raw)


def _link_info(data: bytes, at: int, link: Shortcut) -> int:
    """LinkInfo at `at` (MS-SHLLINK 2.3) into `link`; returns its size."""
    if at + 28 > len(data):
        link.problems.append("LinkInfo runs past the end of the file")
        return len(data) - at
    size, header_size, flags, volume_at, base_at, network_at, suffix_at = struct.unpack_from("<7I", data, at)
    end = min(at + size, len(data))
    if size < 28 or at + size > len(data):
        link.problems.append(f"LinkInfo's size ({size}) does not fit the file; read as far as it goes")
    info = data[at:end]
    base_w = suffix_w = None
    if header_size >= 0x24 and len(info) >= 36:
        base_w, suffix_w = struct.unpack_from("<II", info, 28)
    said = link.problems
    if flags & 1:
        if 28 <= volume_at <= len(info) - 16:
            v_size, drive, serial, label_at = struct.unpack_from("<4I", info, volume_at)
            v_end = min(volume_at + v_size, len(info))
            link.drive_type = DRIVE_TYPES.get(drive, f"type {drive}")
            link.volume_serial = f"{serial >> 16:04X}-{serial & 0xFFFF:04X}"
            label_w = None
            if label_at == 0x14 and volume_at + 20 <= len(info):
                label_w = volume_at + struct.unpack_from("<I", info, volume_at + 16)[0]
            link.volume_label = _info_text(info, volume_at + label_at, label_w, "volume label", said,
                                           volume_at + 16, v_end)
        else:
            said.append("LinkInfo's VolumeID is outside it: no drive type, volume serial or label")
        link.local_path = _info_text(info, base_at, base_w, "local path", said) or None
    if flags & 2 and not 28 <= network_at <= len(info) - 20:
        said.append("LinkInfo's network share is outside it")
    elif flags & 2:
        _n_size, n_flags, name_at, device_at, _provider = struct.unpack_from("<5I", info, network_at)
        name_w = device_w = None
        if name_at > 0x14 and network_at + 28 <= len(info):
            name_w, device_w = (network_at + v if v else None for v in struct.unpack_from("<II", info, network_at + 20))
        link.network_share = _info_text(info, network_at + name_at, name_w, "network share", said,
                                        network_at + 20) or None
        if n_flags & 1:
            link.device = _info_text(info, network_at + device_at, device_w, "device name", said,
                                     network_at + 20) or None
    if not flags & 3:
        said.append("LinkInfo names neither a volume nor a network share")
    suffix = _info_text(info, suffix_at, suffix_w, "path suffix", said) if flags & 3 else ""
    if link.local_path:
        link.target_path = link.local_path + suffix
    elif link.network_share:
        link.target_path = link.network_share + ("\\" + suffix if suffix else "")
    return size if size >= 28 else len(data) - at


STRING_DATA = ((0x04, "description"), (0x08, "relative_path"), (0x10, "working_dir"), (0x20, "arguments"),
               (0x40, "icon"))
STRING_LIMIT = 260      # MS-SHLLINK 2.4: the most characters in each of these but the arguments, which have no limit
SAID = 400              # characters of each string that a note gives


def _strings(data: bytes, at: int, flags: int, as_windows: bool) -> tuple[dict[str, tuple[str, int]], list[str], int | None]:
    """({string: (its text, its stored count)}, problems, where they end: None when the file ends in them) of the string data at `at`:
    MS-SHLLINK 2.4, a character count, then the characters, for each of the header's flags. By their counts, or `as_windows`: it takes
    STRING_LIMIT characters of a longer string, and reads the next one from there."""
    width, found, problems = 2 if flags & 0x80 else 1, {}, []
    for flag, attr in STRING_DATA:
        if not flags & flag:
            continue
        name = attr.replace("_", " ")
        if at + 2 > len(data):
            problems.append(f"the file ends before its {name}")
            return found, problems, None
        chars = struct.unpack_from("<H", data, at)[0]
        raw = bytes(data[at + 2:at + 2 + chars * width])
        end = at + 2 + (min(chars, STRING_LIMIT) if as_windows and attr != "arguments" else chars) * width
        if end > len(data):
            problems.append(f"the file ends in its {name} ({len(raw) // width} of {chars} characters)")
        # UTF-16LE whatever its first character is: the format has no byte order mark
        found[attr] = decode_utf16(raw[:len(raw) & ~1]) if width == 2 else shellitems.ansi(raw), chars
        if end > len(data):
            return found, problems, None
        at = end
    return found, problems, at


def _said(strings: dict[str, tuple[str, int]], names: list[str]) -> str:
    """These strings for a note, each cut to SAID characters."""
    said = []
    for name in names:
        text = strings[name][0] if name in strings else None
        shown = "not found" if text is None else '"' + repr(text[:SAID])[1:-1].replace("\\\\", "\\") + '"' + (
            f"... ({len(text)} characters)" if len(text) > SAID else "")
        said.append(f"{name.replace('_', ' ')} {shown}")
    return "; ".join(said)


def _string_data(data: bytes, at: int, flags: int, link: Shortcut) -> tuple[int | None, int | None]:
    """The string data at `at` into `link`; returns where the extra data starts by the strings' counts (None when the file ends before it),
    and where Windows reads it, if that is another place.

    Windows takes 260 characters of a longer description, relative path, working folder or icon, and reads the next string from inside
    the rest of it. So one file can show one command by its counts, and run another (HarfangLab on XDSpy, 2025-06; measured on Windows 11
    build 28000, 2026-12-31). What it runs is what `link` gets, and a note gives the other. A string over the limit is kept whole."""
    counted, problems, end = _strings(data, at, flags, False)
    over = {attr: chars for attr, (_, chars) in counted.items() if chars > STRING_LIMIT and attr != "arguments"}
    seen, seen_problems, seen_end = _strings(data, at, flags, True) if over else (counted, problems, end)
    other = [attr for flag, attr in STRING_DATA if flags & flag and (seen.get(attr) or ("",))[0] != (counted.get(attr) or ("",))[0]]
    notes = [f"{attr.replace('_', ' ')} is {chars} characters long; the format allows {STRING_LIMIT}, so other programs may show this "
             f"shortcut differently" for attr, chars in over.items()]
    if other and seen_end is not None:
        notes.append(f"Windows takes {STRING_LIMIT} characters of such a string and reads the next ones from inside the rest: what is shown here is "
                     f"what it reads and runs. By the lengths that are stored, which other programs can go by: {_said(counted, other)}")
        counted, problems = seen, []
    elif other:
        notes.append(f"Windows takes {STRING_LIMIT} characters of such a string and reads the next ones from inside the rest, where the file ends "
                     f"before they do: what it then runs is not known. Shown here is what the stored lengths give. Read as Windows does: "
                     f"{_said(seen, other)}")
    link.problems += notes + problems
    for attr, (text, _) in counted.items():
        setattr(link, attr, text)
    return end, None if seen_end == end else seen_end


def _extra_data(data: bytes, at: int, link: Shortcut, whole: bool = True) -> int:
    """The extra data blocks from `at`: the TrackerDataBlock and the EnvironmentVariableDataBlock are decoded.
    Returns how many blocks there were."""
    for count in range(MAX_EXTRA_BLOCKS):
        if at + 4 > len(data):
            link.problems.append("the file ends before the end mark of its extra data: a block may be missing (the "
                                 "tracker's machine_id and droid_mac)")
            return count
        size = struct.unpack_from("<I", data, at)[0]
        if size < 4:   # the terminal block
            rest = bytes(data[at + 4:]) if whole else b""
            if rest.strip(b"\0"):
                link.problems.append(f"{len(rest)} byte(s) after its end mark (offset {at}), not read")
            return count
        if size < 8 or at + size > len(data):
            link.problems.append(f"an extra data block at offset {at} runs past the end of the file")
            return count
        signature = struct.unpack_from("<I", data, at + 4)[0]
        if size < {TRACKER_SIGNATURE: 0x60, ENVIRONMENT_SIGNATURE: 0x314}.get(signature, 0):
            what = "tracker (machine_id, droid_mac)" if signature == TRACKER_SIGNATURE else "environment variable"
            link.problems.append(f"its {what} block at offset {at} is too short ({size} bytes); not read")
        elif signature == TRACKER_SIGNATURE:
            block = data[at + 8:at + size]
            link.machine_id = _ansi(block[8:24]) or None
            volume, file = uuid.UUID(bytes_le=block[24:40]), uuid.UUID(bytes_le=block[40:56])
            link.droid_volume, link.droid_file = str(volume), str(file)
            link.droid_mac = droid_mac(file)
        elif signature == ENVIRONMENT_SIGNATURE:
            block = data[at + 8:at + size]                      # 260 ANSI characters, then 260 in UTF-16
            link.environment_path = _wide(block[260:780]) or _ansi(bytes(block[:260])) or None
        elif not 0xA0000001 <= signature <= 0xA000000C:         # MS-SHLLINK's
            link.problems.append(f"an extra data block at offset {at} of no known kind (0x{signature:08X})")
        at += size
    link.problems.append(f"more than {MAX_EXTRA_BLOCKS} extra data blocks; the rest were not read")
    return MAX_EXTRA_BLOCKS


def parse_lnk(data: bytes, whole: bool = True) -> Shortcut:
    """A shortcut from its bytes: all of them its own when `whole` (what follows its end is reported), else with
    whatever follows it. Raises ValueError when it is not one; damage after the header is reported in `problems`."""
    from dissect.shellitem.lnk.c_lnk import c_lnk

    data = bytes(data[:MAX_LNK])
    if len(data) < HEADER_SIZE or struct.unpack_from("<I", data, 0)[0] != HEADER_SIZE or data[4:20] != LINK_CLSID:
        raise ValueError("not a shortcut (no MS-SHLLINK header)")
    header = c_lnk.SHELL_LINK_HEADER(data[:HEADER_SIZE])
    flags = int(header.link_flags)
    link = Shortcut(target_created=filetime_ns(header.creation_time), target_accessed=filetime_ns(header.access_time),
                    target_modified=filetime_ns(header.write_time), target_size=header.filesize,
                    attributes=int(header.file_flags))
    at = HEADER_SIZE
    if flags & 0x1:     # LinkTargetIDList
        if at + 2 > len(data):
            link.problems.append("the file ends in its LinkTargetIDList")
            return link
        size = struct.unpack_from("<H", data, at)[0]
        items = list(shellitems.parse_shell_item_list(data[at + 2:at + 2 + size]))
        link.id_list_path = shellitems.path_of(items) or None
        link.problems.extend(i.problem for i in items if i.problem)
        read = sum(len(i.buf) for i in items)
        if len(items) < shellitems.MAX_ITEMS and data[at + 2 + read:at + 2 + size].strip(b"\0"):
            link.problems.append(f"its shell items end at {read} of the list's {size} bytes, and more follows")
        if at + 2 + size > len(data):
            link.problems.append("the file ends in its LinkTargetIDList")
            return link
        at += 2 + size
    if flags & 0x2:     # LinkInfo
        at += _link_info(data, at, link)
    if flags & 0x7C:    # string data (description, relative path, working folder, arguments, icon)
        at, windows_at = _string_data(data, at, flags, link)
    else:
        windows_at = None
    unused = None                   # a target that only readers that go by the stored lengths come to
    if at is not None:
        _extra_data(data, at, link, whole)
    if windows_at is not None:      # blocks there count before the others, and what else is there is no fault: it is the rest of a text
        hidden = Shortcut()
        count = _extra_data(data, windows_at, hidden, whole)
        unread = [p for p in hidden.problems if "after its end mark" not in p]
        kind = int.from_bytes(data[windows_at + 4:windows_at + 8], "little")
        if unread and (count or 0xA0000001 <= kind <= 0xA000000C or MAX_LNK <= len(data)):      # else the rest of an ordinary text
            link.problems.append(f"Windows reads on from inside the overlong text, where {count} blocks of extra data were read, not all of them "
                                 f"whole: the target and the computer's name can be others than shown ({'; '.join(unread[:3])}"
                                 + (f"; and {len(unread) - 3} more)" if len(unread) > 3 else ")"))
        blocks = {name: value for name in ("environment_path", "machine_id", "droid_volume", "droid_file", "droid_mac")
                  if (value := getattr(hidden, name)) is not None and value != getattr(link, name)}
        if blocks:
            link.problems.append("Windows reads on from inside the overlong text, and blocks of extra data are there too: they are shown here. By the "
                                 "lengths that are stored: " + _said({name: (str(value), 0) for name in blocks if (value := getattr(link, name)) is not None}, list(blocks)))
        unused = link.environment_path if hidden.environment_path is None else None
        for name, value in blocks.items():
            setattr(link, name, value)
    if link.target_path is None:
        link.target_path = link.id_list_path
    named = link.environment_path
    if unused:
        link.problems.append(f"its environment variable block names {unused}, but Windows does not read that block: it reads on from inside the "
                             "overlong text (Windows 11, measured)" + ("" if link.target_path else ". No other target was found"))
    elif named and link.target_path is None:
        link.target_path = named
        if not flags & 0x200:
            link.problems.append("its target is its environment variable block's; the header's flag for that block is "
                                 "not set")
    elif named and not any(_same_target(named, path) for path in (link.target_path, link.id_list_path) if path):
        link.problems.append(f"its environment variable block names another target: {named}"
                             + (". Windows 11 ran that one in a test" if flags & 0x200 else
                                " (the header's flag for that block is not set). Windows 11 did not run that one in a test"))
    return link


def _same_target(named: str, path: str) -> bool:
    """Whether a path that may hold environment variables (%windir%\\notepad.exe) can be `path`: the machine's values
    are not in the shortcut, so what stands around the variables is compared, without case. `path` can be the shell
    items', which starts above the drive (My Computer\\C:\\...)."""
    path = path.lower()
    first, *others = re.split("%[^%]+%", named.lower())
    if ":" in first and not path.startswith(first):
        path = path[path.find("\\" + first) + 1:]
    if not others:
        return path == first
    if not path.startswith(first):
        return False
    at = len(first)
    for part in others[:-1]:
        found = path.find(part, at)
        if found < 0:
            return False
        at = found + len(part)
    last = others[-1]           # one with no backslash is the end of a file's name, which could be many files'
    return not last or "\\" in last and path.endswith(last) and len(path) - len(last) >= at


# -- jump lists ----------------------------------------------------------------------------------------------------

@dataclass
class DestEntry:
    entry: int
    position: int                       # its place in the DestList stream (0 first)
    netbios: str | None
    last_access: int | None             # ns since 1970, UTC
    pin: int | None                     # pin position, None when not pinned
    access_count: int | None            # version 2 and later
    path: str
    droid_file: str | None


def _store_end(data: bytes, at: int) -> int | None:
    """Where the serialized property store at `at` ends: storages, each its size and "1SPS", then a size of 0
    (MS-PROPSTORE 2.1). None where that cannot be followed."""
    for _ in range(shellitems.MAX_STORES):
        if at + 4 > len(data):
            return None
        size = struct.unpack_from("<I", data, at)[0]
        if size == 0:
            return at + 4
        if size < 24 or data[at + 4:at + 8] != b"1SPS":
            return None
        at += size
    return None


def parse_destlist(data: bytes, problems: list[str]) -> tuple[int | None, list[DestEntry]]:
    """(format version, entries) of a DestList stream. Damage goes in `problems`; never raises."""
    if len(data) < 32:
        if data:
            problems.append(f"DestList: {len(data)} bytes, too short for its header")
        return None, []
    version, count = struct.unpack_from("<2I", data, 0)
    if version not in DESTLIST_VERSIONS:
        problems.append(f"DestList: unknown format version {version}; entries read as version "
                        f"{1 if version < 1 else 3}")
    modern = version >= 2
    fixed = 130 if modern else 114
    entries, at = [], 32
    stores = 0
    while at + fixed <= len(data):
        netbios = _ansi(data[at + 72:at + 88]) or None
        number = struct.unpack_from("<I", data, at + 88)[0]
        filetime = struct.unpack_from("<Q", data, at + 100)[0]
        pin = struct.unpack_from("<i", data, at + 108)[0]
        access = struct.unpack_from("<I", data, at + 116)[0] if modern else None
        chars = struct.unpack_from("<H", data, at + fixed - 2)[0]
        end = at + fixed + 2 * chars
        if end > len(data):
            problems.append(f"DestList entry {number} (offset {at}): its path of {chars} characters runs past the "
                            f"stream; the stream ends there")
            break
        path = decode_utf16(data[at + fixed:end])
        entries.append(DestEntry(number, len(entries), netbios, filetime_ns(filetime), pin if pin >= 0 else None,
                                 access, path, str(uuid.UUID(bytes_le=data[at + 24:at + 40]))))
        at = end
        if modern and end + 4 <= len(data):
            at = end + 4
            extra = struct.unpack_from("<I", data, end)[0]
            store_end = _store_end(data, at) if extra else at
            if store_end == at + extra:
                stores += extra > 4                     # 4: a store with nothing in it
                at = store_end
            elif data[at + 4:at + 8] != b"1SPS":
                problems.append(f"DestList entry {number}: the 4 bytes after its path ({extra}) are not the size of a "
                                f"property store; the next entry is read right after them")
            elif store_end is not None:
                problems.append(f"DestList entry {number}: its property store ends after {store_end - at} bytes, not the "
                                f"{extra} its size says; the next entry is read from that end")
                at = store_end
            elif at + extra > len(data):
                problems.append(f"DestList entry {number}: its property store of {extra} bytes runs past the stream; "
                                f"the stream ends there")
                at = len(data)
            else:
                problems.append(f"DestList entry {number}: its property store is damaged; the next entry is read after "
                                f"the {extra} bytes its size says")
                at += extra
    if at < len(data) and len(data) - at >= 4 and data[at:].strip(b"\0"):
        problems.append(f"DestList: {len(data) - at} byte(s) after the last whole entry")
    if stores:
        problems.append(f"DestList: the property stores of {stores} entries are not decoded")
    if count != len(entries):
        problems.append(f"DestList: its header counts {count} entries; {len(entries)} were read")
    return version, entries


def _bounded_ole(fh, size: int):
    """dissect.ole's OLE, with FAT sector numbers past the end of the file refused (a crafted FAT cannot make it
    seek or loop past the file)."""
    from dissect.ole import OLE

    class BoundedOLE(OLE):
        def fat(self, sect):
            if (sect + 1) * self.sector_size >= size:
                raise IndexError("sector past the end of the file")
            return super().fat(sect)

    return BoundedOLE(fh)


def ole_streams(data: bytes, problems: list[str]) -> dict[str, bytes]:
    """{name: bytes} of the streams of an OLE compound file, walked without recursion (a crafted directory can
    loop). Raises ValueError when it is not one."""
    from dissect.ole.c_ole import c_ole

    if len(data) < 512 or data[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        raise ValueError("not an OLE compound file")
    header = c_ole.StructuredStorageHeader(data[:512])
    if header._uSectorShift not in (9, 12) or header._csectFat * (1 << header._uSectorShift) > len(data) * 128:
        raise ValueError("its OLE header is damaged (sector size or FAT size)")
    try:
        ole = _bounded_ole(BytesIO(data), len(data))
    except Exception as exc:
        raise ValueError(f"its OLE structure cannot be read ({type(exc).__name__})") from None
    streams, seen = {}, set()
    budget = 4 * len(data)       # bytes read from all streams together: a stream chain cannot amplify the file
    if int(ole.root.entry._mse) != 5:
        problems.append("its OLE root entry is damaged: its streams may be missing")
    stack = [ole.root.entry._sidChild]
    while stack and len(seen) < MAX_STREAMS:
        sid = stack.pop()
        if sid == 0xFFFFFFFF or sid in seen:
            continue
        seen.add(sid)
        try:
            entry = ole.directory(sid)
        except Exception:
            problems.append(f"OLE directory entry {sid} cannot be read")
            continue
        name = escape_lone_surrogates(entry.name)
        stack.extend((entry.entry._sidLeftSib, entry.entry._sidRightSib))
        if entry.is_storage:
            stack.append(entry.entry._sidChild)
        if not entry.is_stream:
            if not entry.is_storage:
                problems.append(f"OLE directory entry {sid} is damaged (type {int(entry.entry._mse)}, neither a stream nor "
                                f"a folder of them): a stream, and those after it, may be missing")
            continue
        if entry.size > len(data):
            problems.append(f"stream {name!r}: its size ({entry.size}) is larger than the file; not read")
            continue
        if entry.size > budget:
            problems.append(f"stream {name!r} and the rest not read: the streams together would be more "
                            f"than four times the file (a sector chain read over and over)")
            break
        budget -= entry.size
        try:
            streams[name] = entry.open().read(entry.size)
            if len(streams[name]) < entry.size:
                problems.append(f"stream {name!r}: {len(streams[name])} of its {entry.size} bytes could be read")
        except Exception as exc:
            problems.append(f"stream {name!r} cannot be read ({type(exc).__name__})")
    if stack:
        problems.append(f"more than {MAX_STREAMS} OLE directory entries; the rest were not read")
    return streams


@dataclass
class JumpItem:
    kind: str                       # "automatic" or "custom"
    stream: str | None              # automatic: the stream's name (the entry number in hex)
    dest: DestEntry | None
    link: Shortcut | None
    problem: str | None = None


def read_automatic(data: bytes, problems: list[str]) -> tuple[int | None, list[JumpItem]]:
    """(DestList version, items) of an automaticDestinations-ms: one item per DestList entry, with the shortcut in
    its stream; then any stream no entry names."""
    streams = ole_streams(data, problems)
    version, entries = parse_destlist(streams.pop("DestList", b""), problems)
    store = streams.pop("DestListPropertyStore", b"")           # beside DestList from version 6 on
    if store.strip(b"\0"):
        problems.append(f"its DestListPropertyStore stream ({len(store)} bytes) is not decoded")
    items, used = [], set()
    for dest in entries:
        name = f"{dest.entry:x}"
        link, problem = None, None
        if name in streams:
            used.add(name)
            try:
                link = parse_lnk(streams[name])
            except ValueError as exc:
                problem = f"stream {name}: {exc}"
        else:
            problem = f"no stream {name} for DestList entry {dest.entry}"
        items.append(JumpItem("automatic", name, dest, link, problem))
    for name in sorted(set(streams) - used, key=lambda n: (len(n), n)):
        link, problem = None, "a stream no DestList entry names"
        try:
            link = parse_lnk(streams[name])
        except ValueError as exc:
            problem += f"; {exc}"
        items.append(JumpItem("automatic", name, None, link, problem))
    return version, items


# customDestinations-ms: lifted from dissect.target's CustomDestinationFile (see the module docstring). Its header is the
# version, the number of categories and a zero; then each category: its type; for a custom one (0) its name; for that and
# the application's tasks (2) the count of its shortcuts, for a known one (1: frequent or recent) which it is; the
# shortcuts, each after its CLSID; and the footer. So in 86 lists Windows 11 wrote (2026-12-23), each count right.
CUSTOM_VERSIONS = (2,)
CUSTOM_FOOTER = 0xBABFFBAB


def _custom_count(data: bytes) -> int | None:
    """How many shortcuts the categories of a customDestinations-ms count; None when they cannot be followed to the
    file's end."""
    footer, at, total = struct.pack("<I", CUSTOM_FOOTER), 12, 0
    try:
        for _ in range(struct.unpack_from("<I", data, 4)[0]):
            (kind,), count = struct.unpack_from("<I", data, at), 0
            at += 4
            if kind == 0:
                at += 2 + 2 * struct.unpack_from("<H", data, at)[0]
            if kind in (0, 2):
                (count,) = struct.unpack_from("<I", data, at)
            elif kind != 1:
                return None
            total += count
            at = data.find(footer, at + 4) + 4
            if at < 4:
                return None
    except struct.error:
        return None
    return total if at == len(data) else None


def read_custom(data: bytes, problems: list[str]) -> list[JumpItem]:
    """The shortcuts in a customDestinations-ms. As upstream, every shell link CLSID in the file starts a candidate
    (so a damaged list's are found too); candidates that are not shortcuts are skipped, and a total that is not what
    the list counts is reported."""
    if bytes(data) == struct.pack("<3i", 2, 0, 0):
        return []                                   # a list with no category, as Windows writes an empty one
    if len(data) < 20:
        raise ValueError("too short for a customDestinations-ms header")
    version, _, _, value_type = struct.unpack_from("<4i", data, 0)
    if version not in CUSTOM_VERSIONS:
        problems.append(f"customDestinations-ms version {version} (version 2 is the one known); read anyway")
    if value_type not in (0, 1, 2):
        problems.append(f"customDestinations-ms value type {value_type} is not known; read anyway")
    if struct.unpack_from("<I", data, len(data) - 4)[0] != CUSTOM_FOOTER:
        problems.append("customDestinations-ms has no 0xBABFFBAB footer (cut short?)")
    items, at, tried = [], 0, 0
    view = memoryview(data)
    while tried < MAX_SHORTCUTS:      # every candidate counts, not only the ones that parse
        at = data.find(LINK_CLSID, at)
        if at < 0:
            break
        tried += 1
        # a shortcut follows its CLSID: checked in place, so a run of bare CLSIDs costs no copy each
        if data[at + 16:at + 20] != b"\x4c\0\0\0" or data[at + 20:at + 36] != LINK_CLSID:
            at += 16
            continue
        try:
            link = parse_lnk(view[at + 16:at + 16 + MAX_LNK], whole=False)
        except ValueError:
            at += 16
            continue
        items.append(JumpItem("custom", None, None, link))
        at += 16
    if tried >= MAX_SHORTCUTS and data.find(LINK_CLSID, at) >= 0:
        problems.append(f"more than {MAX_SHORTCUTS} shortcut markers; the rest were not read")
    count = _custom_count(data)
    if count is None:
        problems.append(f"its categories cannot be followed to the file's end (damaged or cut short); {len(items)} "
                        f"shortcut(s) were found")
    elif count != len(items):
        problems.append(f"its categories count {count} shortcut(s); {len(items)} were read")
    return items


# -- shellbags -----------------------------------------------------------------------------------------------------

NTUSER_BAGS = ("Software\\Microsoft\\Windows\\Shell\\BagMRU",
               "Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU",
               "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU",
               "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU",
               "Software\\Classes\\Wow6432Node\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU")
USRCLASS_BAGS = ("Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU",
                 "Local Settings\\Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU",
                 "Wow6432Node\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU")


@dataclass
class Bag:
    key: str                        # the key holding the value
    slot: str                       # the value's name (its subkey has the same name)
    mru_position: int | None        # its place in the key's MRUListEx (0 = most recent)
    path: str
    item_type: str
    written: int | None             # the key holding the value: last written
    folder_written: int | None      # the folder's own subkey: last written
    modified: int | None            # times inside the shell item (UTC, 2 s)
    created: int | None
    accessed: int | None
    file_reference: int | None
    problem: str | None = None
    device: str | None = None       # a phone's or camera's USB VID, PID and serial, for it and every folder on it


def _mru_list(key) -> list[int]:
    try:
        raw = bytes(registry.value(key, "MRUListEx"))
    except Exception:
        return []
    slots = [v for (v,) in struct.iter_unpack("<I", raw[:len(raw) // 4 * 4])]
    return slots[:slots.index(0xFFFFFFFF)] if 0xFFFFFFFF in slots else slots


def _ts(key) -> int | None:
    from . import registry

    try:
        return registry.key_written_ns(key)
    except Exception:
        return None


def walk_bags(hive, root_path: str, problems: list[str], limit: int = MAX_BAG_ROWS):
    """Bags under one BagMRU key of a dissect.regf hive: each folder, then its subfolders, in MRU order (as dissect.
    target walks them, without recursion). Never raises."""
    try:
        root = registry.open_path(hive, root_path, problems)
    except Exception:
        return
    count = 0
    stack = [("key", root, root_path, "", 0, None)]
    while stack:
        task = stack.pop()
        if task[0] == "key":
            _, key, key_path, prefix, depth, device = task
            try:
                values = {value.name: value for value in key.values() if value.name.isdigit()}
            except Exception as exc:
                problems.append(f"{key_path}: its values cannot be read ({type(exc).__name__})")
                continue
            order = _mru_list(key)
            position = {str(slot): i for i, slot in enumerate(order)}
            written = _ts(key)
            names = sorted(values, key=lambda n: (position.get(n, len(order)), int(n)))
            stack.extend(("value", key, key_path, prefix, depth, name, values[name], position.get(name), written,
                          device) for name in reversed(names))
            continue
        _, key, key_path, prefix, depth, name, value, mru, written, device = task
        try:
            data = bytes(value.value)
        except Exception:
            problems.append(f"{key_path}\\{name}: the value cannot be read")
            count += 1                      # every value counts toward the limit, read or not
            if count > limit:
                problems.append(f"{root_path}: more than {limit} shellbags; the rest were not read")
                return
            continue
        try:
            sub = registry.child(key, name, problems)
        except Exception:
            sub = None
        sub_written = _ts(sub) if sub is not None else None
        items = list(shellitems.parse_shell_item_list(data))
        path = prefix
        if not items:
            count += 1
            if count > limit:
                problems.append(f"{root_path}: more than {limit} shellbags; the rest were not read")
                return
            yield Bag(key_path, name, mru, prefix, "empty", written, sub_written, None, None, None, None,
                      "an empty shell item list")
        for item in items:
            if not path and depth == 0 and isinstance(item, shellitems.FILE_ENTRY):
                path = "Desktop"            # BagMRU's top level is the Desktop's: a folder there is on the Desktop
            path = shellitems.path_of([item]) if not path else shellitems.path_of([_Named(path), item])
            device = getattr(item, "device", None) or device
            count += 1
            if count > limit:
                problems.append(f"{root_path}: more than {limit} shellbags; the rest were not read")
                return
            yield Bag(key_path, name, mru, path, item.kind, written, sub_written, item.modification_time,
                      item.creation_time, item.access_time, item.file_reference, item.problem, device)
        if sub is not None:
            if depth + 1 >= MAX_BAG_DEPTH:
                problems.append(f"{key_path}\\{name}: nested deeper than {MAX_BAG_DEPTH} levels; not read further")
            else:
                stack.append(("key", sub, f"{key_path}\\{name}", path, depth + 1, device))


class _Named:
    def __init__(self, name):
        self.name = name


# -- where they are ------------------------------------------------------------------------------------------------

RECENT = re.compile(r"(?i)^/(?:users/[^/]+/appdata/roaming/microsoft/(?:windows|office)/recent"
                    r"|documents and settings/[^/]+/(?:recent|application data/microsoft/office/recent))/[^/]+\.lnk$")
# What `lnk` reads by default: the Recent folders, and each user's Desktop and network shortcuts (NetHood: each share
# is a folder holding target.lnk), user activity all; Start Menu and program folders are mostly installers' own
# (the MCP server's round r1203: 8 runs reached for Desktop and NetHood after the default).
# The Desktop at any depth: its subfolders are where users keep shortcuts (the MCP server's round r1204: a default run
# said it covered Desktops and passed over a Desktop\Tools folder of 12). OneDrive's backup of the Desktop moves it into OneDrive's folder
USER_SHORTCUTS = re.compile(
    r"(?i)^/(?:users/[^/]+/(?:appdata/roaming/microsoft/(?:windows|office)/recent|(?:onedrive[^/]*/)?desktop(?:/[^/]+)*"
    r"|appdata/roaming/microsoft/windows/network shortcuts/[^/]+)"
    r"|documents and settings/[^/]+/(?:recent|application data/microsoft/office/recent|desktop(?:/[^/]+)*"
    r"|nethood/[^/]+))"
    r"/[^/]+\.lnk$")
JUMPLISTS = re.compile(r"(?i)^/users/[^/]+/appdata/roaming/microsoft/windows/recent/"
                       r"(?:automaticdestinations/[^/]+\.automaticdestinations-ms"
                       r"|customdestinations/[^/]+\.customdestinations-ms)$")
USER_HIVES = re.compile(r"(?i)^/(?:(?:users|documents and settings)/[^/]+/ntuser\.dat"
                        r"|(?:users/[^/]+/appdata/local|documents and settings/[^/]+/local settings/application data)"
                        r"/microsoft/windows/usrclass\.dat)$")


SHELL_FOLDERS = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders"


def moved_desktop(hive, path: str) -> str | None:
    """Where the account whose NTUSER.DAT this is (at `path` on the volume) has its Desktop, as its registry says it, if that is a
    place whose shortcuts USER_SHORTCUTS does not take: another drive, a share, a folder with another name. Else None."""
    try:
        said = registry.values(registry.open_path(hive, SHELL_FOLDERS)).get("Desktop")
    except KeyError:
        return None
    if not isinstance(said, str) or not (said := said.strip("\0").strip()):
        return None
    profile = path.rpartition("/")[0]
    text = re.sub(r"(?i)^%userprofile%", lambda _: "C:" + profile, said).replace("\\", "/")
    on_c = re.fullmatch(r"(?i)(?:c:|%systemdrive%)(/.*)", text)
    return None if on_c and USER_SHORTCUTS.match(posixpath.normpath(on_c[1]) + "/x.lnk") else said


def user_of(path: str) -> str | None:
    """The profile folder a path is under (Users\\NAME or Documents and Settings\\NAME)."""
    found = re.match(r"(?i)^/(?:users|documents and settings)/([^/]+)/", path)
    return found[1] if found else None


def jumplist_kind(name: str) -> str | None:
    lower = name.lower()
    if lower.endswith(".automaticdestinations-ms"):
        return "automatic"
    if lower.endswith(".customdestinations-ms"):
        return "custom"
    return None
