"""Windows Prefetch files (.pf, "SCCA"): which program ran, how often, when last, and what it loaded.

Ported from dissect.target's `Prefetch` class (Copyright (c) Fox-IT, https://www.fox-it.com; AGPL-3.0-or-later),
https://github.com/fox-it/dissect.target/blob/b983c57245d9e5c09822a59ebe29f0311827205d/dissect/target/plugins/os/
windows/prefetch.py (commit b983c57245d9e5c09822a59ebe29f0311827205d, 2026-10-20). The Target and record wiring is
dropped and the cstruct definitions are written out as struct offsets, each checked against libscca's documentation
of the format (https://github.com/libyal/libscca/blob/dacbc4adb90aeb428830fcb2b31c1388860d7c30/documentation/
Windows%20Prefetch%20File%20%28PF%29%20format.asciidoc). Where the two differ, the documentation is followed:

- version 17 (XP, 2003): the last run time is a FILETIME (8 bytes) at 120 and the run count is at 144; upstream reads
  4 bytes of the time and the run count from 128;
- version 23 (Vista, 7): one run time; upstream also returns the 16 unknown bytes after it as earlier run times;
- version 26 (8, 8.1): missing from upstream's table; eight run times at 128, run count at 208;
- version 30 (Windows 10) has two layouts of its file information: 220 bytes (as version 26, run count at 208) and
  212 bytes (run count at 200), told apart by where the file metrics array starts (304 or 296); upstream reads 208
  for both. Version 31 (Windows 11) is the 212-byte layout;
- volumes (device path, creation time, serial number) are read, which upstream does not.

Windows 10 and later compress the file ("MAM\\x04", the uncompressed size, then XPRESS Huffman); it is decompressed
with cdexp.xpress, which stops at the size the header gives (dissect.util's decoder can drop the last symbols:
fox-it/dissect.util#144). "MAM\\x84" carries a CRC32 after the size, which is skipped, not checked.

Every offset and count is checked against the file; a damaged file raises PrefetchError, never anything else.
Read from the evidence as bytes; nothing here writes.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from . import xpress

MAX_PF = 16 << 20            # a .pf file (compressed or not) larger than this is not read
MAX_UNCOMPRESSED = 16 << 20  # nor one that says it decompresses to more
MAX_FILES = 1024             # file names kept per prefetch file (the count is kept whole)
MAX_VOLUMES = 64
FILETIME_EPOCH = 116_444_736_000_000_000
HEADER = 84
# version -> (file information size, file metrics entry size, volume information entry size)
VERSIONS = {17: (68, 20, 40), 23: (156, 32, 104), 26: (220, 32, 104), 30: (220, 32, 96), 31: (212, 32, 96)}


class PrefetchError(ValueError):
    pass


@dataclass
class Volume:
    device_path: str
    serial: str                  # XXXX-XXXX, as `dir` shows it
    created_ns: int | None       # UTC


@dataclass
class Prefetch:
    version: int
    executable: str
    prefetch_hash: str           # 8 hex digits, as in the file name
    run_count: int
    run_times_ns: list[int]      # UTC, most recent first; up to 8 from version 26 on
    volumes: list[Volume] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    files_total: int = 0
    compressed: bool = False
    notes: list[str] = field(default_factory=list)


NAME_CHARS = 29                 # the executable name's room in the header: a longer one is cut to this


def split_device(path: str | None) -> tuple[str | None, str | None]:
    """(the device a loaded file's path starts with, the path within that volume): \\VOLUME{...} or
    \\DEVICE\\HARDDISKVOLUMEn (any \\DEVICE\\NAME), then the rest from its backslash. (None, path) when it starts
    with neither."""
    if not path:
        return None, path
    upper = path.upper()
    if upper.startswith("\\VOLUME{"):
        end = path.find("}")
        if end > 0:
            return path[:end + 1], path[end + 1:] or "\\"
    if upper.startswith("\\DEVICE\\"):
        cut = path.find("\\", len("\\DEVICE\\"))
        if cut > 0:
            return path[:cut], path[cut:]
    return None, path


def executable_path(pf: Prefetch) -> tuple[str | None, str | None]:
    """(the executable's own path among the files it loaded, as recorded: \\DEVICE\\HARDDISKVOLUME1\\... or
    \\VOLUME{...}\\..., or None; a note when that is uncertain). The header holds only the name, cut at 29
    characters; the loaded files hold the full path. A cut name matches the start of a file's name; when several paths
    match, the first is given and the note names how many."""
    want = (pf.executable or "").upper()
    if not want:
        return None, None
    found = []
    for path in pf.files:
        leaf = path.rsplit("\\", 1)[-1].upper()
        if leaf == want or (len(want) >= NAME_CHARS and leaf.startswith(want)):
            if path not in found:
                found.append(path)
    if not found:
        listed = "" if len(pf.files) >= pf.files_total else f" (only the first {len(pf.files)} of {pf.files_total} read)"
        note = f"the executable's own path is not among the files it loaded{listed}"
        devices = sorted({v.device_path.upper() for v in pf.volumes if v.device_path})
        if not listed and devices and pf.files and all(
                any(path.upper().startswith(device + "\\") for device in devices) for path in pf.files):
            # Every file listed is on a volume the prefetch file names, and the program's own is not among them:
            # it was most likely started from another volume, which the file does not record (the cdexp MCP
            # server's round r1112: two installers run from a CD on the Hacking Case; their prefetch files name
            # only \DEVICE\HARDDISKVOLUME1 and hold no CD path to take). An inference, and said as one
            # Not "likely", though (the MCP server's round r1218): on the Hacking Case's XP volume WHOIS.EXE,
            # LSASS.EXE and SVCHOST.EXE are on that volume and absent from their own lists too
            note += ("; every file listed is on " + ", ".join(devices[:4]) + ". The program may have been "
                     "started from another volume (a CD, a removable drive or a network share), which a prefetch "
                     "file does not record, but a program on this volume can be missing from its own list too "
                     "(seen on XP for system programs and others): where it ran from is not known from this file. "
                     "executable_candidates_here lists files of its name on this volume; look for its path in "
                     "UserAssist, a shortcut or a jump list")
        return None, note
    if len(found) > 1:
        return found[0], f"{len(found)} loaded files have the executable's name: executable_path is the first"
    return found[0], None


def _ns(filetime: int) -> int | None:
    if not filetime or filetime < FILETIME_EPOCH // 2 or filetime >= 0x7FFFFFFFFFFFFFFF:
        return None
    return (filetime - FILETIME_EPOCH) * 100


def _utf16(raw: bytes) -> str:
    return raw.decode("utf-16-le", "replace").split("\0", 1)[0]


def decompress(data: bytes) -> bytes:
    """The SCCA bytes of a MAM-compressed prefetch file. Raises PrefetchError."""
    if len(data) < 8 or data[:3] != b"MAM" or data[3] not in (0x04, 0x84):
        raise PrefetchError("not a MAM-compressed file")
    size, = struct.unpack_from("<I", data, 4)
    if size > MAX_UNCOMPRESSED:
        raise PrefetchError(f"it says it decompresses to {size} bytes, more than the {MAX_UNCOMPRESSED} read")
    start = 12 if data[3] == 0x84 else 8
    try:
        return xpress.decompress(data[start:], size)
    except (ValueError, IndexError, struct.error) as exc:
        raise PrefetchError(f"the compressed data is damaged: {exc}") from None


def parse(data: bytes) -> Prefetch:
    """A prefetch file, compressed or not. Raises PrefetchError when it is not one or is damaged."""
    if len(data) > MAX_PF:
        raise PrefetchError(f"{len(data)} bytes, more than the {MAX_PF} read")
    compressed = data[:3] == b"MAM"
    if compressed:
        data = decompress(data)
    if len(data) < HEADER or data[4:8] != b"SCCA":
        raise PrefetchError("no SCCA signature: not a prefetch file")
    version, = struct.unpack_from("<I", data, 0)
    if version not in VERSIONS:
        raise PrefetchError(f"format version {version} is not known (17, 23, 26, 30, 31)")
    info_size, metric_size, volume_size = VERSIONS[version]
    if len(data) < HEADER + 36:
        raise PrefetchError("cut short in its file information")
    (metrics_at, metrics_count, _trace_at, _trace_count, names_at, names_size, volumes_at, volumes_count,
     volumes_size) = struct.unpack_from("<9I", data, HEADER)
    notes = []
    if version == 30 and metrics_at == HEADER + 212:
        info_size = 212                       # the later Windows 10 layout
    if len(data) < HEADER + info_size:
        raise PrefetchError("cut short in its file information")
    info = HEADER
    if version == 17:
        times = [struct.unpack_from("<Q", data, info + 36)[0]]
        run_count, = struct.unpack_from("<I", data, info + 60)
    elif version == 23:
        times = [struct.unpack_from("<Q", data, info + 44)[0]]
        run_count, = struct.unpack_from("<I", data, info + 68)
    else:
        times = list(struct.unpack_from("<8Q", data, info + 44))
        run_count, = struct.unpack_from("<I", data, info + (116 if info_size == 212 else 124))
    run_times = [ns for ns in map(_ns, times) if ns is not None]
    name = _utf16(data[16:76])
    pf_hash, = struct.unpack_from("<I", data, 76)
    found = Prefetch(version, name, f"{pf_hash:08X}", run_count, run_times, compressed=compressed, notes=notes)

    # File names: the file metrics array points into the filename strings
    if names_at > len(data) or names_at + names_size > len(data):
        notes.append("the filename strings run past the end of the file: names not read")
    elif metrics_at + metrics_count * metric_size > len(data):
        notes.append("the file metrics array runs past the end of the file: names not read")
    else:
        found.files_total = metrics_count
        name_at, count_at = (8, 12) if version == 17 else (12, 16)
        for n in range(min(metrics_count, MAX_FILES)):
            entry = metrics_at + n * metric_size
            offset, chars = struct.unpack_from("<II", data, entry + name_at)[0], \
                struct.unpack_from("<I", data, entry + count_at)[0]
            if offset + 2 * chars > names_size:
                notes.append(f"file metrics entry {n} points outside the filename strings")
                continue
            start = names_at + offset
            found.files.append(_utf16(data[start:start + 2 * chars]))
        if metrics_count > MAX_FILES:
            notes.append(f"{metrics_count} files referenced: the first {MAX_FILES} are listed")

    # Volumes: device path, creation time and serial number; offsets count from the volumes information
    if volumes_count > MAX_VOLUMES:
        notes.append(f"{volumes_count} volumes: only the first {MAX_VOLUMES} read")
    for n in range(min(volumes_count, MAX_VOLUMES)):
        entry = volumes_at + n * volume_size
        if entry + 20 > len(data):
            notes.append(f"volume {n} runs past the end of the file")
            break
        path_at, chars, created, serial = struct.unpack_from("<IIQI", data, entry)
        start = volumes_at + path_at
        path = _utf16(data[start:start + 2 * chars]) if start + 2 * chars <= len(data) else None
        if path is None:
            notes.append(f"volume {n}'s device path runs past the end of the file")
        found.volumes.append(Volume(path or "", f"{serial >> 16:04X}-{serial & 0xFFFF:04X}", _ns(created)))
    return found
