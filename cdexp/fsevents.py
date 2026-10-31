"""macOS FSEvents: the file-system change history fseventsd keeps in each volume's /.fseventsd folder.

Each file there is gzip-compressed and named by a hex event ID: one more than the highest event ID in it, except
the small 1SLD file written at each shutdown, named by its first. It holds
pages, each a 12-byte header (magic "1SLD", "2SLD" or "3SLD", 4 bytes not read, the page's size with its header)
and records: the path, relative to the volume's root, NUL-terminated; the event ID (8 bytes); flags (4); then for
2SLD and 3SLD the node ID (8: the inode, APFS's file ID); for 3SLD 4 more bytes, zero in every record seen. A record
keeps every change to one path since the page was started, its flags ORed together (a file created, written and
renamed is one record), so the history is per path and per page, not per change, and holds no times.

The flag bits were read against Apple's FSEvents API on a macOS 27.0.1 VM: the API replayed the volume's history
(FSEventStreamCreate since event 0, kFSEventStreamCreateFlagFileEvents) and its flags agreed with these names for
63,673 of the 63,674 events both had (the other: a Finder-info change the API also reports as an extended
attribute change), and its file IDs with the node IDs. A second run separated the bits the API reports as one:
0x100 was chmod's and chown's, 0x200 xattr -w's, 0x400 xattr -d's. 0x80 is set where a folder is created, 0x1 for
other items. 0x2000000 and 0x4000000 were only seen together, on the volume's root (path empty) once per boot, which
the API reports as mount and unmount both. 0x20000000 only on the empty-path record ending each session's 1SLD page
file (written at shutdown, beside the record of ".fseventsd/sl-compat"). The VM wrote only 1SLD and 3SLD pages;
2SLD (node ID, no last field) is read as others have described it, with no sample here.

Event IDs grew across the VM's boots. fseventsd-uuid names the history (others describe a new one when fseventsd
discards it; not seen here).
"""

from __future__ import annotations

import re
import struct
import zlib

FOLDER = "/.fseventsd"
NAME = re.compile(r"^[0-9a-fA-F]{16}$")
MAX_FILE = 64 << 20         # a page file's compressed size read (the VM's largest: 54 KiB)
MAX_DATA = 64 << 20         # and its decompressed size (the VM's largest: 437 KiB)
MAX_PATH = 1 << 16
MAX_MEMBERS = 64            # gzip members in a page file (the VM's: one each)
EXTRA = {b"1SLD": 0, b"2SLD": 8, b"3SLD": 12}

FLAGS = [(0x1, "created"), (0x80, "created"), (0x2, "removed"), (0x8, "renamed"), (0x10, "modified"),
         (0x4, "inode-metadata"), (0x100, "mode-or-owner"), (0x200, "xattr-modified"),
         (0x400, "xattr-removed"), (0x40, "finder-info"), (0x4000, "cloned"),
         (0x2000000 | 0x4000000, "mount-or-unmount")]
KINDS = [(0x1000000, "folder"), (0x400000, "symlink"), (0x800000, "file")]
HARD_LINK = 0x100000
KNOWN = HARD_LINK | 0x2000000 | 0x4000000
for _bit, _ in FLAGS + KINDS:
    KNOWN |= _bit
FLAG_NAMES = sorted({name for _, name in FLAGS})


def flag_names(flags: int) -> list[str]:
    """The flags' names, in FLAGS order, then any bit not named, as hex."""
    names = []
    for bit, name in FLAGS:
        if flags & bit and name not in names:
            names.append(name)
    names.extend(f"0x{1 << k:x}" for k in range(32) if flags & ~KNOWN & (1 << k))
    return names


def kind(flags: int) -> str | None:
    found = next((name for bit, name in KINDS if flags & bit), None)
    if flags & HARD_LINK:
        return f"{found or 'item'} (hard link)"
    return found


def decompress(raw: bytes, notes: list) -> bytes:
    """A page file's gzip members, at most MAX_DATA bytes; what a damaged or cut file holds before the damage."""
    out, pos, view = bytearray(), 0, memoryview(raw)
    for member in range(MAX_MEMBERS + 1):
        if pos >= len(raw):
            break
        if member == MAX_MEMBERS:
            notes.append(f"more than {MAX_MEMBERS} gzip members: the rest not read")
            break
        d = zlib.decompressobj(31)
        try:
            out += d.decompress(view[pos:], MAX_DATA + 1 - len(out))
        except zlib.error as exc:
            notes.append(f"gzip data damaged after {len(out)} bytes: {exc}")
            break
        if len(out) > MAX_DATA:
            notes.append(f"decompressed past {MAX_DATA} bytes: read that far")
            return bytes(out[:MAX_DATA])
        if not d.eof:
            notes.append(f"gzip data ends early, after {len(out)} bytes")
            break
        rest = d.unused_data
        if not rest.strip(b"\0"):
            break
        pos = len(raw) - len(rest)
    return bytes(out)


def records(data: bytes, notes: list):
    """Each record of a page file's decompressed data: {version, path (bytes), event_id, flags, node}."""
    pos = 0
    while pos < len(data):
        if len(data) - pos < 12:
            notes.append(f"{len(data) - pos} bytes after the last page, not a page header")
            return
        magic, _unknown, size = struct.unpack_from("<4sII", data, pos)
        extra = EXTRA.get(magic)
        if extra is None:
            notes.append(f"no page header at {pos} ({magic!r}): the rest not read")
            return
        end = pos + size
        if size < 12 or end > len(data):
            notes.append(f"the page at {pos} gives its size as {size}, past the data's end: read to the end")
            end = len(data)
        p = pos + 12
        while p < end:
            z = data.find(b"\0", p, min(end, p + MAX_PATH))
            if z < 0 or z + 13 + extra > end:
                notes.append(f"a record cut short at {p} in the page at {pos}")
                break
            path = data[p:z]
            event_id, flags = struct.unpack_from("<QI", data, z + 1)
            node = struct.unpack_from("<Q", data, z + 13)[0] if extra >= 8 else None
            p = z + 13 + extra
            yield {"version": magic.decode(), "path": path, "event_id": event_id, "flags": flags, "node": node}
        pos = end


def path_text(path: bytes) -> str:
    """The record's path as a volume path ("/" for the volume's root); bytes not UTF-8 as lone surrogates, as
    cli._printable shows them."""
    return "/" + path.decode("utf-8", "surrogateescape")


def renames(found: list[dict]) -> dict[int, int]:
    """{event ID: event ID} pairing a rename's two records: both renamed, the same node, adjacent event IDs."""
    by_id = {r["event_id"]: r for r in found if r["flags"] & 0x8 and r["node"]}
    pairs = {}
    for event_id, r in by_id.items():
        other = by_id.get(event_id + 1)
        if other is not None and other["node"] == r["node"] and event_id not in pairs:
            pairs[event_id], pairs[event_id + 1] = event_id + 1, event_id
    return pairs
