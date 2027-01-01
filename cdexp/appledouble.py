"""AppleDouble files: `._NAME`, in which macOS keeps what a volume has no place for. Beside a file on FAT, exFAT, NTFS or a network share, and in
the ZIP (`__MACOSX/`) and tar archives that macOS makes. They hold the file's extended attributes (where it was downloaded from, its quarantine),
its Finder information and its resource fork.

The layout, all big-endian: magic 0x00051607, version, 16 bytes of filler, a count, and for each part its type, offset and length. Part 9 is the
Finder information (32 bytes); macOS puts the extended attributes after it, behind "ATTR" (its kernel's vfs_xattr.c). Part 2 is the resource fork.
Compared with macOS 27 by tests/macos/compare.py.

Anyone can write such a file: what one says is said to be from it. All its counts, offsets and lengths are checked."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field

from .bounded import Notes
from .unread import failed_because, unanswered

MAGIC, VERSIONS = 0x00051607, (0x00010000, 0x00020000)
HEAD = 1 << 20                  # bytes of one file read for its parts and attributes
MAX_PARTS, MAX_ATTRIBUTES = 64, 1 << 12
RESOURCE, FINDER = 2, 9
# What macOS writes where the file has no resource fork (to FAT, for one): these 286 bytes, an empty resource map and a text in
# the room that the format keeps for the system. Compared whole: the text alone can be anywhere in a fork that has contents.
_NO_RESOURCES = struct.pack(">4I", 256, 256, 0, 30)
BLANK_FORK = ((_NO_RESOURCES + b"This resource fork intentionally left blank   ").ljust(256, b"\0") + _NO_RESOURCES + bytes(8)
              + struct.pack(">3H", 28, 30, 0xFFFF))
FINDER_INFO, RESOURCE_FORK = "com.apple.FinderInfo", "com.apple.ResourceFork"


@dataclass
class Attribute:
    name: str
    size: int
    value: bytes | None         # None: not in what was read, and said in `problems`


@dataclass
class Double:
    attributes: list[Attribute] = field(default_factory=list)
    problems: Notes = field(default_factory=Notes)

    def value(self, name: str) -> bytes | None:
        return next((a.value for a in self.attributes if a.name == name), None)


def parse(raw: bytes, size: int | None = None) -> Double | None:
    """What an AppleDouble file holds, from its first bytes (`size`: the whole file's); None where it is not one."""
    size = len(raw) if size is None else size
    if len(raw) < 26:
        return None
    magic, version, count = struct.unpack_from(">II16xH", raw)
    if magic != MAGIC or version not in VERSIONS:
        return None
    double = Double()
    room = [len(raw)]           # parts do not overlap: the values are no more than the file together
    given = [(0, 26 + 12 * min(count, MAX_PARTS))]              # the bytes of each: the table of the parts, then what is given

    def held(what: str, at: int, length: int) -> bytes | None:
        if at + length > size:
            double.problems.append(f"{what} is said to end at byte {at + length}, past the file's end")
            return None
        if at + length > len(raw):
            double.problems.append(f"{what} is past the first {len(raw)} bytes, which are all that is read")
            return None
        room[0] -= length
        if room[0] < 0:
            double.problems.append(f"{what} is not read: the parts overlap, and are more than the file together")
            return None
        if length:
            given.append((at, at + length))
        return raw[at:at + length]

    if count > MAX_PARTS:
        double.problems.append(f"{count} parts: the first {MAX_PARTS} read")
    met = set()
    for i in range(min(count, MAX_PARTS)):
        if 26 + 12 * (i + 1) > len(raw):
            double.problems.append("the table of its parts is cut short")
            break
        kind, at, length = struct.unpack_from(">III", raw, 26 + 12 * i)
        if kind in met:
            double.problems.append(f"a second part of type {kind}, not read")
            continue
        met.add(kind)
        if kind == FINDER and length:
            info = held("the Finder information", at, min(length, 32))
            if info and any(info):
                double.attributes.append(Attribute(FINDER_INFO, len(info), info))
            if length > 32 + 2:
                _attributes(raw, at + 34, at + length, held, double)
        elif kind == RESOURCE and length:
            if len(raw) < at + length <= size:              # a large one, as any may be
                double.attributes.append(Attribute(RESOURCE_FORK, length, None))
                continue
            fork = held("the resource fork", at, length)
            if fork != BLANK_FORK:
                double.attributes.append(Attribute(RESOURCE_FORK, length, fork))
    given.sort()
    shared, furthest = 0, 0
    for begin, end in given:            # each against all before it: a long one can hold several
        shared += begin < furthest
        furthest = max(furthest, end)
    if shared:
        double.problems.append(f"{shared} of its values lie over another, or over the table of its parts: macOS writes none so")
    return double


def _attributes(raw: bytes, at: int, end: int, held, double: Double) -> None:
    """The attributes listed from `at`, in the part that ends at `end`."""
    if raw[at:at + 4] != b"ATTR" or len(raw) < at + 36:
        return
    count = struct.unpack_from(">H", raw, at + 34)[0]
    if count > MAX_ATTRIBUTES:
        double.problems.append(f"{count} attributes: the first {MAX_ATTRIBUTES} read")
    at += 36
    for _ in range(min(count, MAX_ATTRIBUTES)):
        named = raw[at + 10] if at + 11 <= len(raw) else 0
        if at + 11 + named > min(end, len(raw)):
            double.problems.append("the list of its attributes is cut short" if at + 11 + named > end else
                                   f"the list of its attributes goes past the first {len(raw)} bytes, which are all that is read")
            return
        offset, length = struct.unpack_from(">II", raw, at)
        name = raw[at + 11:at + 11 + named].split(b"\0")[0].decode("utf-8", "backslashreplace")
        double.attributes.append(Attribute(name, length, held(f"the attribute {name}", offset, length)))
        at = at + 11 + named + 3 & ~3


def meaning(name: str, value: bytes | None) -> str | None:
    """What an attribute of macOS's says, in words; None for any other."""
    from . import quarantine
    from .cli import _time

    if value is None and name == RESOURCE_FORK:
        return f"past the first {HEAD >> 20} MiB of the file, which are all that is read"
    if value is None or len(value) > quarantine.MAX_ATTRIBUTE:
        return None
    if name == quarantine.ATTRIBUTE:
        told = quarantine.parse_attribute(value)
        return told and ", ".join(filter(None, [f"quarantined {_time(told['time'])}" if told["time"] else "quarantined",
                                                told["agent"] and f"by {told['agent']}", f"flags {told['flags']:04x}"]))
    if name == quarantine.WHERE_FROMS:
        return " | ".join(quarantine.where_froms(value)) or None
    if name == quarantine.DOWNLOADED:
        when = quarantine.downloaded(value)
        return _time(when) if when is not None else None
    return None


# what macOS writes for a character that Microsoft's file systems do not take in a name (U+F001 to U+F01F: controls)
KEPT = {**{chr(0xF000 + c): chr(c) for c in range(1, 32)}, **dict(zip(map(chr, range(0xF020, 0xF02A)), '"*:<>?\\| .', strict=True))}


def mac_name(name: str) -> str | None:
    """The name as a Mac shows it, where macOS wrote another character for one that the file system refuses; None: the same."""
    shown = "".join(KEPT.get(c, c) for c in name)
    return shown if shown != name else None


def link_target(raw: bytes, size: int) -> str | None:
    """Where a symbolic link leads that is kept as a file (macOS on FAT and exFAT; Samba and Linux on a share); None for any other file."""
    if size != 1067 or raw[:5] != b"XSym\n" or not raw[5:9].isdigit() or len(raw) < 1067:
        return None
    target = raw[43:43 + int(raw[5:9])]
    return target.decode("utf-8", "backslashreplace") if hashlib.md5(target, usedforsecurity=False).hexdigest().encode() == raw[10:42] else None


def link_of(volume, disk, row) -> str | None:
    from . import files

    if row["kind"] != "file" or row["size"] != 1067:
        return None
    try:
        return link_target(b"".join(files.stream(volume, disk, row, size=1067)), 1067)
    except Exception as exc:
        if unanswered(exc) is not None:
            raise
        return None                 # (what cannot be read is said of the contents)


def is_double(path: str) -> bool:
    return path.rsplit("/", 1)[-1].startswith("._") and len(path.rsplit("/", 1)[-1]) > 2


def belongs_to(path: str) -> str:
    """The path of the file that the AppleDouble file at `path` is about."""
    folder, name = path.rsplit("/", 1)
    if folder == "/__MACOSX" or folder.startswith("/__MACOSX/"):        # (and not /__MACOSX_old)
        folder = folder.removeprefix("/__MACOSX")
    return f"{folder}/{name[2:]}"


def paths_for(path: str) -> list[str]:
    """Where the AppleDouble file of the entry at `path` would be: beside it, or in the folder that macOS's ZIP files keep them in."""
    folder, name = path.rsplit("/", 1)
    return [f"{folder}/._{name}", f"/__MACOSX{folder}/._{name}"] if name else []


def read(session_volume, disk, row) -> Double | None:
    """The AppleDouble file of an index row, or None where it is not one. An error of reading it is raised."""
    from . import files

    size = row["size"] or 0
    if row["kind"] != "file" or size < 26:
        return None
    return parse(b"".join(files.stream(session_volume, disk, row, size=min(size, HEAD))), size)


def details(volume, disk, index, row) -> dict | None:
    """What the AppleDouble file of an entry holds (or the entry itself, where it is one), in the form of xattrs.details; None: there is none."""
    from .ntfsmeta import preview

    out: dict = {"attributes": [], "problems": []}
    own = is_double(row["path"])
    found = [row] if own else [r for p in paths_for(row["path"]) for r in index.lookup_all(p)
                               if r["kind"] == "file" and bool(r["deleted"]) == bool(row["deleted"])][:4]
    for one in found:
        try:
            double = read(volume, disk, one)
        except Exception as exc:
            if unanswered(exc) is not None:
                raise
            out["problems"].append(f"{one['path']}: not read: {failed_because(exc)}")
            continue
        if double is None:
            continue
        where = "in this file, for the file it is named after" if own else f"in {one['path']}"
        for a in double.attributes:
            try:
                means = meaning(a.name, a.value)
            except Exception as exc:            # one value loses only its own meaning
                means = None
                out["problems"].append(f"{one['path']}: {a.name}: {failed_because(exc)}")
            out["attributes"].append({
                "name": a.name, "size": a.size, "where": where, "meaning": means,
                "preview": None if a.value is None else preview(a.value.removesuffix(b"\0")),
                "sha256": None if a.value is None else hashlib.sha256(a.value).hexdigest(),
                **({"value_hex": a.value.hex()} if a.value is not None and len(a.value) <= 4096 else {})})
        out["problems"] += [f"{one['path']}: {p}" for p in double.problems]
    return out if out["attributes"] or out["problems"] else None
