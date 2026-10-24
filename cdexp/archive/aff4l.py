"""An AFF4 logical image (AFF4-L: files, not a disk) as a volume: its files and folders by their original names.

The container is read by aff4.Aff4LogicalImage. Each aff4:FileImage is a member named by its aff4:originalFileName,
kept as recorded: a Windows path (backslashes) is split at them, its drive letter kept as a note, a UNC path
(\\\\server\\share\\...) noted as one; an aff4:Folder is a directory. Times are the image's aff4:lastWritten (modified),
aff4:lastAccessed, aff4:recordChanged (metadata change) and aff4:birthTime (created), each recorded with its UTC
offset, shown in UTC; the offsets as recorded are in the member's details.
"""

from __future__ import annotations

import io
import re
from datetime import datetime, timezone

from . import ArchiveFS, ArchiveError, Member
from .. import aff4

TIME = re.compile(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)?")


def xsd_time(text: str | None) -> tuple[int | None, str | None]:
    """(ns since 1970 UTC, the offset recorded: "+10:00", "Z", or None when it records none) of an xsd:dateTime."""
    m = TIME.fullmatch((text or "").strip())
    if not m:
        return None, None
    year, month, day, hour, minute, second = (int(g) for g in m.groups()[:6])
    zone = m.group(8)
    try:
        when = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError:
        return None, None
    ns = int(when.timestamp()) * 1_000_000_000 + int((m.group(7) or "0").ljust(9, "0"))
    if zone and zone != "Z":
        sign = -1 if zone[0] == "+" else 1
        ns += sign * (int(zone[1:3]) * 3600 + int(zone[4:6]) * 60) * 1_000_000_000
    return ns, zone


class _Data(io.RawIOBase):
    """One file's data: a stream of aff4.py's (`size`, `read(offset, length)`) as a seekable file."""

    def __init__(self, stream):
        self.stream, self.pos, self.size = stream, 0, stream.size

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = max(0, offset if whence == io.SEEK_SET else self.pos + offset if whence == io.SEEK_CUR
                       else self.size + offset)
        return self.pos

    def readinto(self, buffer):
        want = min(len(buffer), max(0, self.size - self.pos))
        try:
            data = self.stream.read(self.pos, want) if want else b""
        except (aff4.Aff4Error, aff4.Aff4ReadError) as exc:
            raise ArchiveError(str(exc)) from None
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)


class Aff4LogicalFS(ArchiveFS):
    kind = "aff4l"

    def __init__(self, fh):
        super().__init__(fh)
        try:
            self.image = aff4.Aff4LogicalImage(fh, "")
        except (aff4.Aff4Error, aff4.Aff4ReadError) as exc:
            raise ArchiveError(f"AFF4 logical image: {exc}") from None

    def summary(self) -> str:
        return self.image.describe()

    def _scan(self) -> list[Member]:
        out = []
        for ref, item in enumerate(self.image.items):
            name = item["name"]
            info: dict = {"urn": item["urn"], "method": item["stored_as"]}
            if name is None:
                name = item["urn"]
                info["note"] = "no aff4:originalFileName: named by its URN"
            windows = "\\" in name and not name.startswith("/")
            if name.startswith("\\\\"):
                info.setdefault("note", "a UNC path (\\\\server\\share)")
            times, zones = {}, {}
            for key, field in (("lastWritten", "mtime"), ("lastAccessed", "atime"), ("recordChanged", "ctime"),
                               ("birthTime", "btime")):
                ns, zone = xsd_time(item["times"].get(key))
                if ns is not None:
                    times[field] = ns
                    zones[key] = item["times"][key]
                elif key in item["times"]:
                    info.setdefault("note", f"aff4:{key} {item['times'][key]!r} is not a time")
            if zones:
                info["time"] = "the container's aff4: times, as recorded: " + ", ".join(
                    f"{k} {v}" for k, v in zones.items())
            if item["hashes"]:
                info["comment"] = "hashes recorded: " + ", ".join(f"{k} {v}" for k, v in sorted(item["hashes"].items()))
            out.append(Member(stored=name, kind="dir" if item["folder"] else "file", size=item["size"] or 0, ref=ref,
                              backslash=windows, info=info, **times))
        return out

    def _open(self, member: Member):
        item = self.image.items[member.ref]
        try:
            stream = self.image.open(item["urn"])
        except (aff4.Aff4Error, aff4.Aff4ReadError) as exc:
            raise ArchiveError(str(exc)) from None
        problem = getattr(stream, "problem", None)
        if problem:
            member.info.setdefault("caution", problem)
        return io.BufferedReader(_Data(stream))

    def verify(self, member: Member):
        """check-archive: the file against the hashes the container records, and a hash-based image's blocks
        against the SHA-512 each is named by."""
        try:
            return self.image.verify(self.image.items[member.ref]["urn"], self.image.items[member.ref])
        except (aff4.Aff4Error, aff4.Aff4ReadError) as exc:
            return False, str(exc)

    def details(self, member: Member) -> list[tuple[str, str]]:
        out = super().details(member)
        if member.info.get("urn"):
            out.insert(0, ("AFF4 URN", member.info["urn"]))
        return [(label, value) for label, value in out if label != "compression"] + \
            ([("stored as", member.info["method"])] if member.info.get("method") else [])
