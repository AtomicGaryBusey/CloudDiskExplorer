"""An EnCase logical evidence file (L01) as a volume: its files and folders, read by l01.py from the media data of
the segment set (ewf.EwfDisk) and the ltree that says which bytes are which file. The root entry ("LogicalEntries")
is not listed; its children are the volume's top. Times are the ltree's cr, ac, wr and mo (POSIX seconds, as
documented; not seen set in a real L01 yet). A folder whose entry has data of its own (EnCase 7's records: a plist
parsed into a folder keeps a block of EnCase's properties there) lists it as a file "[folder data]" inside the
folder, which `stat` says is not a file of the source. check-archive compares each file with the MD5 and SHA-1 the
ltree records.
"""

from __future__ import annotations

import io
from datetime import datetime, timezone

from . import ArchiveError, ArchiveFS, Member
from .. import l01

FOLDER_DATA = "[folder data]"


def _media(fh):
    """The EwfDisk of an L01 behind the volume's file object (a SubFile over it)."""
    seen = 0
    while fh is not None and seen < 8:
        if getattr(fh, "l01", None) is not None:
            return fh
        fh = getattr(fh, "parent", None)
        seen += 1
    return None


class L01FS(ArchiveFS):
    kind = "l01"

    def __init__(self, fh):
        super().__init__(fh)
        self.media = _media(fh)
        if self.media is None:
            raise ArchiveError("L01: the volume is not over an L01's media data")
        self.root, self.items, self.rec = self.media.l01

    def summary(self) -> str:
        details = self.media.evidence.details
        text = f"EnCase logical evidence file (L01), {len(self.items)} entries"
        if details.get("acquired with"):
            text += f", written by EnCase {details['acquired with']}"
        return text + (f", root {self.root!r}" if self.root else "")

    def _scan(self) -> list[Member]:
        paths: list[str] = []
        out: list[Member] = []
        names_under: dict[int | None, set[str]] = {}
        total = 0
        for ref, entry in enumerate(self.items):
            name = entry.name.replace("/", "\\x2F")
            path = name if entry.parent is None else f"{paths[entry.parent]}/{name}"
            total += len(path)
            if total > l01.MAX_PATH_TOTAL:     # deep folders of long names: each path repeats its parents'
                raise ArchiveError(f"L01: the entries' paths come to more than {l01.MAX_PATH_TOTAL} characters")
            paths.append(path)
            names_under.setdefault(entry.parent, set()).add(entry.name)
            info = _info(entry)
            times = {}
            for code, field in l01.TIMES.items():
                seconds = l01._int(entry.values.get(code, ""))
                if seconds:
                    times[field] = seconds * 1_000_000_000
            if times:
                info["time"] = "the ltree's times (POSIX seconds, UTC as documented; not checked against a source)"
            member = Member(stored=path, kind="dir" if entry.folder else "file",
                            size=0 if entry.folder else l01.data_length(entry), ref=2 * ref, info=info, **times)
            if entry.flags & l01.DELETED:
                member.deleted = True
                member.info["note"] = "an entry the L01 records as deleted"
            out.append(member)
        for ref, entry in enumerate(self.items):
            if entry.folder and l01.data_length(entry):
                taken = names_under.get(ref, set())
                name, n = FOLDER_DATA, 1
                while name in taken:
                    n += 1
                    name = f"[folder data {n}]"
                out.append(Member(stored=f"{paths[ref]}/{name}", kind="file", size=l01.data_length(entry),
                                  ref=2 * ref + 1, info={
                                      "note": "not a file of the source: the data the L01 stores with the folder "
                                              "entry itself (EnCase's record properties)",
                                      "entry": f"of folder {paths[ref]}"}))
        return out

    def _open(self, member: Member, external: bool = True):
        entry = self.items[member.ref // 2]
        try:
            return io.BufferedReader(l01.EntryReader(self.media, entry))
        except l01.L01Error as exc:
            raise ArchiveError(str(exc)) from None

    def verify(self, member: Member):
        """check-archive: the file against the MD5 and SHA-1 the ltree records."""
        if member.ref % 2:
            return None, "folder data: no hash recorded"
        try:
            return l01.verify(self.media, self.items[member.ref // 2])
        except l01.L01Error as exc:
            return False, str(exc)


def _info(entry: l01.Entry) -> dict:
    v = entry.values
    info: dict = {}
    hashes = {name: v.get(code, "").strip().lower() for code, name in (("ha", "md5"), ("sha", "sha1"))}
    hashes = {k: x for k, x in hashes.items() if x and x not in l01.ZEROS}
    if hashes:
        info["comment"] = "hashes recorded: " + ", ".join(f"{k} {x}" for k, x in sorted(hashes.items()))
    if entry.flags:
        info["attributes"] = f"{entry.flags:#x} ({l01.flag_names(entry.flags)})"
    if entry.extents:
        first = entry.extents[0][0]
        info["entry"] = (f"data at {first} of the media data" + (f", {len(entry.extents)} extents"
                                                                  if len(entry.extents) > 1 else "")
                         + (f", sparse: filled from {entry.sparse_at}" if entry.sparse_at is not None else
                            ", sparse: one byte repeated" if entry.flags & l01.SPARSE else ""))
    deleted = l01._int(v.get("dl", ""))
    acquired = l01._int(v.get("aq", ""))
    extra = []
    if deleted:
        extra.append(f"deleted {_when(deleted)}")
    if acquired:
        extra.append(f"acquired {_when(acquired)}")
    short = v.get("snh", "").strip()
    if short:
        extra.append(f"short name {short.split(' ', 1)[-1]}")
    for code, label in (("id", "id"), ("mid", "GUID"), ("src", "source"), ("sub", "subject"), ("cid", "cid")):
        if v.get(code, "").strip():
            extra.append(f"{label} {v[code].strip()}")
    if extra:
        info["ltree"] = "; ".join(extra)
    if entry.notes:
        info["note"] = "; ".join(entry.notes)
    return info


def _when(seconds: int) -> str:
    try:
        return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return str(seconds)
