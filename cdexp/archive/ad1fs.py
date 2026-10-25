"""An AD1 logical image (FTK Imager's: files, not a disk) as a volume: its files and folders under the name of the
folder imaged, as recorded (C:\\cdexp-scratch\\ad1src: split at its backslashes, the drive kept as the first
component). Read by ad1.Ad1Image. Times are the image's own, accessed, created, modified and (from an NTFS source)
the MFT record's change, as recorded in UTC (FTK Imager 8.3); the recorded text is in the member's details. Deleted
entries (type 2) are listed as deleted. check-archive compares each file with the MD5 and SHA-1 the image records.
"""

from __future__ import annotations

import io

from . import ArchiveError, ArchiveFS, Member
from .. import ad1

MULTI = "Custom Content Image([Multi])"     # an image of several sources: each top entry names its own


class Ad1FS(ArchiveFS):
    kind = "ad1"

    def __init__(self, fh):
        super().__init__(fh)
        try:
            self.image = ad1.Ad1Image(fh)
        except (ad1.Ad1Error, OSError) as exc:
            raise ArchiveError(f"AD1: {exc}") from None

    def summary(self) -> str:
        return self.image.describe()

    def _scan(self) -> list[Member]:
        top = [] if self.image.name == MULTI else [p for p in self.image.name.replace("/", "\\").split("\\") if p]
        out = []
        for ref, entry in enumerate(self.image.entries):
            info: dict = {"entry": f"at {entry.offset} of the image"}
            times, recorded = {}, []
            for code, field in ad1.TIMES.items():
                text = entry.meta.get(code)
                if text is None:
                    continue
                ns = ad1.parse_time(text)
                if ns is None:
                    info.setdefault("note", f"a time {text!r} that is not one")
                else:
                    times[field] = ns
                    recorded.append(f"{field} {text}")
            if recorded:
                info["time"] = "the image's times, recorded in UTC: " + ", ".join(recorded)
            hashes = {name: entry.meta[code] for code, name in ad1.HASHES.items() if entry.meta.get(code)}
            if hashes:
                info["comment"] = "hashes recorded: " + ", ".join(f"{k} {v}" for k, v in sorted(hashes.items()))
            if entry.kind.startswith("type "):
                info["note"] = f"an entry of {entry.kind}, listed as a file"
            stored = "\\".join(top + entry.path + [entry.name])
            out.append(Member(stored=stored, kind="dir" if entry.kind == "dir" else "file",
                              size=entry.size if entry.kind != "dir" else 0, ref=ref, backslash=True, info=info,
                              **times))
            if entry.kind == "deleted":
                out[-1].deleted = True
                out[-1].info["note"] = "an entry the image records as deleted"
        return out

    def _open(self, member: Member):
        try:
            return io.BufferedReader(ad1.Ad1File(self.image, self.image.entries[member.ref]))
        except ad1.Ad1Error as exc:
            raise ArchiveError(str(exc)) from None

    def verify(self, member: Member):
        """check-archive: the file against the MD5 and SHA-1 the image records."""
        try:
            return ad1.verify(self.image, self.image.entries[member.ref])
        except ad1.Ad1Error as exc:
            return False, str(exc)
