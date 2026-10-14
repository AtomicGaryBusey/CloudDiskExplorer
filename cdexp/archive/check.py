"""check-archive: read every member and check it against what the archive recorded about it.

- zip, 7z, RAR: the CRC-32 stored for each member, over the member as read (decompressed).
- cabinets: the checksum of each data block (CFDATA) the member's bytes come from, when the cabinet has them
  (MS-CAB lets a writer leave them zero).
- gzip, bzip2, xz (single files, and the stream around a tar): their own checks, run as the data is decompressed
  (gzip's CRC-32 and size, bzip2's block and stream CRCs, xz's check of each block).
- zip: the member's local header against its central directory entry (a name or size that differs is a sign of an
  edited archive, or of a reader being shown something else).
- tar keeps no checksum of the data (only of each header, checked when it is listed).

Every member's bytes are read once, so the whole archive is read (and, when remote, downloaded).
"""

from __future__ import annotations

import zlib
from typing import Iterator

from . import ArchiveError, ArchiveFS

CHUNK = 1 << 20


def _crc_of(stream, size: int) -> tuple[int, int]:
    crc, total = 0, 0
    while total < size:
        block = stream.read(min(CHUNK, size - total))
        if not block:
            break
        crc = zlib.crc32(block, crc)
        total += len(block)
    return crc, total


def check(fs: ArchiveFS, log=None) -> Iterator[dict]:
    """One row per member with data, plus rows for the archive itself."""
    log = log or (lambda _m: None)
    members = fs.entries()
    for problem in fs.problems:
        yield {"path": "(archive)", "status": "bad", "method": "", "size": None, "stored_crc": "", "read_crc": "",
               "detail": problem}
    wrapper = getattr(fs, "wrapper", None) if fs.kind == "tar" else (fs.kind if fs.kind in ("gzip", "bzip2", "xz", "zstd") else None)
    if wrapper and fs.kind == "tar":
        # the compressed stream around the tar: decompress all of it, so its own checks run end to end
        stream = fs.fh
        log(f"checking the {wrapper} stream")
        try:
            stream.seek(0)
            _, total = _crc_of(stream, stream.size)
            yield {"path": f"({wrapper} stream)", "status": "ok", "method": wrapper, "size": total, "stored_crc": "",
                   "read_crc": "", "detail": f"{stream.members} stream(s); their own checks passed"}
        except ArchiveError as exc:
            yield {"path": f"({wrapper} stream)", "status": "bad", "method": wrapper, "size": None, "stored_crc": "",
                   "read_crc": "", "detail": str(exc)}
    files = [m for m in members if m.kind in ("file", "symlink") and m.ref is not None and not m.hardlink]
    for n, member in enumerate(files, 1):
        if n % 200 == 0:
            log(f"  {n}/{len(files)} members")
        row = {"path": member.path, "status": "ok", "method": member.info.get("method", ""), "size": member.size,
               "stored_crc": "", "read_crc": "", "detail": ""}
        stored = member.info.get("crc32")
        if stored is not None:
            row["stored_crc"] = f"{stored:08x}"
        if member.info.get("encrypted") and not (fs.password and getattr(fs, "decrypts", False)):
            yield {**row, "status": "unchecked", "detail": f"encrypted ({member.info['encrypted']})"}
            continue
        if member.info.get("split"):
            yield {**row, "status": "unchecked", "detail": member.info["split"]}
            continue
        try:
            stream = fs.open(member)
            crc, total = _crc_of(stream, member.size)
        except ArchiveError as exc:
            if "wrong password" in str(exc):
                yield {**row, "status": "unchecked", "detail": str(exc)}
            else:
                hint = " (a wrong password, or damaged data)" if member.info.get("encrypted") else ""
                yield {**row, "status": "bad", "detail": f"unreadable: {exc}{hint}"}
            continue
        row["read_crc"] = f"{crc:08x}"
        notes = []
        if total != member.size:
            row["status"] = "bad"
            notes.append(f"{total} of {member.size} bytes")
        if stored is not None and crc != stored:
            row["status"] = "bad"
            notes.append("the CRC-32 does not match" + (" (or the password is wrong)" if member.info.get("encrypted") else ""))
        elif member.info.get("encrypted") and stored is not None:
            notes.append("decrypted with the saved password")
        elif stored is None and member.size == 0 and total == 0:
            notes.append("empty")
        elif stored is None:
            verdict = fs.verify(member) if hasattr(fs, "verify") else None
            if verdict is None:
                if row["status"] == "ok":
                    row["status"] = "unchecked"
                notes.append({"tar": "tar keeps no checksum of the data",
                              "gzip": "", "bzip2": "", "xz": "", "zstd": ""}.get(fs.kind, "no checksum recorded"))
            else:
                ok, text = verdict
                if not ok:
                    row["status"] = "bad"
                notes.append(text)
        if fs.kind in ("gzip", "bzip2", "xz", "zstd") and row["status"] != "bad":
            row["status"] = "ok"
            notes = [n for n in notes if n] + [f"the {fs.kind} stream's own checks passed"]
        local = member.info.get("local_mismatch")
        if local:
            if row["status"] == "ok":
                row["status"] = "warning"
            notes.append(local)
        row["detail"] = "; ".join(n for n in notes if n)
        yield row
