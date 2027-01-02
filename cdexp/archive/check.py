"""check-archive: read every member and check it against what the archive recorded about it.

- zip, 7z, RAR: the CRC-32 stored for each member, over the member as read (decompressed).
- cabinets: the checksum of each data block (CFDATA) the member's bytes come from, when the cabinet has them
  (MS-CAB lets a writer leave them zero).
- gzip, bzip2, xz (single files, and the stream around a tar): their own checks, run as the data is decompressed
  (gzip's CRC-32 and size, bzip2's block and stream CRCs, xz's check of each block). An xz stream made with
  --check=none, or a Zstandard frame without its content checksum, has no check of its data: "unchecked".
- zip: the member's local header against its central directory entry (a name or size that differs is a sign of an
  edited archive, or of a reader being shown something else), and local headers of members the directory does not
  list.
- tar keeps no checksum of the data (only of each header, checked when it is listed).

Every member's bytes are read once, so the whole archive is read (and, when remote, downloaded).
"""

from __future__ import annotations

import time
import zlib
from typing import Iterator

from . import UNDER_ENCRYPTION, ArchiveError, ArchiveFS
from ..account import NO_ANSWER, current
from ..unread import unanswered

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


def _kind_of_mode(mode) -> str:
    """What a non-regular Unix mode records, in words."""
    import stat

    for test, name in ((stat.S_ISFIFO, "a FIFO"), (stat.S_ISCHR, "a character device"), (stat.S_ISBLK, "a block device"),
                       (stat.S_ISSOCK, "a socket")):
        if mode and test(mode):
            return name
    return f"mode {mode:#o}" if mode else "an unknown type"


def _without_checks(stream, kind: str) -> int:
    """How many of the streams decompressed so far carry no check of their data: an xz stream made with
    --check=none, a Zstandard frame without its content checksum (the zstd library's default). They decode
    altered data without a word."""
    if kind not in ("xz", "zstd"):
        return 0
    stream = getattr(stream, "stream", stream)   # a single file's member view
    fh, n = getattr(stream, "fh", None), 0
    for at in sorted(getattr(stream, "_starts", ())):
        fh.seek(at)
        head = fh.read(8)
        if kind == "xz" and len(head) == 8 and head[7] & 0x0F == 0:
            n += 1
        elif kind == "zstd" and len(head) >= 5 and not head[4] & 0x04:
            n += 1
    return n


PROGRESS_SECONDS = 5      # at most this long between progress lines while members are checked
NO_CHECK = {"xz": "made with --check=none", "zstd": "without a content checksum"}


def check(fs: ArchiveFS, log=None) -> Iterator[dict]:
    """One row per member with data, plus rows for the archive itself."""
    log = log or (lambda _m: None)
    log("listing the archive's members")
    try:
        members = fs.entries()
    except ArchiveError as exc:
        if unanswered(exc) is not None:
            raise
        # listing it read the stream (a bare .gz is decompressed to know its size): damage there is a bad row, not
        # an unexpected error (black-box finding 5)
        yield {"path": "(archive)", "status": "bad", "method": "", "size": None, "stored_crc": "", "read_crc": "",
               "detail": f"the archive cannot be listed: {exc}"}
        return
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
            bare = _without_checks(stream, wrapper)
            if stream.cut:
                yield {"path": f"({wrapper} stream)", "status": "bad", "method": wrapper, "size": total,
                       "stored_crc": "", "read_crc": "",
                       "detail": f"cut short after {total} bytes of the tar: its last check could not be run"}
            elif bare:
                yield {"path": f"({wrapper} stream)", "status": "unchecked", "method": wrapper, "size": total,
                       "stored_crc": "", "read_crc": "",
                       "detail": f"{stream.members} stream(s); {bare} carry no check of their data "
                                 f"({NO_CHECK[wrapper]}): it decompresses, but cannot be verified"}
            else:
                yield {"path": f"({wrapper} stream)", "status": "ok", "method": wrapper, "size": total,
                       "stored_crc": "", "read_crc": "",
                       "detail": f"{stream.members} stream(s); their own checks passed"}
            if stream.trailing:         # a single file's are among fs.problems
                yield {"path": "(archive)", "status": "bad", "method": "", "size": None, "stored_crc": "",
                       "read_crc": "", "detail": f"{stream.trailing} bytes after the compressed data"}
        except ArchiveError as exc:
            if unanswered(exc) is not None:
                raise
            yield {"path": f"({wrapper} stream)", "status": "bad", "method": wrapper, "size": None, "stored_crc": "",
                   "read_crc": "", "detail": str(exc)}
    # A member recorded as a FIFO or device that still holds data is checked too: Info-ZIP's `zip out.zip -` stores
    # what it read from a pipe with the pipe's mode (checked on a 4.4 GB member, 2026-11-09)
    files = [m for m in members if (m.kind in ("file", "symlink") or (m.kind == "other" and m.size))
             and m.ref is not None and not m.hardlink]
    files = fs.reading_order(files)
    # progress by count and by time: a few large members (or an archive read through nested images) are as slow as
    # many small ones (the MCP server's round r1221: a 6-member zip ran 85 s, 60 of them with nothing said)
    log(f"checking {len(files)} member(s)")
    said = time.monotonic()
    for n, member in enumerate(files, 1):
        if n % 200 == 0 or time.monotonic() - said >= PROGRESS_SECONDS:
            log(f"  {n}/{len(files)} members")
            said = time.monotonic()
        # its recorded time and where that comes from (the MCP server's round r1221: whether check-archive lists
        # members, and when they were written, could not be told): a writer's local clock (an MS-DOS time) is given
        # without Z, as no zone is recorded
        basis = member.info.get("time")
        local = isinstance(basis, str) and basis.startswith("MS-DOS")
        when = None
        if member.mtime is not None:
            from .. import cli

            when = cli._time_full(member.mtime)
            if local and when.endswith("Z"):
                when = when[:-1]
        row = {"path": member.path, "status": "ok", "method": member.info.get("method", ""), "size": member.size,
               "modified": when, "time_basis": basis if isinstance(basis, str) else None,
               "stored_crc": "", "read_crc": "", "detail": "", **member.info.get("_read_as", {})}
        stored = member.info.get("crc32")
        if stored is not None:
            row["stored_crc"] = f"{stored:08x}"
        cut = member.info.get("cut")
        if member.info.get("encrypted") and not (fs.password is not None and getattr(fs, "decrypts", False)):
            yield {**row, "status": "bad" if cut else "unchecked",
                   "detail": f"encrypted ({member.info['encrypted']})" + (f"; cut short: {cut}" if cut else "")}
            continue
        if member.info.get("split"):
            yield {**row, "status": "unchecked", "detail": member.info["split"]}
            continue
        try:
            with fs.open(member) as stream:      # a RAR member's temporary file: closed once checked
                if (run := current()) is not None:
                    run.opened(stream, member.path)
                crc, total = _crc_of(stream, member.size)
        except (ArchiveError, OSError) as exc:
            if unanswered(exc) is not None:
                yield {**row, "status": "not read", "detail": NO_ANSWER}     # nothing is known of it, and the rest stands
                continue
            if not isinstance(exc, ArchiveError):
                raise
            if cut:
                yield {**row, "status": "bad", "detail": f"cut short: {cut}; unreadable: {exc}"}
            elif "wrong password" in str(exc) or UNDER_ENCRYPTION in str(exc):     # nothing found wrong with the data
                yield {**row, "status": "unchecked", "detail": str(exc)}
            else:
                hint = " (a wrong password, or damaged data)" if member.info.get("encrypted") else ""
                yield {**row, "status": "bad", "detail": f"unreadable: {exc}{hint}"}
            continue
        row["read_crc"] = f"{crc:08x}"
        notes = []
        if cut:                     # whatever its checksum: what is here is not the member
            row["status"] = "bad"
            notes.append(f"cut short: {cut}" + (f"; {total} of {member.size} bytes read" if total != member.size else ""))
        if member.kind == "other":
            notes.append(f"recorded as {_kind_of_mode(member.mode)}, not a regular file")
        if total != member.size and not cut:
            row["status"] = "bad"
            notes.append(f"{total} of {member.size} bytes")
        if cut:
            pass                    # nothing recorded is of the part that is here
        elif stored is not None and crc != stored:
            row["status"] = "bad"
            notes.append("the CRC-32 does not match" + (" (or the password is wrong)" if member.info.get("encrypted") else ""))
        elif member.info.get("encrypted") and stored is not None:
            notes.append("decrypted with the saved password")
        elif stored is None and member.size == 0 and total == 0 and not member.info.get("caution"):
            notes.append("empty")
        elif stored is None:
            verdict = fs.verify(member) if hasattr(fs, "verify") else None
            if verdict is None:
                if row["status"] == "ok":
                    row["status"] = "unchecked"
                notes.append({"tar": "tar keeps no checksum of the data",
                              "gzip": "", "bzip2": "", "xz": "", "zstd": ""}.get(fs.kind, "no checksum recorded"))
            else:
                ok, text = verdict   # ok None: only part of the member could be checked
                if ok is None and row["status"] == "ok":
                    row["status"] = "unchecked"
                elif ok is False:
                    row["status"] = "bad"
                notes.append(text)
        if fs.kind in ("gzip", "bzip2", "xz", "zstd") and row["status"] != "bad":
            bare = _without_checks(stream, fs.kind)
            if bare:
                row["status"] = "unchecked"
                notes = [n for n in notes if n] + [f"the {fs.kind} data carries no check ({NO_CHECK[fs.kind]}): "
                                                   f"it decompresses, but cannot be verified"]
            else:
                row["status"] = "ok"
                notes = [n for n in notes if n] + [f"the {fs.kind} stream's own checks passed"]
        if member.info.get("caution"):
            notes.append(member.info["caution"])
        local = member.info.get("local_mismatch")
        if local:
            if row["status"] == "ok":
                row["status"] = "warning"
            notes.append(local)
        row["detail"] = "; ".join(n for n in notes if n)
        yield row
    if hasattr(fs, "unlisted"):         # zip: members only its local headers know of; zip and 7z: bytes after the end
        try:
            found = fs.unlisted()
        except ArchiveError as exc:
            if unanswered(exc) is not None:
                raise
            found = [f"not looked through for members its directory does not list: {exc}"]
        for text in found:
            yield {"path": "(archive)", "status": "warning", "method": "", "size": None, "stored_crc": "",
                   "read_crc": "", "detail": text}
