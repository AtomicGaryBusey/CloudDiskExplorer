"""Members in compression methods not decompressed here, through libarchive's bsdtar or 7-Zip when installed.

bsdtar (BSD-2-Clause; part of macOS and Windows 10 and later, and packaged for Linux distributions) reads
Deflate64, PPMd and Zstandard zip members, RAR 4 and RAR 5 compression, 7z BCJ2 and PPMd, and more. The
archive is passed to it whole (streamed through a pipe, or as a temporary copy for 7z, which bsdtar must seek
in), and it writes the one member to a temporary file. So this reads, and for a remote archive downloads, the
archive up to that member at least. When bsdtar cannot read the member (newer filters such as ARM64 and RISC-V,
or its own bugs), 7-Zip's command-line program (7zz or 7z) is tried next, on a temporary copy.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import threading

from . import ArchiveError

COPY = 4 << 20


def _deadline(fs) -> float:
    """Seconds an external tool may take: generous (2 MiB/s of archive, at least 30 seconds), but bounded, since a
    crafted archive can send a decoder into a loop that never ends."""
    try:
        fs.fh.seek(0, 2)
        size = fs.fh.tell()
    except Exception:
        size = 0
    return max(30.0, size / (2 << 20))


def _pattern(name: str) -> str:
    """libarchive matches members by pattern: escape its special characters so the name matches only itself."""
    return "".join("\\" + c if c in "*?[]\\" else c for c in name)


def _feed(fh, sink) -> None:
    fh.seek(0)
    while True:
        block = fh.read(COPY)
        if not block:
            break
        sink.write(block)


def _feed_range(fh, start: int, size: int, sink) -> None:
    fh.seek(start)
    while size > 0:
        block = fh.read(min(COPY, size))
        if not block:
            break
        sink.write(block)
        size -= len(block)


def extract(fs, member):
    """The member's contents in a temporary file. libarchive shows "\\" in names written on Windows as "/" in some
    formats and not in others, so both spellings are tried."""
    names = [member.stored]
    if member.backslash and "\\" in member.stored:
        names.insert(0, member.stored.replace("\\", "/"))
    tools = [t for t in (_extract, _extract_7zip) if t is not _extract or shutil.which("bsdtar")]
    # A RAR volume set reaches bsdtar as one stream, its volumes end to end (libarchive reads sets that way);
    # 7-Zip, next, is given the volumes as separate files.
    first = None
    for tool in tools:
        for name in names:
            try:
                return tool(fs, member, name)
            except ArchiveError as exc:
                first = first or exc
    method = member.info.get("method", "this method")
    if first is None:
        raise ArchiveError(f"{method} is not decompressed by cdexp itself; install libarchive's bsdtar or 7-Zip to read it")
    raise first


def _extract_7zip(fs, member, name: str):
    exe = shutil.which("7zz") or shutil.which("7z")
    if exe is None or any(c in name for c in "*?") or name.startswith("-"):
        raise ArchiveError("7-Zip is not installed")
    out, errors = tempfile.TemporaryFile(), tempfile.TemporaryFile()
    with tempfile.TemporaryDirectory() as work:
        volumes = getattr(fs, "volumes", None)
        if volumes:   # each volume as its own file, named as 7-Zip expects a set
            width = len(str(len(volumes)))
            names = [os.path.join(work, f"set.part{n:0{width}d}.rar") for n in range(1, len(volumes) + 1)]
            for path, (start, size) in zip(names, volumes):
                with open(path, "wb") as part:
                    _feed_range(fs.fh, start, size, part)
            first = names[0]
        else:
            first = os.path.join(work, "archive." + {"cab": "cab", "rar": "rar", "zip": "zip"}.get(fs.kind, "7z"))
            with open(first, "wb") as copy:
                _feed(fs.fh, copy)
        try:
            code = subprocess.run([exe, "e", "-so", "-bd", "-y", "-p", first, "--", name], stdout=out,
                                  stderr=errors, stdin=subprocess.DEVNULL, timeout=_deadline(fs)).returncode
        except subprocess.TimeoutExpired:
            raise ArchiveError("7-Zip did not finish in time (a damaged or crafted archive?)") from None
    errors.seek(0)
    message = errors.read().decode("utf-8", "replace").strip().splitlines()
    errors.close()
    size = out.seek(0, 2)
    if code != 0 or size != member.size:
        out.close()
        raise ArchiveError(f"7-Zip could not extract it ({member.info.get('method', '')}): "
                           + (message[-1] if message else f"{size} of {member.size} bytes"))
    out.seek(0)
    return out


def _extract(fs, member, name: str):
    if name.startswith("-"):
        raise ArchiveError("the member name looks like a command-line option; not passed to bsdtar")
    exe = shutil.which("bsdtar")
    method = member.info.get("method", "this method")
    out = tempfile.TemporaryFile()
    errors = tempfile.TemporaryFile()
    copy = None
    try:
        if fs.kind == "7z":
            copy = tempfile.NamedTemporaryFile(suffix=".7z")
            _feed(fs.fh, copy)
            copy.flush()
            try:
                code = subprocess.run([exe, "-xOf", copy.name, "--", _pattern(name)], stdout=out, stderr=errors,
                                      timeout=_deadline(fs)).returncode
            except subprocess.TimeoutExpired:
                raise ArchiveError("bsdtar did not finish in time (a damaged or crafted archive?)") from None
        else:
            proc = subprocess.Popen([exe, "-xOf", "-", "--", _pattern(name)], stdin=subprocess.PIPE,
                                    stdout=out, stderr=errors)
            failed = []

            def pump():
                try:
                    _feed(fs.fh, proc.stdin)
                except (BrokenPipeError, OSError):
                    pass   # bsdtar stops reading once the member is out
                except Exception as exc:
                    failed.append(exc)
                finally:
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass

            thread = threading.Thread(target=pump, daemon=True)
            thread.start()
            try:
                code = proc.wait(timeout=_deadline(fs))
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                thread.join()
                raise ArchiveError("bsdtar did not finish in time (a damaged or crafted archive?)") from None
            thread.join()
            if failed:
                raise ArchiveError(f"reading the archive for bsdtar failed: {failed[0]}")
    finally:
        if copy is not None:
            copy.close()
    errors.seek(0)
    message = errors.read().decode("utf-8", "replace").strip()
    errors.close()
    size = out.seek(0, 2)
    if code != 0 and size == member.size and _crc_matches(out, member):
        out.seek(0)   # bsdtar failed after writing the member (on a later one): its CRC-32 says it is whole
        return out
    if code != 0 or size != member.size:
        out.close()
        if "solid archive support unavailable" in message:
            raise ArchiveError("bsdtar (libarchive) does not read RAR 4 solid archives past their first member; "
                               "a 7-Zip or unrar with RAR support would")
        raise ArchiveError(f"bsdtar could not extract it ({method}): " + (message or f"{size} of {member.size} bytes"))
    out.seek(0)
    return out


def _crc_matches(out, member) -> bool:
    import zlib

    stored = member.info.get("crc32")
    if stored is None:
        return False
    out.seek(0)
    crc = 0
    while block := out.read(COPY):
        crc = zlib.crc32(block, crc)
    return crc == stored
