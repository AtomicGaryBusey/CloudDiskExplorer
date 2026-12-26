"""Members in compression methods not decompressed here, through libarchive's bsdtar or 7-Zip when installed.

bsdtar (BSD-2-Clause; part of macOS and Windows 10 and later, and packaged for Linux distributions) reads
Deflate64, PPMd and Zstandard zip members, 7z BCJ2 and PPMd, and more. The
archive is passed to it whole (streamed through a pipe, or as a temporary copy for 7z, which bsdtar must seek
in), and it writes the one member to a temporary file. So this reads, and for a remote archive downloads, the
archive up to that member at least. A zip member is passed alone: a one-entry zip made from its central
directory entry and its data, so the tool cannot read another entry of the same name that the directory does
not list. When bsdtar cannot read the member (newer filters such as ARM64 and RISC-V, or its own bugs), 7-Zip's
command-line program (7zz or 7z) is tried next, on a temporary copy.

The tool's output is taken through a pipe and the tool is stopped once it writes more than the member's size;
what it extracts must match the CRC-32 the archive records, when it records one. The tools run without the
terminal (a session of their own), so one that wants a password cannot prompt for it.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import time

from ..account import Stopped, handed
from ..unread import unanswered
from ..winpath import program
from . import ArchiveError, room

COPY = 4 << 20


MIN_SECONDS = 30.0              # the least an external tool is given
INPUT_RATE = 2 << 20            # bytes of archive a second it is expected to get through, at the very least
OUTPUT_RATE = 4 << 20           # bytes of the member a second it is expected to write, at the very least


def _deadline(fs) -> float:
    """Seconds an external tool may go without writing anything: generous (2 MiB/s of archive, at least 30
    seconds), but bounded, since a crafted archive can send a decoder into a loop that never ends."""
    try:
        fs.fh.seek(0, 2)
        size = fs.fh.tell()
    except Exception:
        size = 0
    return max(MIN_SECONDS, size / INPUT_RATE)


MAX_SECONDS = 6 * 3600.0        # the most any one extraction is given, whatever it writes


# How often a running tool is looked at. At a second, a tool past its time by under a second could end before it
# was seen to be late (a test's tool did, about one run in six on Windows 11 x64, 2026-12-03).
POLL = 0.25


def _allowed(quiet: float, written: int) -> float:
    """Seconds an external tool may have taken so far, having written `written` bytes of the member: the archive's
    time (_deadline) and the time those bytes are worth at OUTPUT_RATE, never more than MAX_SECONDS.

    The work of unpacking a member goes with the member's size, not the archive's: a 594 kB RAR 7 archive holds a
    4.4 GB member, which unrar writes in 47 s on one machine and under 30 on another (Windows 11 x64 and ARM64,
    2026-12-03), so the archive's size alone stopped a correct tool. But the time is earned by what the tool has
    written, not promised by the size the archive's header declares (which is the archive's word: a crafted one
    could declare anything), so a tool that trickles earns next to nothing, and one that declares much and writes
    nothing gets the archive's time only (a commit security review of the first version, the same night).

    `quiet` is _deadline's, worked out once before the tool is fed: it seeks the archive's handle, which the feeding
    thread is reading, and every poll moved it under the feed, so the tool could get a cut-short archive (the
    engineering review's D-517)."""
    return min(MAX_SECONDS, quiet + written / OUTPUT_RATE)


# A member name a tool would take for a wildcard, a list file (@) or an option: not passed to it. Said as its own
# reason: it was "not installed", which extract() passes over, ending in advice to install a tool that is there.
_NOT_PASSABLE = ("the member's name holds a character {tool} reads as a wildcard, a list file or an option (* ? @, or "
                 "a leading -), so it is not passed to {tool}")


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


def bsdtar() -> str | None:
    """libarchive's bsdtar: "bsdtar" on the PATH (macOS, Linux packages), or on Windows the tar.exe Windows 10 and
    later ship, taken from System32 by its full path (a tar.exe elsewhere on the PATH may be GNU tar, as Git's is, or
    put there by someone else) and only when it says it is bsdtar."""
    found = program("bsdtar")
    if found or os.name != "nt":
        return found
    return _windows_tar()


def seven_zip() -> str | None:
    """7-Zip's command-line program on the PATH: 7zz (7-Zip's own name for it) or 7z (NanaZip, p7zip)."""
    return program("7zz") or program("7z")


def unrar() -> str | None:
    """RARLAB's unrar on the PATH."""
    return program("unrar")


_WINDOWS_TAR: list = []     # the System32 tar.exe once looked at: [path or None]


def _windows_tar() -> str | None:
    if not _WINDOWS_TAR:
        exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "tar.exe")
        try:
            version = subprocess.run([exe, "--version"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            version = ""
        _WINDOWS_TAR.append(exe if version.startswith("bsdtar") else None)
    return _WINDOWS_TAR[0]


def _room_for_copy(fs, member) -> None:
    """Room for a copy of the archive, and for the member beside it: asked before the copy is written."""
    volumes = getattr(fs, "volumes", None)
    room((sum(size for _, size in volumes) if volumes else fs.fh.seek(0, 2)) + member.size)


def tools(kind: str) -> list:
    """The tools here that may read an archive of a kind."""
    return [exe for exe in (bsdtar(), seven_zip(), unrar() if kind == "rar" else None) if exe]


def extract(fs, member):
    """The member's contents in a temporary file. libarchive shows "\\" in names written on Windows as "/" in some
    formats and not in others, so both spellings are tried."""
    names = [member.stored]
    if member.backslash and "\\" in member.stored:
        names.insert(0, member.stored.replace("\\", "/"))
    tools = [t for t in (_extract, _extract_7zip) if t is not _extract or bsdtar()]
    if fs.kind == "rar":        # RARLAB's own unrar, when installed: the one tool that unpacks RAR 7 compression
        tools.append(_extract_unrar)
    # A RAR volume set reaches bsdtar as one stream, its volumes end to end (libarchive reads sets that way);
    # 7-Zip, next, is given the volumes as separate files.
    first = None
    for tool in tools:
        for name in names:
            try:
                return tool(fs, member, name)
            except ArchiveError as exc:
                if "is not installed" in str(exc):
                    continue        # no reason of its own: said below when no tool was there at all
                if first is not None and str(exc) not in str(first):
                    exc = ArchiveError(f"{first}; and {exc}")       # each tool's own reason, not only the first's
                    first = None
                first = first or exc
    method = member.info.get("method", "this method")
    # What bsdtar 3.7.7 and 7-Zip 26.05 (Homebrew's, built without its RAR codecs) do not unpack, and unrar does: RAR 7
    # compression, and RAR 1.5 to 2.6's (RAR 2.50 for DOS's archives: "Prefix found", "Unsupported Method"; research
    # log, 2026-12-06). Said, when unrar is not installed.
    unpver = member.info.get("_unpver") if fs.kind == "rar" else None
    old = isinstance(unpver, int) and 0 < unpver < 29 and member.info.get("_method")
    needs = "RAR 7 compression" if "RAR 7 compression" in str(method) else \
        f"RAR {unpver // 10}.{unpver % 10} compression" if old else None
    advice = needs is not None and unrar() is None
    if first is None:
        raise ArchiveError(f"{method} is not decompressed by cdexp itself; install " +
                           (f"RARLAB's unrar to read it (bsdtar and 7-Zip do not unpack {needs})" if advice
                            else "libarchive's bsdtar or 7-Zip to read it"))
    if advice:                  # the same advice whether or not a tool was there to try (Windows has bsdtar built in)
        raise ArchiveError(f"{first}; install RARLAB's unrar to read it (bsdtar and 7-Zip do not unpack {needs})")
    raise first


def _extract_unrar(fs, member, name: str):
    """RARLAB's unrar (freeware; cdexp runs it as a separate program and takes none of its code). bsdtar 3.7.7 and
    7-Zip 26.05 both refuse RAR 7 compression ("Declared dictionary size is not supported", "Unsupported Method":
    seen on RAR 7.23's -md8g archive, research log 98); unrar unpacks it."""
    exe = unrar()
    if exe is None:
        raise ArchiveError("unrar is not installed")
    if any(c in name for c in "*?@") or name.startswith("-"):
        raise ArchiveError(_NOT_PASSABLE.format(tool="unrar"))
    memory = [f"-mdx{switch[6:]}" for switch in _memory_switch(fs, member)]     # (-smemx6g: unrar's -mdx6g)
    _room_for_copy(fs, member)
    with tempfile.TemporaryDirectory() as work:
        volumes = getattr(fs, "volumes", None)
        if volumes:
            width = len(str(len(volumes)))
            names = [os.path.join(work, f"set.part{n:0{width}d}.rar") for n in range(1, len(volumes) + 1)]
            for path, (start, size) in zip(names, volumes):
                with open(path, "wb") as part:
                    _feed_range(fs.fh, start, size, part)
            first = names[0]
        else:
            first = os.path.join(work, "archive.rar")
            with open(first, "wb") as copy:
                _feed(fs.fh, copy)
        # p: to standard output; -inul: no messages there; -p-: never ask for a password; -y: no questions
        code, out, message = _run("unrar", [exe, "p", "-inul", "-p-", "-y", *memory, "--", first, name], fs, member)
    size = out.seek(0, 2)
    if code != 0 or size != member.size:
        out.close()
        raise ArchiveError(f"unrar could not extract it ({member.info.get('method', '')}): exit code {code}, "
                           f"{size} of {member.size} bytes")
    return _checked(out, member, "unrar")


SEVEN_ZIP_DEFAULT = 4 << 30        # the memory 7-Zip lets an extraction use without being told otherwise


def physical_memory() -> int | None:
    """This machine's memory in bytes, or None where it cannot be asked. Windows has no such sysconf: there
    GlobalMemoryStatusEx's ullTotalPhys."""
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [("length", wintypes.DWORD), ("load", wintypes.DWORD), ("total_phys", ctypes.c_ulonglong),
                            ("avail_phys", ctypes.c_ulonglong), ("total_page_file", ctypes.c_ulonglong),
                            ("avail_page_file", ctypes.c_ulonglong), ("total_virtual", ctypes.c_ulonglong),
                            ("avail_virtual", ctypes.c_ulonglong), ("avail_extended_virtual", ctypes.c_ulonglong)]

            status = MEMORYSTATUSEX()
            status.length = ctypes.sizeof(MEMORYSTATUSEX)
            if not ctypes.WinDLL("kernel32").GlobalMemoryStatusEx(ctypes.byref(status)):
                return None
            return int(status.total_phys) or None
        except (OSError, AttributeError, ValueError):
            return None
    try:
        return os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    except (AttributeError, ValueError, OSError):
        return None


def _memory_switch(fs, member) -> list[str]:
    """7-Zip's -smemx for a RAR member whose dictionary is over its default limit (RAR 7's, over 4 GiB): without it
    7-Zip skips the member ("Memory usage limit was exceeded"). The dictionary's size is the archive's word, so it
    is allowed only up to half this machine's memory: a crafted header naming 64 GiB must not make 7-Zip take it."""
    if fs.kind != "rar":
        return []
    try:
        from .rar import _dict_size

        need = _dict_size(fs.version, member)
    except Exception:
        return []
    if need < SEVEN_ZIP_DEFAULT - (256 << 20):
        return []
    have = physical_memory()
    if have is None or need + (1 << 30) > have // 2:
        raise ArchiveError(f"its dictionary is {need >> 20} MiB, and 7-Zip needs that much memory to unpack it: more "
                           f"than half of this machine's" + (f" {have >> 20} MiB" if have else " (its size is not "
                           "known here)") + ", so it is not tried. Unpack it with RAR or 7-Zip on a larger machine")
    return [f"-smemx{(need >> 30) + 2}g"]


def _extract_7zip(fs, member, name: str):
    exe = seven_zip()
    if exe is None:
        raise ArchiveError("7-Zip is not installed")
    if any(c in name for c in "*?") or name.startswith("-"):     # its own reason, not "not installed" (D-517)
        raise ArchiveError(_NOT_PASSABLE.format(tool="7-Zip"))
    _room_for_copy(fs, member)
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
        code, out, message = _run("7-Zip", [exe, "e", "-so", "-bd", "-y", "-p", *_memory_switch(fs, member), first,
                                            "--", name], fs, member)
    lines = message.splitlines()
    size = out.seek(0, 2)
    if code != 0 or size != member.size:
        out.close()
        raise ArchiveError(f"7-Zip could not extract it ({member.info.get('method', '')}): "
                           + (lines[-1] if lines else f"{size} of {member.size} bytes"))
    return _checked(out, member, "7-Zip")


def _extract(fs, member, name: str):
    if name.startswith("-"):
        raise ArchiveError("the member name looks like a command-line option; not passed to bsdtar")
    exe = bsdtar()
    method = member.info.get("method", "this method")
    copy = None
    try:
        if fs.kind == "7z":
            _room_for_copy(fs, member)
            # closed before bsdtar opens it, removed after: Windows refuses to open a file another holds open
            # with delete-on-close (the engineering review's D-517)
            with tempfile.NamedTemporaryFile(suffix=".7z", delete=False) as held:
                copy = held.name
                _feed(fs.fh, held)
            code, out, message = _run("bsdtar", [exe, "-xOf", copy, "--", _pattern(name)], fs, member)
        else:
            code, out, message = _run("bsdtar", [exe, "-xOf", "-", "--", _pattern(name)], fs, member,
                                      feed=lambda sink: _feed(fs.fh, sink))
    finally:
        if copy is not None:
            try:
                os.unlink(copy)
            except OSError:
                pass
    size = out.seek(0, 2)
    if code != 0 and size == member.size and _crc_matches(out, member):
        out.seek(0)   # bsdtar failed after writing the member (on a later one): its CRC-32 says it is whole
        return out
    if code != 0 or size != member.size:
        out.close()
        if "solid archive support unavailable" in message:
            raise ArchiveError("bsdtar (libarchive) does not read RAR 4 solid archives past their first member; "
                               "a 7-Zip or unrar with RAR support would")
        # Windows' own tar.exe skips a member whose name it cannot convert ("empty or unreadable filename"): no
        # name passed differently reaches it, and only 7-Zip reads it (Windows x64's Azure VM, stock, no 7-Zip:
        # ppmd.7z's non-ASCII member). Said, so the examiner knows what would
        hint = "" if seven_zip() else ("; 7-Zip (7zz or 7z on the PATH) reads it, and none is installed" if
                                       "unreadable filename" in message or os.name == "nt" else "")
        raise ArchiveError(f"bsdtar could not extract it ({method}): " + (message or f"{size} of {member.size} bytes")
                           + hint)
    return _checked(out, member, "bsdtar")


def _run(tool: str, command: list, fs, member, feed=None):
    """Run an external tool that writes the member to its standard output: (exit code, the output in a temporary
    file, its error text). The output comes through a pipe, and the tool is stopped as soon as it writes more than
    the member's size, so a crafted member that expands far past what the archive says cannot fill the disk.
    `feed(sink)` writes the tool's standard input; without it the tool gets none. The tool runs in a session of
    its own, without the terminal: one that wants a password cannot ask the examiner for it, or wait for it."""
    room(member.size)
    quiet = _deadline(fs)                       # before the feed reads the handle it seeks (D-517)
    out, errors = tempfile.TemporaryFile(), tempfile.TemporaryFile()
    try:
        proc = subprocess.Popen(command, stdin=subprocess.PIPE if feed else subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=errors, start_new_session=True)
    except BaseException:                       # the tool would not start: its temporary files are not left open
        out.close()
        errors.close()
        raise
    too_much, failed = [], []

    progress = [time.monotonic(), 0]            # when the tool last wrote something, and how much it has written

    def drain():
        total = 0
        while True:
            block = proc.stdout.read1(COPY)
            if not block:
                break
            total += len(block)
            progress[0], progress[1] = time.monotonic(), total
            if total > member.size:
                too_much.append(total)
                proc.kill()
                break
            out.write(block)

    def pump():
        try:
            feed(proc.stdin)
        except OSError as exc:          # the tool stops reading once the member is out
            if unanswered(exc) is not None and not isinstance(exc, BrokenPipeError):
                failed.append(exc)
        except (Exception, Stopped) as exc:
            failed.append(exc)
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    threads = [threading.Thread(target=drain, daemon=True)]
    if feed:
        threads.append(threading.Thread(target=handed(pump), daemon=True))
    for thread in threads:
        thread.start()
    started = time.monotonic()
    try:
        while True:
            try:
                code = proc.wait(timeout=min(POLL, quiet))
                break
            except subprocess.TimeoutExpired:
                now = time.monotonic()
                # stopped when it has written nothing for the archive's time, or has taken longer than what it
                # has written is worth
                if now - progress[0] > quiet or now - started > _allowed(quiet, progress[1]):
                    raise
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        for thread in threads:
            thread.join()
        proc.stdout.close()
        out.close()
        errors.close()
        raise ArchiveError(f"{tool} did not finish in time (a damaged or crafted archive?)") from None
    for thread in threads:
        thread.join()
    proc.stdout.close()
    errors.seek(0)
    # one line, whatever the tool's line endings (Windows' tar.exe writes \r\n): it goes into a sentence
    message = "; ".join(line.strip() for line in errors.read().decode("utf-8", "replace").splitlines() if line.strip())
    errors.close()
    if too_much:
        out.close()
        raise ArchiveError(f"{tool} wrote more than the member's {member.size} bytes and was stopped "
                           f"(a damaged or crafted archive?)")
    if failed:
        out.close()
        if isinstance(failed[0], (OSError, Stopped)):       # the source's own: nothing is wrong with the archive
            raise failed[0]
        raise ArchiveError(f"reading the archive for {tool} failed: {failed[0]}")
    return code, out, message


def _checked(out, member, tool: str):
    """The tool's output, when it matches the CRC-32 the archive records (whatever the tool's exit code said)."""
    if member.info.get("crc32") is not None and not _crc_matches(out, member):
        out.close()
        raise ArchiveError(f"what {tool} extracted fails the CRC-32 the archive records for the member")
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
