"""The examination record: a per-case log Cloud Disk Explorer writes as it works, one JSON line per command.

An examiner opens a case (`cdexp case open DIR`); until it is closed, every cdexp command run by that user appends
a line to DIR/examination-record.jsonl: the command and its options (secrets left out, URLs as scheme, host and file name), the disk and volume, when
it started and ended, its exit status, the exact build (build.py) and its libraries (a digest; each set's versions in a
`libraries` line of their own, once), the examiner and host, the authority the work
is done under (`cdexp case authority`), and what was exported (the manifest, its rows added and its SHA-256).
With no case open nothing is recorded: the record is opt-in, and says so (`cdexp case show`).

Why: it supports what US practice asks of a forensic result (Rule 16 and Rule 26 disclosures of the facts or data
considered; FRE 705 cross-examination) and ILAC G19 3.5's records, from which additions and losses must be
detectable. It is not the examiner's contemporaneous notes, which stay the examiner's own: the record says what was
run, not why. An examiner who wants a note or a bookmark of an entry chained into it adds one (`case note`,
`case bookmark`): a line of its own, written only when asked.

Tamper evidence: each line carries `prev`, the SHA-256 of the line before it (the first line's is 64 zeros), and
`seq`, its number. `cdexp case verify` checks the chain, so a line changed, removed or inserted shows, from that
line on. Someone who rewrites the whole chain from the changed line down can make it verify again: what anchors it
is the last line's hash, which `case close` and `case verify` print for the examiner's notes (or a report), where
a later rewrite cannot reach it. The record is a file on the examiner's machine, not a signed log.

Scope and authority (*United States v. Ganias*, 2d Cir. 2016 en banc: an image may be searched again later under
another warrant): `cdexp case authority TEXT` sets what the work is done under (a warrant, consent, a policy), and
every line after it carries it, so each search has its own, not one per image.

Several cdexp processes may append at once (the GUI and a terminal): each append takes a lock on the record file.
"""

from __future__ import annotations

import errno
import getpass
import hashlib
import json
import os
import re
import socket
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from . import bulkhash, proclock

RECORD = "examination-record.jsonl"
GENESIS = "0" * 64
MAX_LINE = 1 << 20          # a line of the record cdexp reads back; options are short, so this is far above any
TAIL_BLOCK = 64 * 1024
NOT_RECORDED = "(given; not recorded)"
# Options whose value is a secret: never written to the record (a file holding one is named, its contents are not).
_SECRET = re.compile(r"(password|passphrase|secret|token|credential)(?!_file|_stdin)|_base64$", re.I)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def state_file(config: Path) -> Path:
    return config / "case.json"


def current(config: Path) -> dict | None:
    """The open case ({"dir", "name", "authority"}), or None."""
    from . import private

    try:
        found = json.loads(private.read_text(state_file(config)))
    except (OSError, ValueError):
        return None
    return found if isinstance(found, dict) and isinstance(found.get("dir"), str) else None


def _save(config: Path, state: dict | None) -> None:
    from . import private

    path = state_file(config)
    if state is None:
        path.unlink(missing_ok=True)
        return
    config.mkdir(parents=True, exist_ok=True)
    private.write_text(path, json.dumps(state, indent=1), restricted=False)


_HEX64 = re.compile(r"[0-9a-f]{64}")


def seq_and_prev(entry) -> tuple[int, str]:
    """A record line's seq and prev, exactly as cdexp writes them: seq a whole number (not true or false, not 2.0 or
    "3", all of which int() took), prev 64 lower-case hex digits. TypeError otherwise (the engineering review's
    D-212; the chain still covered every line, so this was a looser read, not a gap)."""
    seq, prev = entry["seq"], entry["prev"]
    if type(seq) is not int or seq < 0 or not isinstance(prev, str) or not _HEX64.fullmatch(prev):
        raise TypeError("not a record line's seq and prev")
    return seq, prev


def line_hash(line: bytes) -> str:
    return hashlib.sha256(line.rstrip(b"\r\n")).hexdigest()


# -- the lock -----------------------------------------------------------------------------------------------------

# On Windows a byte-range lock is mandatory: while it is held, nobody else can read the bytes it covers. Byte 0 would
# stop `cdexp case verify`, the case report or a viewer reading the record during an append (found by the Windows
# run of 0.1.0, 2026-11-24). So the lock covers one byte far past the record's end, which no reader reads and every
# appender locks first. 2 GiB - 1: under any limit of the C runtime's file offsets, and far over any record's size.
WINDOWS_LOCK_AT = proclock.LOCK_AT


# One append at a time in this process (the GUI appends from a thread per request). A waiter here wakes as soon as the
# lock is free; the file lock below is for other processes. Without it, two GUI requests' appends on Windows contended
# for the file lock, the loser waited a second (msvcrt's LK_LOCK retries once a second), and later requests' lines
# went in before it: lines out of the order of their times (Windows run of 5b5ea5f7, 2026-11-24).
_APPENDING = threading.Lock()
LOCK_WAIT = 60.0        # seconds an append waits for another process's lock before it gives up
LOCK_POLL = 0.01


def _lock(fh) -> None:
    if sys.platform == "win32":
        deadline = time.monotonic() + LOCK_WAIT
        try:
            while not proclock.try_hold(fh):        # tried again after a short sleep: LK_LOCK sleeps a whole second
                if time.monotonic() >= deadline:
                    raise TimeoutError(errno.ETIMEDOUT, f"another cdexp has held the case's record for {LOCK_WAIT:g} seconds",
                                       fh.name)
                time.sleep(LOCK_POLL)
        except TimeoutError:
            raise
        except OSError as exc:                      # refused, not held: waiting would not help
            raise OSError(exc.errno, f"the drive or share of the case folder does not give locks, which the case's record "
                                     f"needs ({exc.strerror or exc})", fh.name) from exc
        return
    import fcntl

    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)


def _unlock(fh) -> None:
    proclock.release(fh)


def _last_line(fh) -> bytes | None:
    """The record's last line (without its line break), read from the end; None for an empty file."""
    fh.seek(0, os.SEEK_END)
    end = fh.tell()
    if end == 0:
        return None
    take = min(end, TAIL_BLOCK)
    while True:
        fh.seek(end - take)
        tail = fh.read(take).rstrip(b"\r\n")
        cut = tail.rfind(b"\n")
        if cut >= 0 or take == end:
            return tail[cut + 1:]
        if take >= MAX_LINE:
            raise ValueError(f"the record's last line is longer than {MAX_LINE} bytes: not one cdexp wrote")
        take = min(end, take * 4)


def _line(entry: dict) -> bytes:
    return json.dumps(entry, ensure_ascii=True, separators=(",", ":"), default=str).encode()


def _has_libraries(fh, digest: str) -> bool:
    """Whether the record already holds the libraries line of `digest` (a record is small: read it through)."""
    marker = f'"event":"libraries","digest":"{digest}"'.encode()
    fh.seek(0)
    return any(marker in raw for raw in fh)


def append(directory: Path, entry: dict, stamp: str | None = None) -> dict:
    """Add `entry` to the record in `directory`, chained to the line before it. Returns the line as written (with
    its seq and prev). Refuses a record whose last line is not one of its own (it does not guess the chain on).
    `stamp` names a field to set to the time now, taken under the lock, so the record's order is its times' order."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / RECORD
    with _APPENDING, open(path, "a+b") as fh:
        _lock(fh)
        try:
            last = _last_line(fh)
            if last is None:
                seq, prev = 0, GENESIS
            else:
                try:
                    before = json.loads(last)
                    seq = seq_and_prev(before)[0] + 1
                except (ValueError, KeyError, TypeError):
                    raise ValueError(f"{path}: the last line is not a record line (cdexp case verify)") from None
                prev = line_hash(last)
            digest = entry.get("libraries")
            if isinstance(digest, str) and not _has_libraries(fh, digest):
                # the first line of a set of library versions: the versions themselves, once, chained like any
                from . import build

                found = build.libraries()
                if libraries_digest(found) == digest:
                    line = _line({"seq": seq, "prev": prev, "event": "libraries", "digest": digest,
                                  "libraries": dict(sorted(found.items()))})
                    fh.seek(0, os.SEEK_END)
                    fh.write(line + b"\n")
                    seq, prev = seq + 1, line_hash(line)
            written = {"seq": seq, "prev": prev, **entry}
            if stamp:
                written[stamp] = _now()
            fh.seek(0, os.SEEK_END)
            fh.write(_line(written) + b"\n")
            fh.flush()
            os.fsync(fh.fileno())
        finally:
            _unlock(fh)
    return written


def verify(directory: Path) -> dict:
    """Check the chain: {"lines", "last_hash", "problems": [...]}. A problem names the line (its 1-based line number)
    and what is wrong; every line after a break is still checked against the one before it, so an inserted or
    removed line shows as one break, not as every line after it."""
    path = directory / RECORD
    problems, count, prev_hash, expected_seq = [], 0, GENESIS, 0
    # The whole file's SHA-384 from the same read: a checkpoint to keep beside the last line's hash (SHA-384 beside
    # SHA-256, the owner's go-ahead 2026-12-11). The chain itself stays SHA-256: no recorded line is ever rewritten.
    whole = hashlib.sha384()
    with open(path, "rb") as fh:
        for number, raw in enumerate(fh, 1):
            whole.update(raw)
            count = number
            line = raw.rstrip(b"\r\n")
            try:
                entry = json.loads(line)
                seq, prev = seq_and_prev(entry)
            except (ValueError, KeyError, TypeError):
                problems.append(f"line {number}: not a record line")
                prev_hash = line_hash(line)
                expected_seq += 1
                continue
            if prev != prev_hash:
                problems.append(f"line {number}: its prev does not match the line before it (a line before it was "
                                f"changed, removed or added)")
            if seq != expected_seq:
                problems.append(f"line {number}: seq {seq} where {expected_seq} was expected (a line missing or added)")
            prev_hash, expected_seq = line_hash(line), seq + 1
    return {"record": str(path), "lines": count, "last_hash": prev_hash if count else None,
            "record_sha384": whole.hexdigest(), "problems": problems}


# -- what a command line records ----------------------------------------------------------------------------------

def options_of(args) -> dict:
    """A command's options as recorded: secrets left out, each URL as scheme, host and file name (text_of), paths
    and other values as text."""
    return clean(vars(args))


# A URL in free text (a message, a note): up to whitespace. Source values (chain:, parents:, inner:, ...) are split
# first, as cdexp's own source parser splits them (source_text), so a + or # inside a URL never cuts it short.
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://\S+")
_JOINED = ("chain:", "optical:", "md:", "zpool:", "ldm:", "vg:", "spaces:", "parts:")


def _short_url(url: str) -> str:
    """One URL as the record keeps it: its scheme and host, and its last path segment when that is a file name (a
    name with an extension: disk.vhd), as cdexp's error messages name a source. A share link can end in its token
    (no extension), which is left out. A URL with an @ in it is not recorded at all: a password can hold '/', '#'
    or '+', which no parser can tell from the host and path that follow it."""
    from urllib.parse import urlsplit

    head = url.split("://", 1)[1] if "://" in url else url
    if "@" in head:
        return "(a URL with credentials in it; not recorded)"
    try:
        parts = urlsplit(url)
    except ValueError:
        return "(a URL; not recorded)"
    if not re.fullmatch(r"[A-Za-z0-9.-]+(:[0-9]{1,5})?|\[[0-9A-Fa-f:.]+\](:[0-9]{1,5})?", parts.netloc):
        return "(a URL; not recorded)"       # not a plain host: a password cut short by a + or #, or worse
    segments = [s for s in parts.path.split("/") if s]
    name = segments[-1] if segments else ""
    if re.fullmatch(r"[^?#;!]+\.[A-Za-z0-9]{1,8}", name):
        return f"{parts.scheme}://{parts.netloc}/" + ("…/" if len(segments) > 1 else "") + name
    return f"{parts.scheme}://{parts.netloc}/" + ("(path not recorded)" if segments else "")


_SOURCE_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s+#]+")
_PREFIXES = ("inner:", "parents:", "snapshot:", *_JOINED)


def source_text(value: str) -> str:
    """A disk source with a URL in it, as the record keeps it: its kind (chain:, inner:, ...), each URL in it
    shortened (_short_url), and nothing else. Its other parts (local paths, an inner: path, a parents: folder) are
    left out: a + or # inside a URL's query, path or password splits it into pieces no parser can tell from those
    parts, and a piece can be the rest of a secret (the commit security reviews of 2026-11-21, three rounds).
    A source with no URL is recorded as given."""
    if "://" not in value:
        return value
    prefix = next((p for p in _PREFIXES if value.startswith(p)), "")
    if "@" in value.split("://", 1)[1]:
        # checked on the whole value before it is cut into URLs: a password like 12345+x would be cut at its + and
        # leave user:12345, which reads as a host and port (the commit security review of 16fa8083)
        return f"{prefix}(a source with credentials in it; not recorded)"
    urls = [_short_url(match.group(0)) for match in _SOURCE_URL.finditer(value)]
    return f"{prefix}{' + '.join(urls)} (its other parts not recorded)" if prefix else (
        urls[0] if len(urls) == 1 and _SOURCE_URL.fullmatch(value) else
        " + ".join(urls) + " (its other parts not recorded)")


def text_of(value: str) -> str:
    """A text value as the record keeps it. A disk source (a URL, or chain:, parents:, inner: ...) with a URL in it
    keeps only its kind and its URLs, each shortened to scheme, host and a file name (source_text); any other text
    has each URL in it (up to whitespace) shortened. A query can hold a SAS token, and a share link's token can be
    in its path. Then the whole is scrubbed as well."""
    from .blob import scrub

    if value.startswith(_PREFIXES) or re.match(r"[A-Za-z][A-Za-z0-9+.-]*://", value):
        shown = source_text(value)
    else:
        shown = _URL.sub(lambda match: _short_url(match.group(0)), value)
    return scrub(shown)


def clean(mapping: dict, depth: int = 0) -> dict:
    """Values as the record keeps them (options_of; the GUI's request fields): a secret's value replaced by
    NOT_RECORDED, URLs shortened (text_of), nested values kept to a few levels."""
    def one(key, value, level):
        if value is not None and value is not False and _SECRET.search(str(key)):
            return NOT_RECORDED
        if isinstance(value, (bool, int, float)) or value is None:
            return value
        if isinstance(value, dict):
            return clean(value, level + 1) if level < 3 else "(nested; not recorded)"
        if isinstance(value, (list, tuple)):
            return [one(key, v, level + 1) for v in value[:1000]] if level < 3 else "(nested; not recorded)"
        return text_of(str(value))

    return {str(k): one(k, v, depth) for k, v in sorted(mapping.items(), key=lambda kv: str(kv[0]))
            if not callable(v) and not str(k).startswith("_")}


def command_name(args) -> str:
    parts = [args.command]
    for key, value in vars(args).items():         # a group's own command: `azure open`, `hashsets add`, `case open`
        if key.endswith("_command") and isinstance(value, str):
            parts.append(value)
    return " ".join(parts)


def libraries_digest(libraries: dict) -> str:
    """A short name for a set of library versions: the first 16 hex digits of the SHA-256 of their sorted JSON."""
    text = json.dumps(dict(sorted(libraries.items())), separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def base_entry(state: dict) -> dict:
    from . import build

    return {"case": state.get("name"), "authority": state.get("authority"), "examiner": getpass.getuser(),
            "host": socket.gethostname(), "pid": os.getpid(), "build": build.version(),
            "libraries": libraries_digest(build.libraries())}


def record_start(config: Path, args, log) -> tuple[str, int | None]:
    """Before a command: a "command started" line in the open case's record, so a command killed before it ends
    (SIGKILL, a power cut, a crash) still leaves a trace. Returns (the time it started, the line's seq); seq None
    when no case is open or the line could not be written (said on stderr; the command runs all the same)."""
    started = _now()
    state = current(config)
    if state is None:
        return started, None
    entry = {"event": "command started", **base_entry(state), "command": command_name(args),
             "options": options_of(args), "started": None}
    try:
        written = append(Path(state["dir"]), entry, stamp="started")
    except (OSError, ValueError) as exc:
        log(f"warning: the examination record of case {state.get('name')!r} was not written: {exc}")
        return started, None
    return written["started"], written["seq"]


def record_command(config: Path, args, started: str, status: int | str, exports: list[dict], log,
                   start_seq: int | None = None, output_cut: bool = False, source_reads: dict | None = None) -> None:
    """After a command: its line in the open case's record, if a case is open, naming its "command started" line
    (start_seq). A record that cannot be written is said on stderr; the command's own result stands."""
    state = current(config)
    if state is None:
        return
    entry = {"event": "command", **base_entry(state), "command": command_name(args), "options": options_of(args),
             "started": started, "ended": _now(), "status": status}
    if start_seq is not None:
        entry["start_seq"] = start_seq
    if output_cut:              # its status is 0 all the same: what the examiner saw is not all the command gave
        entry["output_cut"] = True
    if exports:
        entry["exports"] = exports
    if source_reads:            # what it asked of the disk's source (sourcereads.py)
        entry["source_reads"] = source_reads
    try:
        append(Path(state["dir"]), entry)
    except (OSError, ValueError) as exc:
        log(f"warning: the examination record of case {state.get('name')!r} was not written: {exc}")


def record_gui_start(config: Path, action: str, disk: str | None, volume: str | None, query: dict,
                     log) -> tuple[str, int] | None:
    """Before a recorded GUI request is handled: a "gui started" line, so a request (a long download) or the job it
    starts (an analysis, an export) that a stopped GUI never ended still leaves a trace. Its body is not read yet:
    the end line records it. Returns (the case's folder, the line's seq) for the end lines to name, or None (no case
    open, or the line not written: said)."""
    state = current(config)
    if state is None:
        return None
    entry = {"event": "gui started", **base_entry(state), "action": action, "disk": disk, "volume": volume,
             "query": clean({k: v for k, v in query.items() if k != "ticket"}), "at": None}
    try:
        written = append(Path(state["dir"]), entry, stamp="at")
    except (OSError, ValueError) as exc:
        log(f"warning: the examination record of case {state.get('name')!r} was not written: {exc}")
        return None
    return state["dir"], written["seq"]


def record_gui(config: Path, action: str, disk: str | None, volume: str | None, query: dict, body: dict | None,
               status: int | str, log, start: tuple[str, int] | None = None, job: str | None = None,
               sent: dict | None = None) -> None:
    """One GUI request in the open case's record (gui/server.py picks which: what reads or exports evidence and
    what changes state, not browsing). `body` None means its fields are not recorded (a key or password in it).
    `start` is its "gui started" line (record_gui_start), named by start_seq when it is in this case's record;
    `job` the id of the job the request started, whose end is a line of its own (record_gui_job_end). `sent` is a
    download's SHA-256, size and whether it ended, as the server sent it: kept apart from `query`, which the client
    wrote and could fill with any values (commit review of 3b3ace33)."""
    state = current(config)
    if state is None:
        return
    entry = {"event": "gui", **base_entry(state), "action": action, "disk": disk, "volume": volume,
             "query": clean({k: v for k, v in query.items() if k != "ticket"}),
             "body": clean(body) if body is not None else NOT_RECORDED, "at": _now(), "status": status}
    if start is not None and start[0] == state["dir"]:
        entry["start_seq"] = start[1]
    if job is not None:
        entry["job"] = job
    if sent is not None:
        entry["sent"] = dict(sent)
    try:
        append(Path(state["dir"]), entry, stamp="at")
    except (OSError, ValueError) as exc:
        log(f"warning: the examination record of case {state.get('name')!r} was not written: {exc}")


def _closed_case(directory: Path) -> dict:
    """The case whose record is in `directory`, as its last line names it: for a line written after the case was
    closed (a GUI job that outlived it)."""
    try:
        with open(directory / RECORD, "rb") as fh:
            last = json.loads(_last_line(fh) or b"{}")
    except (OSError, ValueError):
        last = {}
    return {"dir": str(directory), "name": last.get("case"), "authority": last.get("authority")}


def record_gui_job_end(config: Path, start: tuple[str, int], job_id: str, kind: str, status: str, message: str,
                       started: float, finished: float, log, exports: list[dict] | None = None,
                       source_reads: dict | None = None) -> None:
    """A GUI job's end (done, error or cancelled), naming the "gui started" line of the request that started it, in
    the record of the case that was open when it started. A job still running when that case was closed (from a
    terminal) ends there all the same, its line marked `after_case_closed`: it did end, and the record says when.
    `exports`: the manifests it wrote, as a command's line names them (manifest_summary); [] for an export that added
    no row, None for a job that is no export (or stopped before it could say)."""
    state = current(config)
    late = state is None or state["dir"] != start[0]
    if late:
        state = _closed_case(Path(start[0]))
    from .blob import scrub

    entry = {"event": "gui job ended", **base_entry(state), "start_seq": start[1], "job": job_id, "kind": kind,
             **({"after_case_closed": True} if late else {}),
             "status": status, "message": scrub(message)[:500],
             "started": datetime.fromtimestamp(started, timezone.utc).isoformat(timespec="milliseconds")
             .replace("+00:00", "Z"), "ended": None, **({"exports": exports} if exports is not None else {}),
             **({"source_reads": source_reads} if source_reads else {})}
    try:
        append(Path(state["dir"]), entry, stamp="ended")
    except (OSError, ValueError) as exc:
        log(f"warning: the examination record of case {state.get('name')!r} was not written: {exc}")


def manifest_summary(path: Path, rows: int, not_whole: int = 0, anchor=None) -> dict:
    """An export as the record names it: the manifest, the rows this command added (and how many of them are of copies
    that are not whole files, where there are any), and the manifest's SHA-256 and size after (a later export only adds
    to it, so its first `manifest_size` bytes stay those hashed: casereport checks that).

    `anchor` (outdir.OutputDir): the output folder held open, which must still be open. The manifest is then read
    through it, never by its path: a folder put at the path as the export ended had ITS manifest recorded as this
    export's (the Daybreak review, 2026-12-25). The folder's identity is recorded, and whether the path named it."""
    from .files import io_path

    digest, size = bulkhash.sha256(), 0
    try:
        fh = open(io_path(path), "rb") if anchor is None else anchor.open_read([Path(path).name])
        if fh is None:
            raise FileNotFoundError(path)
        with fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                digest.update(block)
                size += len(block)
        sha = digest.hexdigest()
    except OSError:
        sha = size = None
    held = {} if anchor is None else {
        "folder": {"device": str(anchor.identity[0]), "inode": str(anchor.identity[1])},
        "path_names_it": anchor.names_it()}
    return {"manifest": str(path), "rows_added": rows, "manifest_sha256": sha, "manifest_size": size,
            **({"not_whole": not_whole} if not_whole else {}), **held}


# -- `cdexp case` -------------------------------------------------------------------------------------------------

def _via(via: str | None) -> dict:
    """{"via": "gui"} on a case's own lines made from the GUI; nothing on those a terminal made (as before)."""
    return {"via": via} if via else {}


def open_case(config: Path, directory: Path, name: str | None, authority: str | None, via: str | None = None) -> dict:
    directory = directory.expanduser().resolve()
    if current(config) is not None:
        raise SystemExit(f"case {current(config).get('name')!r} is open: close it first (cdexp case close)")
    state = {"dir": str(directory), "name": name or directory.name, "authority": authority}
    existing = (directory / RECORD).exists()
    if existing:
        check = verify(directory)
        if check["problems"]:
            raise SystemExit(f"{check['record']} does not verify ({check['problems'][0]}): not added to "
                             f"(cdexp case verify {directory})")
    append(directory, {"event": "case reopened" if existing else "case opened", **base_entry(state), **_via(via),
                       "at": None}, stamp="at")
    _save(config, state)
    return state


def set_authority(config: Path, authority: str, via: str | None = None) -> dict:
    state = current(config)
    if state is None:
        raise SystemExit("no case is open (cdexp case open DIR)")
    state["authority"] = authority or None
    append(Path(state["dir"]), {"event": "authority", **base_entry(state), **_via(via), "at": None}, stamp="at")
    _save(config, state)
    return state


MAX_NOTE = 64 * 1024        # characters of one note: a line of the record is read back up to MAX_LINE bytes
NOTED_EVENTS = ("note", "bookmark")


def _open_state(config: Path) -> dict:
    state = current(config)
    if state is None:
        raise SystemExit("no case is open (cdexp case open DIR)")
    return state


def _note_text(text: str | None) -> str | None:
    if text is None:
        return None
    if len(text) > MAX_NOTE:
        raise SystemExit(f"a note is at most {MAX_NOTE} characters (this one has {len(text)}): split it")
    return text


MAX_WRITTEN_BY = 200


def _written_by(value: str | None) -> dict:
    """`written_by`: who wrote a line when it is not the examiner the line names (an agent writing through the API,
    as the MCP server does); absent when the examiner wrote it."""
    if value is None:
        return {}
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_WRITTEN_BY or not value.isprintable():
        raise SystemExit(f"written_by must be printable text of 1 to {MAX_WRITTEN_BY} characters")
    return {"written_by": value}


def add_note(config: Path, text: str, written_by: str | None = None) -> dict:
    """The examiner's own note, in the open case's record: chained like every line, so a note changed or removed
    later shows (`case verify`). `written_by` names who wrote it when not the examiner. Returns the line as written."""
    state = _open_state(config)
    if not (text or "").strip():
        raise SystemExit("an empty note is not recorded")
    return append(Path(state["dir"]), {"event": "note", **base_entry(state), "at": None, **_written_by(written_by),
                                       "text": _note_text(text)}, stamp="at")


def bookmark_item(disk: str, volume: str, fs_type: str | None, row, sha256: str | None = None,
                  sha256_note: str = "") -> dict:
    """What a bookmark records of one index row: where it is and what it was (the CLI's and the GUI's alike).
    `sha256_note`: why the hash may not be the file's, for a deleted one."""
    keys = row.keys()
    item = {"disk": disk, "volume": volume, "fs": fs_type, "path": row["path"], "ref": row["ref"],
            "kind": row["kind"], "size": row["size"], "deleted": bool(row["deleted"]),
            "times_ns": {key: int(row[key]) for key in ("btime", "mtime", "ctime", "atime")
                         if key in keys and row[key] is not None}}
    if fs_type == "fat":
        item["times_local"] = True      # FAT keeps the writer's local clock, with no zone
    if sha256 is not None:
        item["sha256"] = sha256
        if sha256_note:
            item["sha256_note"] = sha256_note
    return item


def sha256_of(fh) -> str:
    digest = bulkhash.sha256()
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        digest.update(chunk)
    cut = getattr(fh, "cut", None)      # an archive member the archive ends inside: this would not be the file's hash
    if cut:
        from .files import CutShort

        raise CutShort(f"not hashed: {cut}")
    return digest.hexdigest()


def add_bookmark(config: Path, item: dict, text: str | None = None, written_by: str | None = None) -> dict:
    """A bookmark of one entry of the evidence (`item`: disk, volume, path, ref, kind, size, deleted, its times and,
    if asked, its SHA-256, as read when it was bookmarked), with the examiner's note on it, in the open case's
    record. The disk's source is kept as every line keeps one (text_of: a URL shortened, a token never); the
    path and the rest exactly as read. Returns the line as written."""
    state = _open_state(config)
    entry = {"event": "bookmark", **base_entry(state), "at": None, **_written_by(written_by),
             "item": {**item, "disk": text_of(str(item.get("disk", "")))}}
    if text:
        entry["text"] = _note_text(text)
    return append(Path(state["dir"]), entry, stamp="at")


def noted(directory: Path) -> list[dict]:
    """The notes and bookmarks of a record, in its order (a line that is not JSON is skipped: `case verify` says
    so)."""
    found = []
    with open(directory / RECORD, "rb") as fh:
        for raw in fh:
            try:
                entry = json.loads(raw[:MAX_LINE])
            except ValueError:
                continue
            if isinstance(entry, dict) and entry.get("event") in NOTED_EVENTS:
                found.append(entry)
    return found


def close_case(config: Path, via: str | None = None) -> dict:
    state = current(config)
    if state is None:
        raise SystemExit("no case is open")
    append(Path(state["dir"]), {"event": "case closed", **base_entry(state), **_via(via), "at": None}, stamp="at")
    _save(config, None)
    return verify(Path(state["dir"]))
