"""The examination record: a per-case log Cloud Disk Explorer writes as it works, one JSON line per command.

An examiner opens a case (`cdexp case open DIR`); until it is closed, every cdexp command run by that user appends
a line to DIR/examination-record.jsonl: the command and its options (secrets left out), the disk and volume, when
it started and ended, its exit status, the exact build (build.py), the examiner and host, the authority the work
is done under (`cdexp case authority`), and what was exported (the manifest, its rows added and its SHA-256).
With no case open nothing is recorded: the record is opt-in, and says so (`cdexp case show`).

Why: it supports what US practice asks of a forensic result (Rule 16 and Rule 26 disclosures of the facts or data
considered; FRE 705 cross-examination) and ILAC G19 3.5's records, from which additions and losses must be
detectable. It is not the examiner's contemporaneous notes, which stay the examiner's own: the record says what was
run, not why.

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

import getpass
import hashlib
import json
import os
import re
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

RECORD = "examination-record.jsonl"
GENESIS = "0" * 64
MAX_LINE = 1 << 20          # a line of the record cdexp reads back; options are short, so this is far above any
TAIL_BLOCK = 64 * 1024
NOT_RECORDED = "(given; not recorded)"
# Options whose value is a secret: never written to the record (a file holding one is named, its contents are not).
_SECRET = re.compile(r"(password|passphrase|secret|token|credential)(?!_file|_stdin)", re.I)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def state_file(config: Path) -> Path:
    return config / "case.json"


def current(config: Path) -> dict | None:
    """The open case ({"dir", "name", "authority"}), or None."""
    try:
        found = json.loads(state_file(config).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return found if isinstance(found, dict) and isinstance(found.get("dir"), str) else None


def _save(config: Path, state: dict | None) -> None:
    path = state_file(config)
    if state is None:
        path.unlink(missing_ok=True)
        return
    config.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def line_hash(line: bytes) -> str:
    return hashlib.sha256(line.rstrip(b"\r\n")).hexdigest()


# -- the lock -----------------------------------------------------------------------------------------------------

def _lock(fh) -> None:
    if sys.platform == "win32":
        import msvcrt

        fh.seek(0)
        for attempt in range(6):        # LK_LOCK retries for 10 s, then raises: a minute in all
            try:
                msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
                return
            except OSError:
                if attempt == 5:
                    raise
    import fcntl

    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)


def _unlock(fh) -> None:
    if sys.platform == "win32":
        import msvcrt

        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        return
    import fcntl

    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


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


def append(directory: Path, entry: dict) -> dict:
    """Add `entry` to the record in `directory`, chained to the line before it. Returns the line as written (with
    its seq and prev). Refuses a record whose last line is not one of its own (it does not guess the chain on)."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / RECORD
    with open(path, "a+b") as fh:
        _lock(fh)
        try:
            last = _last_line(fh)
            if last is None:
                seq, prev = 0, GENESIS
            else:
                try:
                    before = json.loads(last)
                    seq = int(before["seq"]) + 1
                except (ValueError, KeyError, TypeError):
                    raise ValueError(f"{path}: the last line is not a record line (cdexp case verify)") from None
                prev = line_hash(last)
            written = {"seq": seq, "prev": prev, **entry}
            fh.seek(0, os.SEEK_END)
            fh.write(json.dumps(written, ensure_ascii=True, separators=(",", ":"), default=str).encode() + b"\n")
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
    with open(path, "rb") as fh:
        for number, raw in enumerate(fh, 1):
            count = number
            line = raw.rstrip(b"\r\n")
            try:
                entry = json.loads(line)
                seq, prev = int(entry["seq"]), entry["prev"]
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
    return {"record": str(path), "lines": count, "last_hash": prev_hash if count else None, "problems": problems}


# -- what a command line records ----------------------------------------------------------------------------------

def options_of(args) -> dict:
    """A command's options as recorded: secrets left out, URLs without their query strings (SAS tokens), paths and
    other values as text."""
    from .blob import scrub

    out = {}
    for key, value in sorted(vars(args).items()):
        if callable(value) or key.startswith("_"):
            continue
        if value is not None and value is not False and _SECRET.search(key):
            out[key] = NOT_RECORDED
        elif isinstance(value, (bool, int, float)) or value is None:
            out[key] = value
        elif isinstance(value, (list, tuple)):
            out[key] = [scrub(str(v)) for v in value]
        else:
            out[key] = scrub(str(value))
    return out


def command_name(args) -> str:
    parts = [args.command]
    for key, value in vars(args).items():         # a group's own command: `azure open`, `hashsets add`, `case open`
        if key.endswith("_command") and isinstance(value, str):
            parts.append(value)
    return " ".join(parts)


def base_entry(state: dict) -> dict:
    from . import build

    return {"case": state.get("name"), "authority": state.get("authority"), "examiner": getpass.getuser(),
            "host": socket.gethostname(), "pid": os.getpid(), "build": build.version()}


def record_command(config: Path, args, started: str, status: int | str, exports: list[dict], log) -> None:
    """After a command: its line in the open case's record, if a case is open. A record that cannot be written is
    said on stderr; the command's own result stands."""
    state = current(config)
    if state is None:
        return
    entry = {"event": "command", **base_entry(state), "command": command_name(args), "options": options_of(args),
             "started": started, "ended": _now(), "status": status}
    if exports:
        entry["exports"] = exports
    try:
        append(Path(state["dir"]), entry)
    except (OSError, ValueError) as exc:
        log(f"warning: the examination record of case {state.get('name')!r} was not written: {exc}")


def manifest_summary(path: Path, rows: int) -> dict:
    """An export as the record names it: the manifest, the rows this command added, and the manifest's SHA-256 after."""
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for block in iter(lambda: fh.read(1 << 20), b""):
                digest.update(block)
        sha = digest.hexdigest()
    except OSError:
        sha = None
    return {"manifest": str(path), "rows_added": rows, "manifest_sha256": sha}


# -- `cdexp case` -------------------------------------------------------------------------------------------------

def open_case(config: Path, directory: Path, name: str | None, authority: str | None) -> dict:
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
    append(directory, {"event": "case reopened" if existing else "case opened", **base_entry(state), "at": _now()})
    _save(config, state)
    return state


def set_authority(config: Path, authority: str) -> dict:
    state = current(config)
    if state is None:
        raise SystemExit("no case is open (cdexp case open DIR)")
    state["authority"] = authority or None
    append(Path(state["dir"]), {"event": "authority", **base_entry(state), "at": _now()})
    _save(config, state)
    return state


def close_case(config: Path) -> dict:
    state = current(config)
    if state is None:
        raise SystemExit("no case is open")
    append(Path(state["dir"]), {"event": "case closed", **base_entry(state), "at": _now()})
    _save(config, None)
    return verify(Path(state["dir"]))
