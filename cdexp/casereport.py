"""Report sections drafted from an examination record (standards item 10; plan workstream D, items 1 and 2).

`cdexp case report [DIR]` reads a case's examination-record.jsonl (case.py) and drafts three sections for the
examiner's report:

- Tools and their limits (ISO/IEC 27042 9.2): each build of Cloud Disk Explorer the record names, the commands
  run with it, the validation report that covers each command (validation.py), and the limitations register
  (limits.py), with the limits the tool does not report at the time set apart.
- FRE 902(13) and 902(14) certification drafts: the facts a certifying witness would attest, taken from the record
  (the build, the hash algorithm, each export's manifest) and checked now: each manifest's SHA-256 against the one
  recorded, and each exported copy's SHA-256 against its manifest row. What only the certifier can state
  (who they are, their qualification, how they know) is left as a bracketed placeholder.
- An expert-disclosure section on the tool, for a Rule 16(a)(1)(G) or Rule 26(a)(2)(B) disclosure: its
  description, version, validation references and limits. The witness's own opinions, bases, qualifications and
  history are the witness's to write; the draft says so and leaves them out.

Every section is a draft for the examiner and counsel. It paraphrases the rules; it is not legal advice, and what a
given case needs is counsel's decision. The record says what was run, not why: the examiner's notes stay theirs.
"""

from __future__ import annotations

import contextlib
import csv
import hashlib
import io
import json
import os
import sys
import unicodedata
from collections import Counter
from pathlib import Path

from . import bulkhash
from . import build, case
from .names import shows_nothing

DRAFT = ("DRAFT for the examiner and counsel. Drafted by Cloud Disk Explorer from the examination record; it "
         "paraphrases the rules and is not legal advice. Check every statement against the record and your notes "
         "before it is used, and complete or remove each [bracketed] placeholder.")

# Which validation report (validation.FUNCTIONS) covers a command, where one does
_COVERS = {"hashset": "hashset", "grep": "grep", "fat-orphans": "fat-deleted", "cp": "export", "collect": "export",
           "reg": "registry", "timezone": "registry", "sqlite": "sqlite", "timeline": "timeline",
           "index": "listing", "ls": "listing", "find": "listing", "stat": "listing", "cat": "listing",
           "tree": "listing", "check-image": None, "info": None}
_IMAGE_KINDS = ((".e01", "ewf"), (".vhdx", "vhdx"), (".vhd", "vhdx"), (".avhdx", "vhdx"))
MAX_ROWS_LISTED = 100_000       # manifest rows listed one by one in a draft's data (every row is checked and counted)


def _sha256(fh, first: int | None = None) -> str | None:
    """The SHA-256 of an open file from its start, or of its `first` bytes; None if it cannot be read or is shorter."""
    digest, left = bulkhash.sha256(), first
    try:
        fh.seek(0)
        while block := fh.read(1 << 20 if left is None else min(left, 1 << 20)):
            digest.update(block)
            left = left if left is None else left - len(block)
    except OSError:
        return None
    return None if left else digest.hexdigest()


class _Manifest:
    """A manifest as a draft checks it: its folder held open, and the manifest opened once. Everything a draft says of it is
    read through that one open file, and the copies below its folder through the held folder. It was hashed by its path and
    opened again to be read, so a folder put there in between had its own rows certified by the hash of the one before
    (Codex's review of 0d344ab0, 2026-12-25).

    `covered`, `digest`: how much of it a recorded export hashed, and to what (`cover`)."""

    def __init__(self, path: Path):
        from . import outdir
        from .files import io_path

        self.path, self.folder, self.fh = path, None, None
        self.covered: int | None = None
        self.digest: str | None = None
        real = Path(io_path(path))
        try:
            # a link to the folder is followed once, here; from then on it is the folder that was opened
            where = os.path.realpath(real.parent)
            self.above = Path(os.path.abspath(path.parent))
            try:
                known = outdir.identity_of(where)
                self.folder = outdir.OutputDir(where, (int(known["device"]), int(known["inode"])), write=False)
                self.fh = self.folder.open_read([real.name])
            except outdir.Unsupported:          # FAT on Windows: no folder can be held, and the open file still is one file
                self.fh = open(real, "rb")
        except OSError:
            self.fh = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if self.fh is not None:
            self.fh.close()
        if self.folder is not None:
            self.folder.close()

    def sha256(self, first: int | None = None) -> str | None:
        return _sha256(self.fh, first) if self.fh is not None else None

    def cover(self, exports: list[dict]) -> None:
        """How much of the manifest there now some recorded export of `exports` hashed: the largest beginning of it that is
        still what one recorded. Rows after it are in no recorded export, so a draft certifies none of them (the commit
        security review, 2026-12-25). Nothing is set for one that only older records name, with no size."""
        known = {found for export in exports if (found := _hashed(export))}
        whole = {x["manifest_sha256"] for x in exports if x.get("manifest_sha256") and not _hashed(x)}
        if not known:
            return
        if whole and (now := self.sha256()) in whole:
            self.covered, self.digest = self.fh.seek(0, io.SEEK_END), now
            return
        self.covered, self.digest = next(((size, digest) for size, digest in sorted(known, reverse=True)
                                          if self.sha256(size) == digest), (0, hashlib.sha256().hexdigest()))

    def digests(self, copy: Path) -> tuple[str, str] | str:
        """(SHA-256, SHA-384) of a copy, read once; "missing" where nothing of that name is, "unreadable" where something
        is that cannot be read: another program holds it, or it is a link or no file. One below the manifest's folder is read from
        the held folder, never through a link."""
        from .files import io_path

        sha256, sha384 = bulkhash.sha256(), bulkhash.sha384()
        try:
            below = None
            if self.folder is not None:
                with contextlib.suppress(ValueError):
                    below = Path(os.path.abspath(copy)).relative_to(self.above).parts
            fh = self.folder.open_read(below) if below else open(io_path(copy), "rb")
            if fh is None:                              # nothing of that name is there
                return "missing"
            with fh:
                for block in iter(lambda: fh.read(1 << 20), b""):
                    sha256.update(block)
                    sha384.update(block)
        except FileNotFoundError:
            return "missing"
        except (OSError, ValueError):
            return "unreadable"
        return sha256.hexdigest(), sha384.hexdigest()


def read_record(directory: Path) -> list[dict]:
    entries = []
    with open(directory / case.RECORD, "rb") as fh:
        for raw in fh:
            if len(raw) > case.MAX_LINE:
                continue
            try:
                entry = json.loads(raw)
            except ValueError:
                continue
            if isinstance(entry, dict):
                entries.append(entry)
    return entries


def _source(entry: dict) -> str | None:
    options = entry.get("options") or {}
    for key in ("disk", "url", "source", "name"):
        if isinstance(options.get(key), str):
            return options[key]
    return entry.get("disk")


def _functions(entry: dict) -> set[str]:
    """The validation functions that cover what an entry did."""
    command = (entry.get("command") or entry.get("action") or "").split(" ")[0]
    found = set()
    covered = _COVERS.get(command, "unknown")
    if covered not in (None, "unknown"):
        found.add(covered)
    source = (_source(entry) or "").lower()
    for suffix, function in _IMAGE_KINDS:
        if source.split("?")[0].endswith(suffix):
            found.add(function)
    if entry.get("event") == "gui" and "export" in (entry.get("action") or ""):
        found.add("export")
    return found


def _copy_path(output: str, folder: Path, held: bool = False, windows: bool | None = None) -> Path | None:
    """Where a manifest row's copy is: its `output` as written (absolute, or relative to where cdexp ran), else the
    part of it below the export folder's name, joined to the folder the manifest is in.

    `held`: the row was written by an export into a folder held open (files.HELD_OUTPUT in its notes), so its
    `output` is the names below that folder and nothing else. It is joined to the manifest's folder and never tried
    against the current folder or cut at a folder's name: a file of the same relative name where cdexp happens to
    run is not the copy (the commit security review). A value that is not such a relative path is no copy: None.

    On Windows a part holding ":" anywhere is none either, as outdir refuses to write one there: only a first part of
    two characters was refused, so "C:evil.txt" or "sub/C:evil.txt" named a drive-relative path or a stream outside
    the folder (the engineering review's D-210)."""
    from .winpath import on_windows

    windows = on_windows() if windows is None else windows
    if held:
        parts = output.split("/")
        if output.startswith("/") or "\\" in output or any(p in ("", ".", "..") for p in parts) \
                or Path(output).is_absolute() or (len(parts[0]) == 2 and parts[0][1] == ":") \
                or (windows and any(":" in p for p in parts)):
            return None
        return folder.joinpath(*parts)
    path = Path(output)
    if path.is_absolute() or path.exists():
        return path
    parts = path.parts
    if folder.name in parts:
        at = len(parts) - 1 - parts[::-1].index(folder.name)
        return folder.joinpath(*parts[at + 1:])
    return folder / path.name


def _manifest_path(export: dict, record_dir: Path) -> Path:
    manifest = Path(export.get("manifest") or "")
    if not manifest.is_absolute() and not manifest.exists():
        manifest = record_dir / manifest        # recorded relative to where the command ran
    return manifest


def _hashed(export: dict) -> tuple[int, str] | None:
    """(size, SHA-256) of the manifest as the export ended, where both were recorded."""
    size, digest = export.get("manifest_size"), export.get("manifest_sha256")
    return (size, digest) if digest and isinstance(size, int) and not isinstance(size, bool) and size >= 0 else None


class _First(io.RawIOBase):
    """The next `size` bytes of an open file, and the hash of what was given of them."""

    def __init__(self, fh, size: int):
        self.fh, self.left, self.digest = fh, size, bulkhash.sha256()

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        data = self.fh.read(min(len(buffer), self.left))
        buffer[:len(data)] = data
        self.digest.update(data)
        self.left -= len(data)
        return len(data)


def _text(part: _First) -> io.TextIOWrapper:
    """Part of an open file as a manifest's text; closing it leaves the file open."""
    return io.TextIOWrapper(io.BufferedReader(part), encoding="utf-8", newline="")


def _check_export(export: dict, record_dir: Path) -> dict:
    """An export checked by itself: see _checked."""
    with _Manifest(_manifest_path(export, record_dir)) as held:
        return _checked(export, held)


def _checked(export: dict, held: _Manifest) -> dict:
    """An export's manifest checked now: its SHA-256 against the recorded one, and each copied file against its row.
    `held.covered`: the bytes of it that recorded exports hashed; the rows after them are counted only."""
    manifest, covered = held.path, held.covered
    out = {"manifest": str(manifest), "rows_added": export.get("rows_added"),
           "recorded_sha256": export.get("manifest_sha256"), "current_sha256": None, "manifest_unchanged": None,
           "rows": [], "rows_total": 0, "rows_unlisted": 0, "copies_checked": 0, "copies_matching": 0,
           "copies_missing": 0, "copies_unreadable": 0, "copies_differing": 0, "copies_sha384_checked": 0, "rows_unrecorded": 0, "not_exported": 0, "not_whole": 0,
           "not_known_whole": 0, "complete": False, "problem": None}
    current = held.sha256()
    out["current_sha256"] = current
    if current is None:
        out["problem"] = "the manifest is not found or not readable now"
        return out
    # A manifest gains rows with each later export into the same folder, so it matching the recorded hash says no
    # change since this command; a later command's export can change it legitimately (its own line records that).
    out["manifest_unchanged"] = current == export.get("manifest_sha256")
    # Rows are only ever added, so what was hashed then is still its first bytes. If it is not, this is another file, or
    # one edited since: its rows are not this export's, and copies that match them prove nothing (a folder put in the
    # output folder's place had its own files checked against its own manifest; the Daybreak review, 2026-12-25).
    # A record from before the size was kept (2026-12-25) is read as it was; one that has the field and no hash or no
    # size, whose manifest could not be read as the export ended, ties no file to it.
    known = _hashed(export)
    if "manifest_size" in export and known is None:
        out["untied"] = True
        out["problem"] = "the manifest could not be hashed when the export ended, so nothing shows it is the one there now"
        return out
    if not out["manifest_unchanged"] and known is not None and held.sha256(known[0]) != known[1]:
        out["untied"] = True
        out["problem"] = ("the manifest there now does not begin with the one recorded: it is another file, or was edited"
                          + (". The folder's path had already come to name another folder when the export ended: the "
                             "files are in the folder that was checked" if export.get("path_names_it") is False else ""))
        return out
    # Every row is checked and counted, however many (the post-quantum evidence review, 2026-12-11: the first 100,000
    # were, the rest silently not, while the draft said every copy was hashed again); past MAX_ROWS_LISTED rows are
    # counted, not listed one by one. A manifest that stops reading part way leaves the export incomplete, and says.
    before, out["rows"] = dict(out), []
    try:
        raw = held.fh
        end = raw.seek(0, io.SEEK_END)
        raw.seek(0)
        part = _First(raw, end if covered is None else covered)
        with _text(part) as recorded:
            for row in csv.DictReader(recorded):
                out["rows_total"] += 1
                _check_row(row, held, out)
        # The rows are certified as those hashed, so what was read as rows is hashed itself: one open file can be written
        # to between two readings of it
        if part.left or part.digest.hexdigest() != (current if covered is None else held.digest):
            return dict(before, untied=True, manifest_unchanged=False,
                        problem="the manifest changed while it was checked, so its rows are not shown to be those recorded")
        if covered is not None:
            raw.seek(covered)
            with _text(_First(raw, max(0, end - covered))) as rest:
                out["rows_unrecorded"] = sum(1 for _ in csv.reader(rest))
    except (OSError, ValueError, csv.Error) as exc:
        out["problem"] = f"the manifest stopped reading after {out['rows_total']} row(s): {exc}"
        return out
    out["complete"] = True
    return out


def _last_of_each(exports: list) -> list:
    """The exports with each manifest once, as it is now: several exports into one folder share one, and each lists all
    its rows so far."""
    return list({x["manifest"]: x for x in exports}.values())


def _hashed_now(x: dict) -> int:
    """How many copies of a checked export were hashed again: `copies_checked` counts those looked for, so the ones not
    found and the ones that could not be read are in it (Codex's review of 689d20c7, 2026-12-26)."""
    return x["copies_checked"] - x["copies_missing"] - x["copies_unreadable"]


def _not_hashed(missing: int, unreadable: int) -> str:
    return " and ".join(f"{n} {what}" for n, what in ((missing, "not found"), (unreadable, "there but not read")) if n)


def _rehash_sentence(exports: list) -> str:
    """Statement 2's end, from the counts: "each copy was hashed again" only when every export's manifest was read in
    full and each of its copies was found, read and hashed; otherwise what was, and that the rest is not certified."""
    if not exports:
        return "no export is recorded, so no copy was hashed again for this draft."
    each = _last_of_each([x for x in exports if x.get("complete")])
    looked = sum(x["copies_checked"] for x in each)
    left = _not_hashed(sum(x["copies_missing"] for x in each), sum(x["copies_unreadable"] for x in each))
    short = sum(1 for x in exports if not x.get("complete"))
    if not short and not left:
        return f"each copy ({looked} in all) was then hashed again for this draft, as the table shows."
    said = (f"{sum(map(_hashed_now, each))} of the {looked} copies" + (" of the other export(s)" if short else "")
            + " were then hashed again for this draft, as the table shows") if each else "no copy is certified"
    if left:
        said += f"; the others were not ({left}), and this draft does not certify them"
    if short:
        said += (f"; {short} of {len(exports)} export(s) could not be checked in full, and their copies are not "
                 f"certified by this draft")
    return said + "."


def _check_row(row: dict, held: _Manifest, out: dict) -> None:
    """One manifest row: its copy re-hashed and counted; listed while under MAX_ROWS_LISTED. A row whose copy is not
    the whole file is listed past that too, for as many again: it is never one of those only counted."""
    from . import files

    partial, not_known = files.not_whole(row), files.not_known_whole(row)

    def listed(entry: dict) -> None:
        if len(out["rows"]) < MAX_ROWS_LISTED or partial and out["not_whole"] <= MAX_ROWS_LISTED:
            out["rows"].append(entry)
        else:
            out["rows_unlisted"] += 1

    if (row.get("notes") or "").startswith("NOT EXPORTED") and not row.get("output"):
        out["not_exported"] += 1             # a file the export failed to copy: there is no copy to check
        listed({"source": row.get("source"), "volume": row.get("volume"), "path": row.get("path"),
                "size": row.get("size"), "sha256": row.get("sha256"), "extracted_at": row.get("extracted_at"),
                "copy": "not exported"})
        return
    from .files import HELD_OUTPUT

    from .ops import uncell

    # the output as the export wrote it: the manifest's formula guard put a ' before a name starting with - = + @
    where = (_copy_path(uncell(row["output"]), held.path.parent, HELD_OUTPUT in (row.get("notes") or ""))
             if row.get("output") else None)
    found = held.digests(where) if where is not None else "missing"
    # A manifest with the sha384 column (from 2026-12-11) has one in every copied row: the copy is checked by both,
    # equal by each or it differs, and a blank one there is an edited row, so it differs too (the Codex lead's
    # question, 2026-12-11). A manifest without the column (an older build's) is checked by SHA-256 as before.
    new_format = "sha384" in row
    kept384 = (row.get("sha384") or "").strip().lower()
    state = found if isinstance(found, str) else "matches" if found[0] == row.get("sha256") and (
        not new_format or kept384 and found[1] == kept384) else "differs"
    if kept384 and not isinstance(found, str):
        out["copies_sha384_checked"] += 1
    out["copies_checked"] += 1
    out["not_whole"] += bool(partial)
    out["not_known_whole"] += bool(not_known)
    out[{"matches": "copies_matching", "differs": "copies_differing"}.get(state, f"copies_{state}")] += 1
    listed({"source": row.get("source"), "volume": row.get("volume"), "path": row.get("path"),
            "size": row.get("size"), "sha256": row.get("sha256"), "extracted_at": row.get("extracted_at"),
            "copy": state, "not_whole": partial or None, "not_known_whole": not_known or None})


_STATES = {"matches": "matches its manifest row", "differs": "DIFFERS from its manifest row", "missing": "not found",
           "unreadable": "there, but **not read** (held by another program, not a file, or a link, which is not followed)"}


def _copy_now(row: dict) -> str:
    """A listed row's last cell: whether the copy is still what the manifest says, and, when it is not the whole file
    it was copied from, that beside it: a hash that matches is then the hash of a part."""
    state = _STATES.get(row["copy"], row["copy"])
    if row.get("not_whole"):
        return (f"{state}{', but' if row['copy'] == 'matches' else '; and'} **the copy is not the whole file: "
                f"{_md(row['not_whole'])}**")
    if row.get("not_known_whole"):
        return f"{state}; whether it holds the file's own bytes is not known ({_md(row['not_known_whole'])})"
    return state


def _shown_rows(rows: list[dict], limit: int = 200) -> list[dict]:
    """The rows a draft's table shows: the first `limit`, and every later one whose copy is not the whole file."""
    return rows[:limit] + [row for row in rows[limit:] if row.get("not_whole")]


def _copies(exports: list[dict]) -> dict:
    """The copies of all exports, those not whole files and those not known to be: each manifest counted once, as it
    is now (several exports into one folder share one, and each lists all its rows). `untied`: the exports whose
    manifest is not shown to be the one there now, each counted, whatever a later export into that folder says."""
    each = _last_of_each([x for x in exports if not x.get("untied")])
    return {"copies": sum(x["copies_checked"] for x in each), "not_whole": sum(x["not_whole"] for x in each),
            "not_known_whole": sum(x["not_known_whole"] for x in each),
            "missing": sum(x["copies_missing"] for x in each), "unreadable": sum(x["copies_unreadable"] for x in each),
            "not_read": sum(1 for x in each if not x.get("complete")),
            "untied": sum(1 for x in exports if x.get("untied")),
            "unrecorded": sum(x["rows_unrecorded"] for x in each),
            "unaccounted": sum(x["rows_unaccounted"] for x in each)}


def warnings(data: dict) -> list[str]:
    """What must not be missed in a draft before it is signed, for its top and for whoever writes or saves it: the
    copies that are not whole files, those not known to be, and the exports whose copies it does not list."""
    c = data["copies"]
    out = []
    if c["not_whole"]:
        out.append(f"{c['not_whole']} of the {c['copies']} copies listed are not the whole files they were copied from")
    partial = sum(1 for d in data["downloads"] if d["complete"] is False or d.get("not_whole"))
    if partial:
        out.append(f"{partial} of the {len(data['downloads'])} downloads listed are not whole")
    if c["not_known_whole"]:
        out.append(f"{c['not_known_whole']} of the {c['copies']} copies listed are of deleted files, and whether they hold "
                   f"those files' own bytes is not known")
    if c["missing"] or c["unreadable"]:
        out.append(f"{c['missing'] + c['unreadable']} of the {c['copies']} copies listed were not hashed again "
                   f"({_not_hashed(c['missing'], c['unreadable'])}), and are not certified")
    if c["untied"]:
        out.append(f"the manifest of {c['untied']} export(s) is not shown to be the one recorded (another file is there "
                   f"now, or it was edited), so their copies were not checked and are not certified")
    if c["unrecorded"]:
        out.append(f"{c['unrecorded']} manifest row(s) were added by no export in this record (another tool, or cdexp with "
                   f"no case open): their copies were not checked and are not certified")
    if c["unaccounted"]:
        out.append(f"{c['unaccounted']} more manifest row(s) are listed than the exports in this record added (made before "
                   f"the case was opened, by an older cdexp, or by something else): which ones is not known, so this record does not show "
                   f"where those copies come from")
    if c["not_read"]:
        out.append(f"{c['not_read']} manifest(s) could not be read in full, so their copies may include others that are "
                   f"not whole")
    if data["exports_not_listed"]:
        out.append(f"{len(data['exports_not_listed'])} export(s) made in the GUI are recorded without their manifest, so "
                   f"their copies are not in this draft")
    return out


def draft(directory: Path) -> dict:
    """The three sections' facts, from the record in `directory`."""
    from . import limits, validation

    directory = Path(directory)
    if not (directory / case.RECORD).is_file():
        raise SystemExit(f"no {case.RECORD} in {directory}")
    check = case.verify(directory)
    entries = read_record(directory)
    work = [e for e in entries if e.get("event") in ("command", "gui")]
    times = [e.get("started") or e.get("at") for e in entries if e.get("started") or e.get("at")]
    builds = Counter(e.get("build") for e in work if e.get("build"))
    sets = {e.get("digest"): e.get("libraries") for e in entries
            if e.get("event") == "libraries" and isinstance(e.get("libraries"), dict)}
    used: dict = {}                 # build version: Counter of the library sets its lines name (None: not recorded)
    for e in work:
        if e.get("build"):
            used.setdefault(e["build"], Counter())[e.get("libraries") if isinstance(e.get("libraries"), str) else None] += 1
    running = build.stamp()
    covered: dict[str, list[str]] = {}
    uncovered: Counter = Counter()
    for e in work:
        name = e.get("command") or f"GUI {e.get('action')}"
        functions = _functions(e)
        for f in functions:
            covered.setdefault(f, []).append(name)
        if not functions:
            uncovered[name] += 1
    names = {f.id: f.name for f in validation.FUNCTIONS}
    actions = {e.get("start_seq"): e.get("action") for e in entries if e.get("event") == "gui" and e.get("job")}
    listed = [(e, x) for e in entries if e.get("event") in ("command", "gui", "gui job ended")
              for x in (e.get("exports") if isinstance(e.get("exports"), list) else []) if isinstance(x, dict)]
    into: dict[Path, list[int]] = {}
    for n, (_, x) in enumerate(listed):
        into.setdefault(_manifest_path(x, directory), []).append(n)
    checks: dict[int, dict] = {}
    hashed = set()                      # manifests of which a recorded export hashed a part whose size it gives
    for path, here in into.items():     # one folder is held at a time, for every export into it
        with _Manifest(path) as held:
            held.cover([listed[n][1] for n in here])
            if held.covered is not None:
                hashed.add(path)
            checks.update((n, _checked(listed[n][1], held)) for n in here)
    exports = [dict(checks[n], command=e.get("command") or e.get("action")
                    or f"GUI {actions.get(e.get('start_seq')) or e.get('kind')}", at=e.get("ended") or e.get("at"),
                    build=e.get("build"))
               for n, (e, _) in enumerate(listed)]
    # Rows put in before a recorded export are in what it hashed: told by how many rows the exports here say they added
    added = Counter()
    for (_, x), checked in zip(listed, exports):
        # only of an export shown to be in the manifest there now: one of a manifest since replaced, or one recorded
        # with no size and changed since, accounts for no row of it (the commit security review)
        rows, shown = x.get("rows_added"), checked["manifest_unchanged"] or _hashed(x) and not checked.get("untied")
        if shown and isinstance(rows, int) and not isinstance(rows, bool) and rows > 0:
            added[checked["manifest"]] += rows
    for x in exports:
        tied = not x.get("untied") and Path(x["manifest"]) in hashed
        x["rows_unaccounted"] = max(0, x["rows_total"] - added[x["manifest"]]) if tied else 0
    downloads = _downloads(work)
    register = limits.register(with_caps=False)
    return {
        "draft": DRAFT,
        "case": next((e.get("case") for e in entries if e.get("case")), directory.name),
        "record": {"path": check["record"], "lines": check["lines"], "last_hash": check["last_hash"],
                   "record_sha384": check.get("record_sha384"),
                   "verifies": not check["problems"], "problems": check["problems"]},
        "period": {"first": min(times) if times else None, "last": max(times) if times else None},
        "examiners": sorted({e.get("examiner") for e in entries if e.get("examiner")}),
        "hosts": sorted({e.get("host") for e in entries if e.get("host")}),
        "authorities": sorted({e.get("authority") for e in work if e.get("authority")}),
        "without_authority": sum(1 for e in work if not e.get("authority")),
        "sources": sorted({s for e in work if (s := _source(e))}),
        "commands": Counter(e.get("command") or f"GUI {e.get('action')}" for e in work).most_common(),
        "failed": sum(1 for e in work if e.get("status") not in (0, "0", 3, "3", 200, "200", None)),
        # finished, without what the disk's source did not give (account.EXIT_STATUS)
        "incomplete": sum(1 for e in work if e.get("status") in (3, "3")),
        "output_cut": sum(1 for e in work if e.get("output_cut")),
        "not_ended": _not_ended(entries),
        "gui_not_ended": _gui_not_ended(entries),
        "builds": [{"version": v, "uses": n, "uncommitted": v.endswith(".dirty"),
                    "unknown_tree": v.endswith(".unknown-tree"), "is_this_build": v == running["version"],
                    "libraries": [{"digest": d, "uses": k, "versions": sets.get(d)}
                                  for d, k in used.get(v, Counter()).most_common() if d is not None],
                    "libraries_not_recorded": used.get(v, Counter())[None]}
                   for v, n in builds.most_common()],
        "this_build": running,
        "validation": [{"function": f, "name": names.get(f, f), "commands": sorted(set(c))}
                       for f, c in sorted(covered.items())],
        "not_covered_commands": sorted(uncovered),
        "limits": {"known": register["known"], "not_reported": register["not_reported"]},
        "exports": exports,
        "copies": _copies(exports),
        "exports_not_listed": _exports_not_listed(entries),
        "downloads": downloads,
        "notes": sum(1 for e in entries if e.get("event") == "note"),
        "bookmarks": _bookmarks(entries),
    }


def _bookmarks(entries: list[dict]) -> list[dict]:
    """The entries bookmarked in the record (`case bookmark`): where each is and what it was. Their notes are the
    examiner's own and are not copied into a draft."""
    out = []
    for e in entries:
        item = e.get("item")
        if e.get("event") != "bookmark" or not isinstance(item, dict):
            continue
        out.append({"seq": e.get("seq"), "at": e.get("at"), "written_by": e.get("written_by"),
                    **{k: item.get(k) for k in ("disk", "volume", "path", "ref", "kind", "size", "deleted", "sha256",
                                                 "sha256_note")}})
    return out


_GUI_EXPORTS = {"POST export", "POST analysis collect", "POST analysis carve"}


def _exports_not_listed(entries: list[dict]) -> list[dict]:
    """The GUI's exports whose job's end line does not say what manifest it wrote ([] is said of one that copied
    nothing): those recorded before 2026-12-23, when it began to, and one the GUI stopped during. Their copies are in no
    table of the draft."""
    ended = {e.get("start_seq"): e for e in entries if e.get("event") == "gui job ended"}
    out = []
    for e in entries:
        body = e.get("body") if isinstance(e.get("body"), dict) else {}
        folder = body.get("output") or body.get("out")
        if e.get("event") != "gui" or e.get("action") not in _GUI_EXPORTS or not e.get("job") or not folder:
            continue
        end = ended.get(e.get("start_seq")) or {}
        if not isinstance(end.get("exports"), list):
            out.append({"action": e["action"], "at": e.get("at"), "disk": e.get("disk"), "volume": e.get("volume"),
                        "output": folder, "ended": end.get("status"), "message": end.get("message")})
    return out


DOWNLOADS = {"GET download", "GET raw", "GET jobs result download"}


def _downloads(work: list[dict]) -> list[dict]:
    """The GUI's downloads (a file, a byte range, a saved result), with the SHA-256 and size of the bytes the server
    sent (its `sent`, recorded since 2026-11-25; None before) and whether the response ended. They have no manifest: what the
    browser saved, and where, is not known to the program."""
    out = []
    for e in work:
        if e.get("event") != "gui" or e.get("action") not in DOWNLOADS:
            continue
        q = e.get("query") if isinstance(e.get("query"), dict) else {}
        sent = e.get("sent") if isinstance(e.get("sent"), dict) else {}    # the server's; never the client's query
        what = q.get("file") or q.get("path") or (f"bytes {q.get('offset')}+{q.get('length')}" if "offset" in q else None)
        out.append({"action": e["action"], "at": e.get("at"), "build": e.get("build"), "disk": e.get("disk"),
                    "volume": e.get("volume") or q.get("volume"), "what": what, "stream": q.get("stream") or None,
                    "status": e.get("status"), "sha256": sent.get("sha256"), "size": sent.get("size"),
                    "complete": sent.get("complete"), "not_whole": sent.get("not_whole"),
                    "damage_passed": sent.get("damage_passed")})
    return out


def _not_ended(entries: list[dict]) -> list[dict]:
    """The "command started" lines no command line names by its start_seq: commands killed before they ended."""
    ended = {e.get("start_seq") for e in entries if e.get("event") == "command"}
    return [{"seq": e.get("seq"), "command": e.get("command"), "started": e.get("started"), "pid": e.get("pid")}
            for e in entries if e.get("event") == "command started" and e.get("seq") not in ended]


def _gui_not_ended(entries: list[dict]) -> list[dict]:
    """The GUI's requests whose "gui started" line no request line names (the GUI stopped during them: a long
    download), and the jobs a request started whose end no "gui job ended" line records (the GUI stopped during the
    job; a job that outlived its case writes its end there all the same, from 2026-12-03). Lines from before 2026-11-25 have no start line and are not listed."""
    ended = {e.get("start_seq") for e in entries if e.get("event") == "gui"}
    jobs_ended = {e.get("start_seq") for e in entries if e.get("event") == "gui job ended"}
    out = [{"seq": e.get("seq"), "what": "request", "action": e.get("action"), "disk": e.get("disk"),
            "volume": e.get("volume"), "at": e.get("at"), "pid": e.get("pid"), "job": None}
           for e in entries if e.get("event") == "gui started" and e.get("seq") not in ended]
    out += [{"seq": e.get("start_seq"), "what": "job", "action": e.get("action"), "disk": e.get("disk"),
             "volume": e.get("volume"), "at": e.get("at"), "pid": e.get("pid"), "job": e.get("job")}
            for e in entries if e.get("event") == "gui" and e.get("job") and isinstance(e.get("start_seq"), int)
            and e.get("start_seq") not in jobs_ended]
    return sorted(out, key=lambda e: e["seq"] if isinstance(e["seq"], int) else -1)


_MD_SPECIAL = set("\\`*_[]#!|~")     # what forms markup mid-line (a value never starts a line)
_HIDDEN = {"Cc", "Cf", "Zl", "Zp"}       # controls (C0 and C1), format marks (bidi, zero-width), line/paragraph separators


def _md(value) -> str:
    """A value from the record or an export manifest as Markdown text that shows as itself. A file name comes from
    the evidence and can hold anything: control characters, line separators and bidirectional or invisible marks are
    shown escaped (\\x0d, \\u202e: every character of Unicode categories Cc, Cf, Zl and Zp, the review of 66c249cd), `&`, `<` and `>` as entities, and Markdown's punctuation backslash-escaped, so no
    name can make a link, an image, HTML, a heading, a table cell or a line of its own in a draft meant for a court
    (the commit security review of aa1840ae). Never used inside a code span, where backslashes do not escape."""
    out = []
    text = str(value)
    for i, ch in enumerate(text):
        code = ord(ch)
        if unicodedata.category(ch) in _HIDDEN or shows_nothing(text, i):
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}")
        elif ch == "&":
            out.append("&amp;")
        elif ch == "<":
            out.append("&lt;")
        elif ch == ">":
            out.append("&gt;")
        elif ch in _MD_SPECIAL:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def markdown(data: dict) -> str:
    r = data["record"]
    lines = [f"# Report sections drafted from the examination record: {_md(data['case'])}", "", f"> {data['draft']}",
             ""]
    noticed = warnings(data)
    if noticed:
        lines += ["**Before this draft is signed:**", ""] + [f"- **{said[0].upper()}{said[1:]}.**" for said in noticed] + [
            "", "Each such copy is marked with why in the tables under \"Data copied\".", ""]
    lines += ["## The examination record", "",
             f"- Record: {_md(r['path'])}, {r['lines']} lines; last line's SHA-256 {_md(r['last_hash'])}; the "
             f"whole record's SHA-384 {_md(r.get('record_sha384'))}. Compare these with the ones in your notes "
             f"(the SHA-384 equals the one `case close` gave only if no line was added since).",
             "- The chain verifies." if r["verifies"] else
             f"- **The record does not verify**: {_md('; '.join(r['problems'][:5]))}. Do not rely on this draft "
             f"until that is explained.",
             f"- Period: {_md(data['period']['first'])} to {_md(data['period']['last'])} (UTC).",
             f"- Examiner account(s): {', '.join(map(_md, data['examiners'])) or '-'}; host(s): "
             f"{', '.join(map(_md, data['hosts'])) or '-'}.",
             f"- Authority recorded: {'; '.join(map(_md, data['authorities'])) or 'none'}"
             + (f" ({data['without_authority']} recorded action(s) carry none)" if data["without_authority"] else ""),
             f"- Sources examined: {', '.join(_md(s) for s in data['sources']) or '-'}.",
             f"- Actions recorded: {sum(n for _, n in data['commands'])} ("
             + ", ".join(f"{_md(c)} {n}" for c, n in data["commands"]) + ")"
             + (f"; {data['failed']} ended with an error status" if data["failed"] else "")
             + (f"; the output of {data['output_cut']} was cut, as the program that read it stopped before its end"
                if data["output_cut"] else "")
             + (f"; {data['incomplete']} ended with status 3: finished, but incomplete, as the disk's source did not answer "
                "for all of it" if data["incomplete"] else "") + "."]
    if data["not_ended"]:
        def where(e):
            line = e["seq"] + 1 if isinstance(e["seq"], int) else e["seq"]
            return f"{_md(e['command'])} at {_md(e['started'])} (line {_md(line)}, process {_md(e['pid'])})"

        lines.append("- Commands that started and have no line saying they ended (killed, or the machine stopped): "
                     + "; ".join(where(e) for e in data["not_ended"]) + ".")
    if data["gui_not_ended"]:
        def gui_where(e):
            line = e["seq"] + 1 if isinstance(e["seq"], int) else e["seq"]
            on = "/".join(_md(x) for x in (e["disk"], e["volume"]) if x)
            kind = f"the job {_md(e['job'])} that {_md(e['action'])} started" if e["what"] == "job" else _md(e["action"])
            return f"{kind}{' on ' + on if on else ''} (line {_md(line)}, process {_md(e['pid'])})"

        lines.append("- GUI requests and jobs that started and have no line saying they ended (the GUI stopped "
                     "while they ran): " + "; ".join(gui_where(e) for e in data["gui_not_ended"])
                     + ".")
    if data.get("notes"):
        lines.append(f"- Notes in the record: {data['notes']} (your own, not copied here; `cdexp case notes` lists them).")
    if data.get("bookmarks"):
        lines += ["", "### Bookmarked entries", "",
                  "Entries bookmarked during the examination (`cdexp case bookmark`, or Bookmark in the GUI), as they "
                  "were when bookmarked. Their notes are not copied here.", "",
                  "| Line | Bookmarked (UTC) | Source | Volume | Path | Kind | Size | SHA-256 | Written by |",
                  "|---|---|---|---|---|---|---|---|---|"]
        for b in data["bookmarks"]:
            line = b["seq"] + 1 if isinstance(b["seq"], int) else b["seq"]
            kind = _md(b["kind"]) + (" (deleted)" if b["deleted"] else "")
            lines.append(f"| {_md(line)} | {_md(b['at'])} | {_md(b['disk'])} | {_md(b['volume'])} | {_md(b['path'])} "
                         f"| {kind} | {_md(b['size'])} | {_md(b['sha256'] or 'not taken')}{' (' + _md(b['sha256_note']) + ')' if b.get('sha256_note') else ''} "
                         f"| {_md(b['written_by'] or 'the examiner')} |")
    lines.append("")

    lines += ["## Tools and their limits (ISO/IEC 27042 9.2)", "",
              "The examination used Cloud Disk Explorer, an open-source program that reads disk images and cloud "
              "disk snapshots without modifying them. The build(s) the record names:", "",
              "| Build | Recorded actions | Note |", "|---|---|---|"]
    for b in data["builds"]:
        note = []
        if b["uncommitted"]:
            note.append("uncommitted changes on top of the commit: not a released build")
        if b["unknown_tree"]:
            note.append("whether the code had changes is not known")
        note.append("the build drafting this" if b["is_this_build"] else
                    "not the build drafting this: run `cdexp limits` and `cdexp validation` with it")
        lines.append(f"| {_md(b['version'])} | {b['uses']} | {'; '.join(note)} |")
    lines += [""]
    for b in data["builds"]:
        for s in b["libraries"]:
            versions = s["versions"]
            lines += [f"The libraries {_md(b['version'])} read data with ({s['uses']} recorded action(s)): "
                      + (", ".join(f"{_md(k)} {_md(v)}" for k, v in versions.items()) if versions else
                         f"[NOT IN THE RECORD: its set {_md(s['digest'])} has no libraries line]") + ".", ""]
    unrecorded = [b for b in data["builds"] if b["libraries_not_recorded"]]
    if unrecorded or not data["builds"]:
        t = data["this_build"]
        lines.append(("The record does not name the libraries of " + ", ".join(
            f"{_md(b['version'])} ({b['libraries_not_recorded']} action(s))" for b in unrecorded)
            + " (written before cdexp recorded them). " if unrecorded else "")
            + f"The drafting build ({_md(t['version'])}) reads data with: "
            + ", ".join(f"{_md(k)} {_md(v)}" for k, v in t["libraries"].items()) + ".")
        lines += [""]
    lines += [
              "Validation reports that cover the actions recorded (`cdexp validation --run`, rerun with the build "
              "used, gives each; attach them):", ""]
    lines += [f"- `{v['function']}`, {_md(v['name'])}: {', '.join(map(_md, v['commands']))}" for v in data["validation"]]
    if data["not_covered_commands"]:
        lines += ["", "Actions no validation report covers yet (`cdexp validation` lists what is not covered): "
                  + ", ".join(_md(c) for c in data["not_covered_commands"]) + "."]
    lines += ["", f"Known limits of the drafting build (`cdexp limits`): {len(data['limits']['known'])}. The tool does "
              f"not report these when they are met, so say in the report whether any could apply:", ""]
    known = {k["id"]: k for k in data["limits"]["known"]}
    lines += [f"- `{i}` ({_md(known[i]['area'])}): {_md(known[i]['limit'])}" for i in data["limits"]["not_reported"]]
    lines += ["", "The others are reported by the tool at the time (a note, a problem, a refusal); `cdexp limits` "
              "lists each with how.", ""]

    lines += ["## Certification drafts (FRE 902(13), 902(14))", "",
              "Rule 902(14) lets data copied from an electronic device, storage medium or file be authenticated "
              "by a process of digital identification (a hash), shown by the certification of a qualified person; "
              "Rule 902(13) does the same for a record generated by an electronic process or system that produces "
              "an accurate result. Either certification must meet Rule 902(11)'s or 902(12)'s requirements, and "
              "the proponent must give the adverse party reasonable written notice before the trial or hearing and "
              "make the record and the certification available for inspection (Rule 902(11)). Counsel decides "
              "whether and how to use them.", "",
              "### Data copied (902(14))", "",
              "I, [NAME], [TITLE AND QUALIFICATION], certify as follows. [How I know: I made the copies, or "
              "supervised them, or reviewed the record and the copies.]", "",
              f"1. The data listed below was copied from the source(s) named, using Cloud Disk Explorer "
              f"{', '.join(_md(b['version']) for b in data['builds']) or '[BUILD]'}, which reads its sources without "
              f"writing to them. [If a cloud snapshot was read: name it, and the actions that created it or a copy "
              f"of it; docs/forensics/evidence-handling.md, \"What touches the evidence\", lists each.]",
              "2. For each item, the program computed the SHA-256 of the data as it read it from the source and "
              "wrote that value to an export manifest; " + _rehash_sentence(data["exports"]),
              "3. SHA-256 is a cryptographic hash function (FIPS 180-4). No way is known to make other data with the "
              "SHA-256 of given data (second-preimage resistance), so, with the SHA-256 computed at copying kept in "
              "the manifest whose own SHA-256 the record holds, a copy whose SHA-256 is that value is taken to be the "
              "same data."]
    copies = data["copies"]
    if copies["not_whole"]:
        lines.append(f"4. {copies['not_whole']} of the {copies['copies']} copies listed below are not the whole files they "
                     f"were copied from. Each is marked below with why. For these the SHA-256 is that of the data copied, "
                     f"and is not the hash of the whole original file.")
    lines.append("")
    if not data["exports"]:
        lines += ["The record names no export: there is no copied data to certify from it.", ""]
    if data["exports_not_listed"]:
        lines += ["**Exported in the GUI, and not listed or checked in this draft** (the record does not name their "
                  "manifest: look at `cdexp-manifest.csv` in each folder before certifying any of its copies):", ""]
        lines += [f"- {_md(e['at'])}, {_md(e['action'])}, {_md(e['disk'])}/{_md(e['volume'])}, into {_md(e['output'])}: "
                  f"{_md(e['message'] or e['ended'] or 'no line says it ended')}" for e in data["exports_not_listed"]]
        lines.append("")
    if data["downloads"]:
        lines += ["Downloaded through the GUI (no manifest: the program hashed the bytes it sent, but does not know "
                  "where the browser saved them; hash each saved copy and compare before certifying it):", "",
                  "| At | Action | Disk | Volume | What | Size sent | SHA-256 sent | Ended |", "|---|---|---|---|---|---|---|---|"]
        for d in data["downloads"][:200]:
            ended = ("yes" if d["complete"] else "**no: the copy is partial**" if d["complete"] is False else
                     "not recorded")
            if d.get("not_whole"):
                ended += f", **not the whole file: {_md(d['not_whole'])}**"
            if d.get("damage_passed"):
                ended += f", **{_md(d['damage_passed'])}**"
            if d["status"] not in (0, "0", 200, "200", "ok", None):
                ended = f"**failed** ({_md(d['status'])})"
            lines.append(f"| {_md(d['at'])} | {_md(d['action'])} | {_md(d['disk'])} | {_md(d['volume'])} | "
                         f"{_md(d['what'])}{' : ' + _md(d['stream']) if d['stream'] else ''} | "
                         f"{_md(d['size']) if d['size'] is not None else '-'} | "
                         f"{_md(d['sha256']) if d['sha256'] else 'not recorded'} | {ended} |")
        if len(data["downloads"]) > 200:
            lines.append(f"| ... | {len(data['downloads']) - 200} more in the record | | | | | | |")
        lines.append("")
    for x in data["exports"]:
        state = ("unchanged since it was recorded" if x["manifest_unchanged"] else
                 "**not shown to be the manifest recorded**" if x.get("untied") else
                 "**changed since it was recorded** (a later export into the same folder adds rows; check the "
                 "record's later lines)" if x["manifest_unchanged"] is False else "**not found now**")
        lines += [f"Export by {_md(x['command'])} at {_md(x['at'])} ({_md(x['build'])}): manifest {_md(x['manifest'])}, "
                  f"{_md(x['rows_added'])} row(s) added; manifest SHA-256 recorded {_md(x['recorded_sha256'])}, {state}. "
                  f"Manifest rows now: {x['rows_total']}"
                  + (f", and **{x['rows_unrecorded']} after them that no export in this record added: not checked, not "
                     f"certified**" if x["rows_unrecorded"] else "")
                  + (f" (**{x['rows_unaccounted']} more than the exports in this record added; which ones is not known**)"
                     if x["rows_unaccounted"] else "") + ". "
                  f"Copies hashed again now: {_hashed_now(x)} of {x['copies_checked']}; {x['copies_matching']} match "
                  f"their manifest row"
                  + (f", {x['copies_differing']} differ" if x["copies_differing"] else "")
                  + (f", {x['copies_missing']} not found" if x["copies_missing"] else "")
                  + (f", {x['copies_unreadable']} there but not read" if x["copies_unreadable"] else "") + "."
                  + (f" {x['copies_sha384_checked']} of them checked by SHA-384 too (rows that have one)."
                     if x.get("copies_sha384_checked") else "")
                  + ("" if x.get("complete") else f" **Not checked in full: {_md(x.get('problem') or 'not read')}; "
                                                    f"its copies are not certified by this draft.**")
                  + (f" **{x['not_exported']} file(s) the export could not copy** (manifest rows marked NOT EXPORTED)."
                     if x.get("not_exported") else "")
                  + (f" **{x['not_whole']} of the {x['copies_checked']} copies are not the whole files they were copied "
                     f"from**: each is marked below." if x["not_whole"] else "")
                  + (f" Of {x['not_known_whole']} copies of deleted files it is not known whether they hold those files' "
                     f"own bytes." if x["not_known_whole"] else ""), ""]
        if x["rows"]:
            lines += ["| Source | Volume | Path | Size | SHA-256 | Copy now |", "|---|---|---|---|---|---|"]
            shown = _shown_rows(x["rows"])
            lines += [f"| {_md(row['source'])} | {_md(row['volume'])} | {_md(row['path'])} | {_md(row['size'])} | "
                      f"{_md(row['sha256'])} | {_copy_now(row)} |" for row in shown]
            more = len(x["rows"]) + x.get("rows_unlisted", 0) - len(shown)
            unmarked = x["not_whole"] - sum(1 for row in shown if row.get("not_whole"))
            if more:
                lines.append(f"| ... | | {more} more rows in the manifest, each checked and counted above"
                             + (f", **{unmarked} of them copies that are not the whole file** (the manifest says why)"
                                if unmarked else "") + " | | | |")
            lines.append("")
    lines += ["[Signature, date, and the declaration under penalty of perjury that 28 U.S.C. 1746 or the "
              "jurisdiction's law requires.]", "",
              "### Records generated by the process (902(13))", "",
              "I, [NAME], [TITLE AND QUALIFICATION], certify that the listings and analyses named [LIST THEM] were "
              "generated by Cloud Disk Explorer (build(s) above) from the source(s) above, and that the process "
              "produces an accurate result, as shown by [the validation reports attached, rerun with that build; "
              "my own verification]. The limits listed under \"Tools and their limits\" apply. [Signature, date, "
              "declaration.]", ""]

    lines += ["## For an expert disclosure: the tool (Rule 16(a)(1)(G), Rule 26(a)(2)(B))", "",
              "- Tool: Cloud Disk Explorer, an open-source forensic reader of disk images and cloud disk snapshots "
              "(GNU AGPL). It reads file systems, partition tables and image formats itself or through the libraries "
              "listed above, without modifying the source.",
              f"- Version(s) used: {', '.join(_md(b['version']) for b in data['builds']) or '-'} (commit and "
              f"whether the code had changes are in the version).",
              "- Validation: the reports named above, from `cdexp validation --run`. They are the developers' own "
              "tests together with a black-box set written from the published requirements; they do not replace "
              "the laboratory's validation or verification.",
              "- Limits: the limitations register of the build (`cdexp limits`), and the limits above.",
              "- Examination record: the record above, with its last hash, lists every command and its options.",
              "- [The witness supplies: the opinions, their bases and reasons, the facts or data considered, "
              "qualifications, publications, prior testimony and compensation, as the rule requires.]", ""]
    return "\n".join(lines)
