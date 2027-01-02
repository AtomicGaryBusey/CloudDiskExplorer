"""File-content analyses, moved from ops.py with no change of behaviour (the owner's lifecycle choice of 2026-12-19: ops.py split into a module per analysis, a group at a time): exif, zipscan, doc-meta, yara and grep. ops re-exports their names."""

from __future__ import annotations

from .. import ops as _ops

from .. import cli, codepages
from .. import norows, rawread, textform, unread
from ..account import NOT_READ, named as named_first
from ..bounded import Capped, Distinct
from ..unread import failed_because, unanswered
from collections import Counter
import fnmatch
import json
import time
from ..ops import (DOC_EXTENSIONS, DOC_META_COLUMNS, EXIF_COLUMNS, GREP_COLUMNS, GREP_MAX_SIZE, MAX_RECOVERED_NAMED, OTHER_VIDEO, PROGRESS_SECONDS, Result, YARA_COLUMNS, YARA_MAX_SIZE, _csv_line, _jsonl, _ns_text, _simple_result, recovered_documents)


def _mtp_devices(session) -> str:
    """The phones and cameras Windows on this volume knew over MTP, for the note on copied photos."""
    from .. import winsys

    named = Distinct(8)
    try:
        found = winsys.find_usb(session.volume, session.disk, session.index)
        for finding in found:
            for p in finding.get("portable_devices") or ():
                if p.get("kind") == "device (MTP)":
                    named.add(f"{cli._printable(p.get('friendly_name') or '?')} (serial "
                              f"{cli._printable(p.get('device_serial') or '?')})")
    except Exception as exc:
        return f". The registry's MTP devices were not read: {cli._printable(failed_because(exc))}"
    unread = [f for f in found if f.get("error") or f.get("software_error") or not f.get("software")]
    if not len(named):
        return (". This volume's registry names no MTP device" if found and not unread else
                ". This volume's MTP devices are not known: " + ("a SYSTEM or SOFTWARE hive was not read" if found else
                                                                 "no Windows registry was found on it"))
    return (f". MTP devices this volume's Windows knew: {named.said()}; `shellbags` has the folders of one that were "
            f"opened, and when")


def _start_unread(session, row) -> str | None:
    """Why a file's first bytes cannot be read, or None where they can: files.file_type gives None for both a file it
    could not read and one of a type it does not know."""
    from .. import files

    try:
        files.open_entry(session.volume, row)[0].read(8)
    except Exception as exc:
        return cli._printable(failed_because(exc))
    return None


def run_exif(session, opts, log) -> Result:
    """EXIF and GPS from photos (exif.py), and the metadata of MP4 and QuickTime videos (mp4meta.py): each file named,
    or every image and video under each folder named (by extension, or by its first bytes for the rest, both capped),
    deleted files too; one row per file. Videos of other formats are named in a note, not read."""
    from .. import exif, files, mp4meta

    def wanted(name):
        return exif.is_image_name(name) or mp4meta.is_video_name(name)

    def other_video(name):
        return "." in name and name.rsplit(".", 1)[1].lower() in OTHER_VIDEO

    skipped: list = []          # (path, deleted) of videos in formats not read

    index = session.index
    found, missing, capped = {}, [], []
    checks, walked, sniffed = 0, 0, set()
    from ..bounded import Capped
    # read for their type and not images: named with what they were read as (the MCP server's round r1221: a .qce,
    # Quick Crypto's ciphertext, was only counted as "1 file without an image extension … none is an image")
    not_images = Capped(10)
    not_given: list[str] = []       # files whose type the disk's source did not give: they may be images
    damaged: list[str] = []         # and those whose first bytes could not be read: they may be too
    if not opts.path:       # every file the index has with an image's extension, live and deleted (no content read)
        for row in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND size > 0 ORDER BY path, deleted"):
            if other_video(row["name"]):
                skipped.append((row["path"], row["deleted"]))
            elif wanted(row["name"]):
                if len(found) >= exif.MAX_EXIF_FILES:
                    capped.append(f"more than {exif.MAX_EXIF_FILES} image files: the rest are not read")
                    break
                found.setdefault((row["path"], row["deleted"], row["ref"]), row)
    for path in opts.path or []:
        entries = index.lookup_all(path, case_insensitive=session.case_insensitive)
        if not entries:
            missing.append(path)
            continue
        entry = entries[0]          # a live entry before a deleted one at the same path
        if entry["kind"] == "file":
            found.setdefault((entry["path"], entry["deleted"], entry["ref"]), entry)
            continue
        if entry["kind"] != "dir":
            missing.append(path)
            continue
        for row in index.walk(entry["path"]):
            walked += 1
            if walked % 200 == 0:       # progress, and where a GUI job's cancel takes effect
                log(f"looking for images: {walked} entries seen, {len(found)} image(s), {checks} read for their type")
            if row["kind"] != "file" or not row["size"] or (row["path"], row["deleted"], row["ref"]) in found:
                continue
            if len(found) >= exif.MAX_EXIF_FILES:
                capped.append(f"more than {exif.MAX_EXIF_FILES} image files: the rest under "
                              f"{cli._printable(entry['path'])} are not read")
                break
            if other_video(row["name"]):
                skipped.append((row["path"], row["deleted"]))
                continue
            if not wanted(row["name"]):
                if checks >= exif.MAX_EXIF_TYPE_CHECKS:
                    continue
                checks += 1
                read_as = files.file_type(session.volume, row)["file_type"]
                if read_as == NOT_READ:
                    not_given.append(cli._printable(row["path"]))
                    continue
                if read_as is None and (why := _start_unread(session, row)):
                    damaged.append(f"{cli._printable(row['path'])} ({why})")
                    continue
                if read_as not in exif.IMAGE_TYPES + mp4meta.VIDEO_TYPES:
                    not_images.add(f"{cli._printable(row['path'])}{' (deleted)' if row['deleted'] else ''} "
                                   f"({cli._printable(str(read_as or 'type not known'))})")
                    continue
                sniffed.add((row["path"], row["deleted"], row["ref"]))
            found[(row["path"], row["deleted"], row["ref"])] = row
    log(f"reading EXIF from {len(found)} file(s)")
    counts = {"files": len(found), "with_exif": 0, "with_gps": 0, "unreadable": 0, "videos": 0,
              "videos_not_read": len(skipped), "copies": 0}
    local, odd = set(), [0]

    def rows():
        by_path = sorted(found.items(), key=lambda kv: (kv[0][0], kv[0][1]))
        ordered = files.reading_order(session.volume, by_path, lambda item: item[1])
        if ordered != by_path:
            result.notes.append(files.SOLID_ORDER)
        for done, (key, row) in enumerate(ordered):
            if done and done % 25 == 0:
                log(f"read {done} of {len(found)} images")
            try:
                fh, _, _ = files.open_entry(session.volume, row)
            except Exception as exc:
                counts["unreadable"] += 1
                photo = exif.Photo(notes=[f"not read: {failed_because(exc)}"])
            else:
                try:
                    fh.seek(0)
                    head = fh.read(12)
                except Exception as exc:
                    head, photo = None, exif.Photo(notes=[f"not read: {failed_because(exc)}"])
                    counts["unreadable"] += 1
                if head is not None:
                    photo = mp4meta.read(fh, row["size"]) if mp4meta.is_video(head) else exif.read(fh, row["size"])
            counts["videos"] += photo.media == "video"
            counts["with_exif"] += photo.exif
            counts["with_gps"] += photo.latitude is not None
            local.update(photo.local_times)
            copy = exif.kept_time(photo, row["btime"], row["mtime"]) if session.volume.fs_type == "ntfs" else None
            if copy:
                counts["copies"] += 1
                odd[0] += copy["odd_second"]
            yield {"file": row["path"], "deleted": bool(row["deleted"]), "media": photo.media, "make": photo.make, "model": photo.model,
                   "software": photo.software, "datetime_original": photo.datetime_original,
                   "datetime_digitized": photo.datetime_digitized, "datetime": photo.datetime,
                   "latitude": photo.latitude, "longitude": photo.longitude, "altitude": photo.altitude,
                   "latitude_dms": photo.latitude_dms, "longitude_dms": photo.longitude_dms,
                   "gps_time": photo.gps_time, "map_datum": photo.map_datum,
                   "gps_edit_signs": "; ".join(photo.gps_edit_signs) or None, "orientation": photo.orientation,
                   "width": photo.width, "height": photo.height, "duration": photo.duration,
                   "copied": _ns_text(row["btime"]) if copy else None, "copied_basis": copy["says"] if copy else None,
                   "note": "; ".join((["found by its contents: its name is not an image's"] if key in sniffed else [])
                                     + photo.notes) or None}
        result.summary.update(counts)
        if skipped:
            result.notes.insert(0, f"not read: {len(skipped)} video file(s) in formats exif does not read (AVI, "
                                   f"Matroska, WMV, MPEG and the like; it reads MP4 and QuickTime): "
                                   + ", ".join(cli._printable(p) + (" (deleted)" if d else "")
                                               for p, d in skipped[:20])
                                   + (f" and {len(skipped) - 20} more" if len(skipped) > 20 else ""))
        result.notes.append(f"{counts['files']} file(s) ({counts['videos']} of them MP4 or QuickTime video), "
                            f"{counts['with_exif']} with EXIF (or a video's movie header), {counts['with_gps']} with "
                            f"a GPS position; latitude and longitude are decimal degrees (south and west negative), "
                            f"altitude metres (below sea level negative), gps_time UTC")
        if counts["copies"]:
            result.notes.append(
                f"{counts['copies']} file(s) are copies that kept their source's modification time (copied: when each was "
                f"created on this volume). Files copied from a phone over MTP look so, as Windows takes the phone's "
                f"local time for its own; so do ones from a camera's card, an archive or a sync program, and the file "
                f"does not say which"
                + (f". {odd[0]} of them were modified at an odd second, which FAT and a plain ZIP cannot record"
                   if odd[0] else "") + _mtp_devices(session))
        if local:
            result.notes.append(f"{', '.join(sorted(local))} without an offset (OffsetTime*) are the local "
                                f"clock of the camera or the software that wrote them, in no stated zone: given "
                                f"without Z, not UTC")
        if not opts.path:
            result.notes.append("with no path: every file the index has whose name is an image's, live and deleted; "
                                "name a folder to find images under other names too")
        if checks:
            result.notes.append(f"{checks} file(s) without an image extension were read for their type"
                                + (f"; {len(sniffed)} are images: " + ", ".join(
                                    cli._printable(k[0]) for k in sorted(sniffed)[:10])
                                   + (f" and {len(sniffed) - 10} more" if len(sniffed) > 10 else "")
                                   if sniffed else "; none is an image")
                                + (f"; not images: {not_images.said()}" if len(not_images) else ""))
        if not_given:
            result.notes.append(f"{len(not_given)} file(s) without an image extension may be images: their first bytes "
                                f"were {NOT_READ}: {named_first(not_given)}")
        if damaged:
            result.notes.append(f"{len(damaged)} file(s) without an image extension may be images: their first bytes "
                                f"could not be read: {named_first(damaged)}")
        if checks >= exif.MAX_EXIF_TYPE_CHECKS:
            result.notes.append(f"only {exif.MAX_EXIF_TYPE_CHECKS} files without an image extension were read for "
                                f"their type; the rest were taken by extension only")
        result.notes.extend(capped)
        result.notes.extend(_ops.not_read_paths(session, missing))

    def as_csv(rows, _summary):
        yield _csv_line(EXIF_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in EXIF_COLUMNS])

    def not_looked_into():
        yield from (f"{path}: {NOT_READ}, so whether it is an image is not known" for path in not_given)
        yield from (f"{path}: not read, so whether it is an image is not known" for path in damaged)
        yield from (f"{cli._printable(path)}: a video format that exif does not read" for path, _ in skipped)
        if checks >= exif.MAX_EXIF_TYPE_CHECKS:
            yield f"more than {exif.MAX_EXIF_TYPE_CHECKS} files without an image's name: the rest were not read for their type"

    result = Result("exif", [(c, c.replace("_", " ")) for c in EXIF_COLUMNS], [], {})
    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    # (each image found has a row, also one that could not be read)
    return norows.explained(session, result, lambda: [norows.Looked(
        "photo(s) and video(s)", trouble=not_looked_into(), missing=missing, places=norows.asked_places(opts.path),
        hint="looked for by name, those of no bytes left out" if not opts.path else
        f"by name, and {checks} other file(s) read for their type")])


def run_zipscan(session, opts, log) -> Result:
    """ZIP records found by their signatures (zipscan.py) in a file of the volume or a byte range of it, or with
    disk_offset in a byte range of the disk: one row per member (local header, central entry or both, paired) and one
    per end record. Offsets in the rows are the file's, or the disk's."""
    from .. import files, rawread, zipscan

    def number(value, what):
        if value is None or value == "":
            return None
        try:
            return rawread.parse_number(value, what)
        except ValueError as exc:
            raise SystemExit(str(exc))

    path = getattr(opts, "path", None) or None
    volume_start = None             # with --offset and no PATH: where the volume starts on the disk
    offset, length = number(getattr(opts, "offset", None), "the offset"), number(getattr(opts, "length", None),
                                                                                 "the length")
    disk_offset = number(getattr(opts, "disk_offset", None), "the disk offset")
    if path and disk_offset is not None:
        raise SystemExit("give a PATH (with --offset into it), or --disk-offset without one, not both")
    if path:
        entries = session.index.lookup_all(path, case_insensitive=session.case_insensitive)
        if not entries:
            raise SystemExit(f"not found: {cli._printable(path)}")
        entry = entries[0]          # a live entry before a deleted one at the same path
        if entry["kind"] != "file":
            raise SystemExit(f"{cli._printable(path)} is not a file")
        try:
            fh, _, _ = files.open_entry(session.volume, entry)
        except Exception as exc:
            raise SystemExit(f"{cli._printable(path)} could not be read: {failed_because(exc)}")
        size, start, where = entry["size"], offset or 0, f"{cli._printable(entry['path'])}"
    else:
        if offset is not None and disk_offset is not None:
            raise SystemExit("give --offset (into the volume) or --disk-offset (into the disk), not both")
        if offset is not None:
            # an offset into the volume, as other tools give them (the MCP server's round r1220: the volume's
            # offsets turned into the disk's by hand, +65,536): read on the disk from the volume's start, where
            # the volume lies in one piece there
            volume = session.volume
            if not getattr(volume, "is_contiguous", False) or volume.offset is None:
                raise SystemExit("this volume does not lie in one piece on the disk, so a volume offset has no one "
                                 "disk offset: give --disk-offset")
            if not 0 <= offset < volume.size:
                raise SystemExit(f"the volume has {volume.size} bytes; offset {offset} is past its end")
            disk_offset = volume.offset + offset
            volume_start = volume.offset
            if length is None or offset + length > volume.size:
                length = volume.size - offset          # within the volume, not on past its end
        if disk_offset is None:
            raise SystemExit("give a PATH to scan a file, --offset (and --length) to scan bytes of the volume, or "
                             "--disk-offset to scan bytes of the disk")
        fh, size, start, where = session.disk, session.disk.size, disk_offset, "the disk"
    if start >= size and size:
        raise SystemExit(f"{where} has {size} bytes; offset {start} is past its end")
    asked = (size if length is None else min(size, start + length)) - start
    capped = asked > zipscan.MAX_SCAN_BYTES
    # Said before the read, not only in the notes after it: a caller waiting on a whole disk learns at once that one
    # scan covers 256 MiB (the MCP server's round r1110, item 5)
    log(f"scanning {where} from byte {start} for ZIP signatures" +
        (f": {asked} bytes asked for, the first {zipscan.MAX_SCAN_BYTES} ({zipscan.MAX_SCAN_BYTES >> 20} MiB) only, "
         f"the most one scan reads" if capped else ""))
    data, read_notes = zipscan.read_range(fh, size, start, length)
    found = zipscan.scan(data, start)
    counted_from = "file" if path else "disk"
    confirmed, centrals = zipscan.zip64_ends(found.ends), zipscan.central_offsets(found)
    counts = {"bytes": len(data), "members": len(found.members),
              "paired": sum(m.record == "both" for m in found.members),
              "mismatched": sum(bool(m.mismatch) for m in found.members), "end_records": len(found.ends),
              "end_records_implausible": sum(zipscan.end_implausible(e, start, confirmed, centrals) is not None
                                             for e in found.ends),
              # back by the longest a record can be (its header, name and extra field), so one that straddles the
              # cap is whole in the next scan; records in that overlap are then given by both (the adversarial
              # review of 2026-11-12: such a record was in neither)
              "next_offset": max(start, start + len(data) - _ops.ZIPSCAN_OVERLAP) if capped else None,
              # what the rows' offsets and next_offset are counted from
              "offsets_from": counted_from, "next_offset_from": counted_from if capped else None}
    if volume_start is not None:
        # --offset takes the volume's: next_offset, the disk's, given back to it would scan the wrong bytes
        counts["next_volume_offset"] = counts["next_offset"] - volume_start if capped else None
    result = Result("zipscan", [(c, c.replace("_", " ")) for c in zipscan.COLUMNS], [], {}, dict(counts))

    def rows():
        yield from zipscan.rows(found, start, counted_from, volume_start)
        result.notes.append(f"{counts['bytes']} bytes of {where} from {start}: {counts['members']} member(s), "
                            f"{counts['paired']} with both a local header and a central entry, "
                            f"{counts['mismatched']} where the two disagree, {counts['end_records']} end record(s); "
                            f"offsets are {'the disk' if not path else 'the file'}'s"
                            + (f" (the volume starts at disk byte {volume_start}: subtract it for the volume's "
                               f"offset; volume offset {start - volume_start} was asked for"
                               + (f"; scan on with --offset {counts['next_volume_offset']}, or --disk-offset "
                                  f"{counts['next_offset']}" if capped else "")
                               + "); the volume_ columns are counted from the volume's start"
                               if volume_start is not None else "")
                            + "; dos_time is as written (local, no zone), mtime, atime and ctime from the extra "
                              "fields are UTC")
        if counts["end_records_implausible"]:
            result.notes.append(f"{counts['end_records_implausible']} end record(s) are not confirmed (the "
                                f"implausible column says why): their signature is there, but their fields put "
                                f"the archive's start before byte 0 and no central directory entry is where they "
                                f"say: random bytes hold the signature by chance about once in 4 GiB, and so does "
                                f"an archive whose directory is not in the bytes scanned")
        result.notes.extend(read_notes + found.notes)

    def as_csv(rows, _summary):
        yield _csv_line(zipscan.COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in zipscan.COLUMNS])

    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


def run_doc_meta(session, opts, log) -> Result:
    """Document metadata (docmeta.py): the summary properties of OLE documents and the core and app properties of
    OOXML ones, for each document named, or under each folder named, or with none every one the index has, live and
    deleted."""
    import re as _re

    from .. import docmeta, mailstore

    from .. import files, recyclebin

    def named(name):
        return name.lower().rsplit(".", 1)[-1] in DOC_EXTENSIONS

    by_content = bool(getattr(opts, "by_content", False))
    if by_content and not opts.path:
        raise SystemExit("--by-content reads the first bytes of every file under the folders named: name a folder")
    found, missing = _ops._artifact_files(
        session, opts, _re.compile(r".*\.(?:" + "|".join(DOC_EXTENSIONS) + r")$", _re.IGNORECASE),
        (lambda name: True) if by_content else named)
    found = {key: row for key, row in found.items() if not recyclebin.I_NAME.match(key[0])}   # $I records, not documents
    passed = 0
    if opts.path and not by_content:            # say what a folder held that its names kept out
        every, _ = _ops._artifact_files(session, opts, None, lambda name: True)
        passed = sum(1 for key in every if key not in found and not recyclebin.I_NAME.match(key[0]))
    sniffed = set()
    not_given: list[str] = []       # files whose first bytes the source did not give: they may be documents
    damaged: list[str] = []         # and those whose first bytes could not be read: they may be too
    if by_content:          # files named for something else whose first bytes are an OLE file's, a zip's or a PDF's
        others = files.reading_order(session.volume, [key for key, row in found.items() if not named(row["name"])], found.get)
        log(f"reading the first bytes of {len(others)} file(s) without a document's extension")
        for n, key in enumerate(others, 1):
            if n % 500 == 0:
                log(f"  {n} of {len(others)}")
            row = found[key]
            head = b""
            if row["size"]:
                try:
                    fh, _, _ = files.open_entry(session.volume, row)
                    head = fh.read(8)
                except Exception as exc:
                    if unanswered(exc):
                        not_given.append(cli._printable(row["path"]))
                    else:
                        damaged.append(f"{cli._printable(row['path'])} ({cli._printable(failed_because(exc))})")
            if docmeta.is_document_start(head):
                sniffed.add(key)
            else:
                del found[key]
    recovered = recovered_documents(session, opts, log) if getattr(opts, "recovered", False) else None
    log(f"reading {len(found)} document(s)")

    created_after_saved = [0]

    def meta_row(path, deleted, meta, note, recovery=None):
        made, saved = meta.get("created"), meta.get("last_saved")
        if isinstance(made, int) and isinstance(saved, int) and made - saved > 60 * 1_000_000_000:
            # The cdexp MCP server's round 32: times the document keeps that disagree
            created_after_saved[0] += 1
            note = "; ".join(filter(None, [note, f"created {(made - saved) // 1_000_000_000} s after its last save: "
                                                 f"the document's own times disagree (a clock changed, the "
                                                 f"properties edited, or a tool that set one and not the other)"]))
        note = "; ".join(filter(None, [note, meta.get("encoding_note")]))
        why = meta.get("text_note")     # why there is no text_preview: always said (the MCP server's round r1110c)
        if not why and not meta.get("text_preview") and meta.get("format"):      # a document that was read
            why = f"no text preview: the text of this {meta['format']} document is not read here"
        note = "; ".join(filter(None, [note, why]))
        return {"file": path, "deleted": bool(deleted), **{c: None for c in DOC_META_COLUMNS[2:-2]},
                **{k: (_ns_text(v) if k in ("created", "last_saved", "last_printed") and isinstance(v, int) else v)
                   for k, v in meta.items() if k in DOC_META_COLUMNS},
                "note": note or None, "recovery": recovery, **(codepages.GUESS if meta.get("encoding_note") else {})}

    owners: dict = {}

    def reused(row) -> str | None:
        """A deleted FAT or exFAT document whose clusters are in use again: which live files hold them now."""
        extra = cli._ntfs_extra(row)
        state = extra.get("fat_deleted") or extra.get("exfat_deleted") or {}
        if "in use again" not in str(state.get("contents") or ""):
            return None
        if "table" not in owners:                   # built once, for every such document
            from .. import owner

            try:
                owners["table"] = owner.build(session.volume, session.index, log)
            except Exception as exc:
                owners["table"] = None
                owners["unknown"] = isinstance(exc, owner.NotBuilt)
        if owners.get("unknown"):
            return f"its clusters in use again, by which file is {cli.HOLDER_UNKNOWN}"
        held = cli._held_now(session, row, state.get("cluster"), owners["table"]) if owners["table"] is not None \
            else None
        return f"its clusters held now by {held}" if held else \
            "its clusters in use again by data no indexed file holds (an orphaned directory's file, or metadata)"

    def recovery_of(row) -> str | None:
        """What stat says of a deleted document's contents: on FAT and exFAT the index's words, with the other deleted
        file that claims its clusters too; elsewhere whether its clusters are in use again (files.deleted_clusters)."""
        extra = cli._ntfs_extra(row)
        state = extra.get("fat_deleted") or extra.get("exfat_deleted")
        if state:
            return "; ".join(filter(None, [state.get("contents"),
                                           *(f"{what} {who}" for what, who in cli._shared_said(state))])) or None
        said = files.recovery_said(files.deleted_clusters(session.volume, row), "document")
        other = files.ntfs_shared_with(row, session.index)[""] if session.volume.fs_type == "ntfs" and \
            files.ntfs_shared(row) == files.SHARED else None
        return "; ".join(filter(None, [said, *(f"{what} {who}" for what, who in cli._shared_said(
            {"shared_with": other}))])) or None

    def rows(result):
        read = zips = doubted = 0
        by_path = sorted(found.items())
        ordered = files.reading_order(session.volume, by_path, lambda item: item[1])
        if ordered != by_path:
            result.notes.append(files.SOLID_ORDER)
        for (path, deleted), row in ordered:
            try:
                meta = docmeta.read(_ops._read_capped(session, row, docmeta.MAX_FILE), getattr(opts, "preview", None))
                note = None
                read += 1
            except docmeta.NotOOXML:
                if (path, deleted) in sniffed:      # a zip named for something else: not a document
                    zips += 1
                    continue
                meta, note = {}, "not read: a zip file with no [Content_Types].xml, not an OOXML package"
            except Exception as exc:
                meta, note = {}, f"not read: {failed_because(exc)}"
            if meta.get("pdf_note"):
                note = "; ".join(filter(None, [note, meta.pop("pdf_note")]))
            recovery = None
            if deleted:
                note = "; ".join(filter(None, [note, reused(row)]))
                recovery = recovery_of(row)
                doubted += recovery is not None
            yield meta_row(path, deleted, meta, note, recovery)
        recovered_read = recovered_listed = 0
        from ..bounded import Capped
        recovered_zips = Capped(MAX_RECOVERED_NAMED)     # zips that are not OOXML packages: named, not dropped unsaid
        for item in (recovered or {}).get("items", []):
            where = f"recovered by {item['source']} from its data runs ({item['runs_text']})"
            try:
                data = item["read"]()
                if len(data) < item["size"]:        # a hole in its runs, or the end of the image
                    where += f"; short read: only {len(data)} of {item['size']} bytes could be read"
                meta = docmeta.read(data, getattr(opts, "preview", None))
                recovered_read += 1
                note = where
            except docmeta.NotOOXML:
                recovered_zips.add(item["path"])    # a zip that is not a document
                continue
            except Exception as exc:
                meta, note = {}, f"{where}; not read: {failed_because(exc)}"
            if meta.get("pdf_note"):
                note = f"{note}; {meta.pop('pdf_note')}"
            recovered_listed += 1
            doubted += item["recovery"] is not None
            yield meta_row(item["path"], True, meta, note, item["recovery"])
        result.summary.update(documents=len(found) - zips, read=read)
        if not_given:
            result.notes.append(f"{len(not_given)} file(s) without a document's name may be documents: their first bytes "
                                f"were {NOT_READ}: {named_first(not_given)}")
        if damaged:
            result.notes.append(f"{len(damaged)} file(s) without a document's name may be documents: their first bytes "
                                f"could not be read: {named_first(damaged)}")
        if created_after_saved[0]:
            result.summary["created_after_last_save"] = created_after_saved[0]
            result.notes.append(f"{created_after_saved[0]} document(s) created after their last save, by their own "
                                f"properties: each one's note says by how much")
        if recovered is not None:
            result.summary.update(recovered=recovered_listed, recovered_read=recovered_read,
                                  recovered_not_documents=recovered.get("not_documents", 0)
                                  + len(recovered_zips) + recovered_zips.dropped,
                                  recovered_unread=recovered.get("unread", 0))
            if "source" in recovered:
                result.notes.append(f"{recovered_listed} document(s) among the files {recovered['source']} recovers "
                                    f"({recovered['checked']} looked at by their first bytes), {recovered_read} read "
                                    f"from their data runs; a recovered file's runs may hold other data since: "
                                    f"recovery gives what {recovered['source']} says of each")
            result.notes.extend(recovered["notes"])
            if len(recovered_zips) or recovered_zips.dropped:
                result.notes.append(f"{len(recovered_zips) + recovered_zips.dropped} recovered zip file(s) looked at "
                                    f"are not OOXML packages (no [Content_Types].xml): "
                                    + recovered_zips.said(show=cli._printable))
        if doubted:
            result.notes.append(f"{doubted} deleted document(s) have a recovery: how far the bytes read can be taken "
                                f"for the document's own, in the words of stat, or of the analysis that recovered it")
        if by_content:
            result.summary["by_content"] = len(sniffed) - zips
            result.notes.append(f"{len(sniffed) - zips} document(s) found by their contents under names that are not "
                                f"a document's" + (f"; {zips} zip file(s) that are not OOXML packages left out" if zips
                                                   else ""))
        if passed:
            result.notes.append(f"{passed} other file(s) under the folders named were not read: their names are not a "
                                f"document's (--by-content, API by_content, reads a renamed document by its first "
                                f"bytes)")
        result.notes.append(f"{len(found) - zips} document(s) the index has, {read} read; times are UTC, as the "
                            f"application wrote them "
                            f"(OLE FILETIMEs, OOXML W3CDTF); editing_time is the editing time the application "
                            f"counted (Word counts time the document was open, not time spent on it); a deleted "
                            f"document is read where its data is still there; text_preview is the start of a "
                            f"document's text, {getattr(opts, 'preview', None) or mailstore.PREVIEW} characters at "
                            f"most, cut at a word and ended with \u2026 where the text goes on: preview (--preview) "
                            f"asks for up to {docmeta.MAX_PREVIEW} characters, a PDF's pages and a Word document's "
                            f"body read that far")
        result.notes.extend(_ops.not_read_paths(session, missing))

    def not_looked_into():
        yield from (f"{path}: {NOT_READ}, so whether it is a document is not known" for path in not_given)
        yield from (f"{path}: not read, so whether it is a document is not known" for path in damaged)
        if unread_too := (recovered or {}).get("unread", 0):
            yield f"{unread_too} recovered file(s) could not be read, so whether they are documents is not known"
        if (recovered or {}).get("capped"):
            yield "more recovered files than are looked at"

    # (each document found has a row, also one that could not be read)
    return norows.explained(session, _simple_result("doc-meta", DOC_META_COLUMNS, rows), lambda: [norows.Looked(
        "document(s)", trouble=not_looked_into(), missing=missing, places=norows.asked_places(opts.path),
        hint="looked for by the first bytes" if by_content else "looked for by name"
        + (f"; {passed} other file(s) there, which --by-content reads for their type" if passed else ""))])


def _selected_files(index, opts) -> list:
    """The index's files that opts' name (a glob on the name, any case), under (a folder), exclude (globs on the
    whole path) and deleted (include, exclude or only) select, in path order."""
    name = getattr(opts, "name", None) or "*"
    # a folder written without its leading "/" ("Users") is the root's: stored paths all start with "/", so it
    # matched nothing (the engineering review's D-716)
    under = ("/" + (getattr(opts, "under", None) or "/").lstrip("/")).rstrip("/")
    excludes = [e.lower() for e in getattr(opts, "exclude", None) or []]
    deleted = getattr(opts, "deleted", None) or "include"            # include, exclude or only
    query = "SELECT * FROM entries WHERE kind = 'file'"
    if deleted == "exclude":
        query += " AND deleted = 0"
    elif deleted == "only":
        query += " AND deleted = 1"
    params: tuple = ()
    if under:
        query += " AND (path = ? OR path LIKE ? ESCAPE '\\')"
        like = under.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "/%"
        params = (under, like)
    return [r for r in index.db.execute(query + " ORDER BY path", params)
            if (fnmatch.fnmatchcase(r["name"].lower(), name.lower()) or not (name.isascii() and r["name"].isascii()) and textform.matches(name, r["name"]))
            and not any(fnmatch.fnmatchcase(r["path"].lower(), e) for e in excludes)]


def run_yara(session, opts, log) -> Result:
    """YARA rules over the volume's files (yarascan.py): the files the index selects by name, folder and deleted
    state, each read whole as the file system gives it and scanned once; one row per rule that matched a file."""
    import hashlib

    from .. import files, yarascan

    try:
        rules, sources, warnings = yarascan.compile_rules(getattr(opts, "rules", None) or [],
                                                          getattr(opts, "rules_text", None))
    except (yarascan.RulesError, OSError) as exc:
        raise SystemExit(f"yara: {exc}")
    max_size = getattr(opts, "max_size", None) or YARA_MAX_SIZE
    max_bytes = getattr(opts, "max_bytes", None)
    by_path = _selected_files(session.index, opts)
    selected = files.reading_order(session.volume, by_path)
    log(f"scanning {len(selected)} file(s), {sum(r['size'] or 0 for r in selected) >> 20} MiB, with {sources} rule "
        "source(s)")
    scanner = yarascan.Scanner(rules, getattr(opts, "timeout", None) or yarascan.TIMEOUT)

    def rows(result):
        counts: Counter = Counter(scanned=0, files_matched=0, matches=0)
        problems = Capped(MAX_NAMED)
        unexpected: Counter = Counter()
        read_bytes = 0
        for n, row in enumerate(selected, 1):
            size = row["size"] or 0
            if size > max_size:
                counts["too_big"] += 1
                continue
            if max_bytes is not None and read_bytes + size > max_bytes:
                counts["over_max_bytes"] += 1
                continue
            path = cli._printable(row["path"])
            try:
                pieces, total = [], 0
                for piece in files.stream(session.volume, session.disk, row):
                    total += len(piece)
                    if total > max_size:            # its index size said less: stop before holding the rest
                        raise ValueError(f"it reads as more than {max_size} bytes, though its size is {size}")
                    pieces.append(piece)
                data = b"".join(pieces)
                del pieces
                read_bytes += len(data)
                found = scanner.scan(data, row["path"])
            except TimeoutError:
                counts["timed_out"] += 1
                problems.add(f"{path}: not scanned to its end in {scanner.timeout} s")
                continue
            except Exception as exc:        # ContentsUnavailable, ShortRead, a damaged file: noted, the rest go on
                counts["unreadable"] += 1
                unexpected.update(errors_unexpected=unread.unexpected(exc))
                problems.add(f"{path}: {cli._printable(unread.failed_because(exc))}")
                continue
            counts["scanned"] += 1
            if n % 500 == 0:
                log(f"  {n} of {len(selected)} files")
            if not found:
                continue
            counts["files_matched"] += 1
            digest = hashlib.sha256(data).hexdigest()
            for hit in found:
                counts["matches"] += 1
                yield {"path": path, "rule": hit["rule"], "namespace": cli._printable(hit["namespace"]),
                       "tags": " ".join(hit["tags"]) or None,
                       "meta": json.dumps(dict(hit["meta"]), ensure_ascii=False, default=str) if hit["meta"] else None,
                       "count": hit["count"], "matches": yarascan.matches_text(hit["matches"], hit["count"]) or None,
                       "matches_json": yarascan.matches_json(hit["matches"]) if hit["matches"] else None,
                       "size": len(data), "deleted": bool(row["deleted"]), "sha256": digest, "ref": row["ref"],
                       "note": f"a string matched more than {yarascan.MAX_MATCHES_PER_PATTERN} times: the rest not "
                               "counted" if hit["capped"] else None}
        result.summary.update(selected=len(selected), rule_sources=sources, bytes_scanned=read_bytes, **counts)
        result.notes.append(
            "one row per rule that matched a file; matches are PATTERN@OFFSET+LENGTH and up to 32 bytes of each (the "
            f"first {yarascan.MAX_LISTED} listed, count says how many); each file is read whole as the file system "
            "gives it and scanned once (a deleted file where its contents can still be read); sha256 is of the bytes "
            "scanned; no match in a file not scanned (too big, unreadable, timed out) says nothing")
        if counts["too_big"]:
            result.notes.append(f"{counts['too_big']} file(s) larger than {max_size} bytes not scanned (--max-size)")
        if counts["over_max_bytes"]:
            result.notes.append(f"{counts['over_max_bytes']} file(s) not scanned: past --max-bytes")
        if selected != by_path:
            result.notes.append(files.SOLID_ORDER)
        result.notes.extend(f"rules: {cli._printable(w[:300])}" for w in warnings[:20])
        _said_unread(result, problems, unexpected)
        if not counts["matches"]:
            _no_match(session, opts, result, counts["scanned"], counts["unreadable"] + counts["timed_out"], problems)

    return _simple_result("yara", YARA_COLUMNS, rows)


MAX_NAMED = 50      # files not searched that a result names; the rest are counted


def _said_unread(result, named: Capped, unexpected: Counter) -> None:
    """The files a search could not read, in the result's notes; those that ended with an error nobody foresaw are counted
    in its summary too, as they may be a fault of cdexp's and not of the file."""
    if count := unexpected["errors_unexpected"]:
        result.summary["errors_unexpected"] = count
        result.notes.append(f"{count} file(s) ended with an error cdexp did not expect: damage it does not know, or a fault of its own. "
                            "They were not searched to their end. Please report it, with the error's words below")
    result.notes.extend(named)
    if named.dropped:
        result.notes.append(f"and {named.dropped} more file(s) not searched to their end")


def _no_match(session, opts, result, searched: int, failed: int, named: Capped) -> None:
    """Why a search of files' contents gives no row: `searched` files read to their end, `failed` not."""
    reasons = []
    if failed:
        reasons.append(("not read", f"{failed} file(s) could not be searched to their end: "
                        + "; ".join(words[:norows.MAX_WORDS] for words in list(named)[:norows.SHOWN])
                        + (" and more" if failed > norows.SHOWN else "")))
    if skipped := result.summary.get("too_big", 0) + result.summary.get("over_max_bytes", 0):
        reasons.append(("left out", f"{skipped} file(s) not searched, as they are over --max-size or past --max-bytes"))
    if searched:
        reasons.append(("empty", f"{searched} file(s) searched to their end, and no match in them"))
    if not result.summary["selected"]:
        reasons.append(("not found", "no file has the name, folder and state (deleted or not) asked for"))
    norows.no_rows(result, reasons + norows.of_folders(session, norows.asked_places(getattr(opts, "under", None))))


def run_grep(session, opts, log) -> Result:
    """A content search of the volume's files (grep.py): the files the index selects by name, folder and deleted
    state, each read as the file system gives it, searched for text, hex bytes or regular expressions."""
    from .. import files, grep, searchcodes

    index = session.index
    texts = list(getattr(opts, "text", None) or [])
    try:
        codecs, said_codecs = searchcodes.plan(session, texts, list(getattr(opts, "encoding", None) or []))
        regex, names, overlap = grep.compile_search(texts,
                                                    list(getattr(opts, "hex", None) or []),
                                                    list(getattr(opts, "regex", None) or []),
                                                    bool(getattr(opts, "ignore_case", False)), codecs)
    except ValueError as exc:
        raise SystemExit(f"grep: {exc}")
    if getattr(opts, "regex", None):        # text and hex alone are plain bytes, which no search is slow with
        regex = session.matcher(regex)
    max_size = getattr(opts, "max_size", None) or GREP_MAX_SIZE
    max_bytes = getattr(opts, "max_bytes", None)
    max_file_hits = getattr(opts, "max_file_hits", None) or grep.MAX_FILE_HITS
    max_hits = getattr(opts, "max_hits", None) or grep.MAX_HITS
    by_path = _selected_files(index, opts)
    selected = files.reading_order(session.volume, by_path)
    log(f"searching {len(selected)} file(s), {sum(r['size'] or 0 for r in selected) >> 20} MiB")

    total = len(selected)
    said = {"at": time.monotonic(), "done": 0, "bytes": 0}

    def progress(force: bool = False) -> None:
        # "checked N of M files" at least every PROGRESS_SECONDS, also between a large file's pieces: a GUI job's
        # progress, and where its cancel is taken (the MCP server's round r1215: a grep said nothing for 14 minutes
        # and ran on after its cancel)
        now = time.monotonic()
        if force or now - said["at"] >= PROGRESS_SECONDS:
            said["at"] = now
            log(f"checked {said['done']} of {total} files, {said['bytes']} bytes searched")

    def counted(stream):
        for piece in stream:
            said["bytes"] += len(piece)
            progress()
            yield piece

    def rows(result):
        counts: Counter = Counter()
        unreadable = Capped(MAX_NAMED)
        unexpected: Counter = Counter()
        read_bytes, hits = 0, 0
        for row in selected:
            progress()
            said["done"] += 1
            size = row["size"] or 0
            if size > max_size:
                counts["too_big"] += 1
                continue
            if max_bytes is not None and read_bytes + size > max_bytes:
                counts["over_max_bytes"] += 1
                continue
            counts["searched"] += 1
            read_bytes += size
            first = True
            try:
                for hit in grep.search(counted(files.stream(session.volume, session.disk, row)), regex, names, overlap,
                                       min(max_file_hits, max_hits - hits)):
                    hits += 1
                    counts["files_with_hits"] += first
                    first = False
                    yield {"path": cli._printable(row["path"]), "offset": hit["offset"], "pattern": hit["pattern"],
                           "encoding": hit["encoding"], "context": hit["context"], "size": size,
                           "deleted": bool(row["deleted"]), "ref": row["ref"],
                           "note": "more matches in this file not listed" if hit["more"] else None}
            except Exception as exc:        # ContentsUnavailable, ShortRead, a damaged file: noted, the rest go on
                counts["unreadable"] += 1
                unexpected.update(errors_unexpected=unread.unexpected(exc))
                unreadable.add(f"{cli._printable(row['path'])}: {cli._printable(unread.failed_because(exc))}")
            if hits >= max_hits:
                result.notes.append(f"{max_hits} matches: the search stopped at {cli._printable(row['path'])}")
                break
        progress(force=True)
        result.summary.update(selected=len(selected), hits=hits, bytes_searched=read_bytes, **counts)
        result.notes.append(
            "offset is the match's place in the file; context shows the bytes around it as text, the match in "
            "brackets; text is searched as UTF-8 and UTF-16LE, a regular expression over the bytes as UTF-8 "
            f"(matches crossing a 4 MiB piece found up to {grep.SPAN} bytes long); a deleted file is searched where "
            "its contents can still be read; no match in a file not searched (too big, unreadable) says nothing")
        result.summary["encodings"] = ["utf-8", "utf-16le", *codecs]
        result.notes += said_codecs + searchcodes.not_written(texts, codecs, names)
        if getattr(opts, "ignore_case", False) and any(not r.isascii() for r in getattr(opts, "regex", None) or []):
            result.notes.append("in a regular expression, only the case of ASCII letters is ignored: other letters were searched for as they are "
                                "written in it. --text finds the capitals of every script")
        if counts["too_big"]:
            result.notes.append(f"{counts['too_big']} file(s) larger than {max_size} bytes not searched (--max-size)")
        if counts["over_max_bytes"]:
            result.notes.append(f"{counts['over_max_bytes']} file(s) not searched: past --max-bytes")
        if selected != by_path:
            result.notes.append(files.SOLID_ORDER)
        _said_unread(result, unreadable, unexpected)
        if not hits:
            _no_match(session, opts, result, counts["searched"] - counts["unreadable"], counts["unreadable"], unreadable)

    return _simple_result("grep", GREP_COLUMNS, rows)
