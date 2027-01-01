"""Case-wide analyses, moved from ops.py with no change of behaviour (the owner's lifecycle choice of 2026-12-19: ops.py split into a module per analysis, a group at a time): diff, timeline, collect's dry run and hashset. ops re-exports their names."""

from __future__ import annotations

from .. import bulkhash
from .. import ops as _ops

from .. import cli
from collections import Counter
from pathlib import Path
import argparse
import collections
import json
import time
from ..account import NOT_READ
from ..bounded import Capped
from .. import index
from ..unread import unanswered, unread_because
from .. import neverread
from ..ops import (DIFF_CATEGORIES, DIFF_CHANGES, DIFF_ESTIMATE_COLUMNS, DIFF_FOLDER_DEPTH, DIFF_NOISE, DIFF_OFFSET_FILES, HASHSET_COLUMNS, HASHSET_LOG_EVERY, HASHSET_RANK, HASHSET_SAID, HASHSET_SHOW, INNER_IMAGES, MAX_DIFF_FOLDERS, MAX_INNER_DIFFS, LISTING_REFS, Result, STABLE_REFS, TIMELINE_MODES, TM_BACKUP_FOLDER, TM_TIME_SLACK, TM_XATTRS, _FSEVENTSD, _acquired, _body_name, _csv_line, _jsonl, _ns_text, _table_csv, clock_judged, diff_order, seconds_with_fraction, select_collect)

MAX_ACCESSED_NAMED = 20     # files whose accessed time alone changed that diff's summary names, the first by path
MAX_ESTIMATE_NAMED = 5      # disk images --hash-estimate names that only their contents could tell apart
MAX_ACCESSED_SAID = 5       # and of them, those its note names


def _diff_root(session, given: str | None) -> str:
    """Where one side of a diff is compared from: the folder given, or a Time Machine backup's own folder."""
    if given:
        root = "/" + given.strip("/")
        if root == "/":
            return root
        # by the volume's own case rule, as every other path is looked up: on NTFS, FAT or APFS --root-a /users is
        # /Users, given back as stored so the comparison's paths are the volume's (the engineering review's D-719)
        found = [r for r in session.index.lookup_all(root, case_insensitive=getattr(session, "case_insensitive", False))
                 if not r["deleted"] and r["kind"] == "dir"]
        if not found:
            raise SystemExit(f"not a folder on {session.volume.label}: {given}")
        # one folder only: an exact match first; several that differ only in case (a case-sensitive folder on NTFS,
        # or a crafted image) and none exact are refused by name, never one picked silently (the commit security
        # review of 8dfaa016)
        exact = [r for r in found if r["path"] == root]
        paths = sorted({r["path"] for r in found})
        if exact:
            return exact[0]["path"]
        if len(paths) > 1:
            raise SystemExit(f"{len(paths)} folders on {session.volume.label} match {given} but for case: "
                             + ", ".join(cli._printable(p) for p in paths[:10])
                             + (f" and {len(paths) - 10} more" if len(paths) > 10 else "") + "; give one exactly")
        return paths[0]
    top = [row["path"] for row in session.index.db.execute(
        "SELECT path FROM entries WHERE parent_path = '/' AND kind = 'dir' AND deleted = 0")]
    backups = [path for path in top if TM_BACKUP_FOLDER.match(path)]
    return backups[0] if len(backups) == 1 else "/"


def _diff_by_folder(rows, roots, case_insensitive: bool, depth: int) -> dict:
    """The changes listed, counted by the folder they are in, cut to `depth` levels below the root compared (a change
    to /Users/alice/AppData/Local/x is /Users/alice/AppData's at 3): each folder's total, each kind of change, and
    how many are noise; the folders with the most changes first (the cdexp MCP server's eval runs of 2026-11-04)."""
    depth = max(1, min(int(depth), 64))
    folders: dict = {}
    for row in rows:
        root = roots[0] if row["change"] == "removed" else roots[1]
        path = row["path"]
        inside = path[len(root.rstrip("/")):] if root != "/" and path.lower().startswith(root.rstrip("/").lower() + "/") \
            else path
        parts = inside.strip("/").split("/")[:-1][:depth]       # the folders it is in, not its own name
        shown = "/" + "/".join(parts)
        key = shown.lower() if case_insensitive else shown
        entry = folders.get(key)
        if entry is None:
            entry = folders[key] = {"folder": shown, "total": 0, **{c: 0 for c in DIFF_CHANGES}, "noise": 0}
        entry["total"] += 1
        entry[row["change"]] += 1
        entry["noise"] += bool(row.get("noise"))
    ordered = sorted(folders.values(), key=lambda f: (-f["total"], f["folder"]))
    return {"folders": ordered[:MAX_DIFF_FOLDERS], "count": len(ordered), "depth": depth}


def _diff_category(path: str) -> str | None:
    return next((name for name, pattern in DIFF_CATEGORIES if pattern.search(path)), None)


def _diff_into_images(a, b, images, opts, inside: dict, log, plan=None, compared: set | None = None) -> list:
    """The changes inside each changed disk image (`images`: (row in A, row in B)), one level deep: each side's
    image opened where it lies (inner:SOURCE#VOLUME:PATH), its largest file system's index built in the cache, and the
    two compared as diff compares volumes; their rows' paths IMAGE#PATH (the cdexp MCP server's carried-over ask:
    diff into nested images). Counted per image in `inside`, by its path (with
    its record too, where a path is used twice: planted entries can share one); an image that cannot be opened says why.
    `compared` gets the id() of B's row of each image that was compared. With `plan`
    (--hash-estimate) nothing is hashed and there are no rows: the plan is told what would be."""
    import argparse

    rows = []
    # older_first off: the outer sides are already in order (swapped by it, if asked), and an image inside them is
    # compared in that order. Passed on, an inner image whose own times (an EnCase header, or "likely" from its
    # contents) ran the other way was swapped again, its added and removed read backwards against the outer diff
    # (the engineering review's D-720)
    nested = argparse.Namespace(**{**vars(opts), "into_images": False, "root_a": None, "root_b": None,
                                   "under": None, "exclude": None, "label_a": None, "label_b": None,
                                   "older_first": False, "expect_builds": None,
                                   "held_sizes": getattr(opts, "expect_builds", None) is not None})
    looked = images[:MAX_INNER_DIFFS]
    for number, (before, after) in enumerate(looked, 1):
        sides = []
        name = after["path"] if after["path"] not in inside else f"{after['path']} (record {after['ref']}, image {number})"

        def inner_log(message: str, number=number) -> None:
            # An inner comparison's own "checked N of M" lines are of that image alone: at a line's start they
            # set the whole job's progress, which went back to 0 for each image (suspected by the adversarial
            # review of 2026-11-12, and so). Behind this prefix they are said and move nothing.
            log(f"inside image {number} of {len(looked)}: {message}")
        try:
            from .. import inner as inner_mod

            for session, row in ((a, before), (b, after)):
                source = f"inner:{session.source}#{session.volume.label}:{row['path']}"
                # the path is the evidence's: a name holding "#/" or ":/" would split elsewhere when the source is
                # parsed again, so the parse must give back exactly these parts (the commit security review)
                if inner_mod.split(source) != (session.source, session.volume.label, row["path"]):
                    raise ValueError("its path holds \"#/\" or \":/\", which an inner: source cannot name "
                                     "unambiguously: compare it by hand")
                # a source names a path, which several entries can share: only the one it opens is compared (the commit
                # security review of c9437ad3)
                if session.index.lookup_all(row["path"], case_insensitive=session.case_insensitive)[0]["id"] != row["id"]:
                    raise ValueError("another entry has the same path, and an inner: source opens that one: compare this one by "
                                     f"hand (record {row['ref']})")
                log(f"opening the image {cli._printable(row['path'])} on side {'A' if session is a else 'B'}")
                sides.append(cli.Session(argparse.Namespace(disk=source, volume="auto", rebuild=False)))
            if plan is not None:
                nested._plan = (plan, name)
            result = _ops.run_diff(*sides, nested, inner_log)
            found = list(result.rows)
        except (SystemExit, Exception) as exc:   # a damaged or locked image: said, the rest of the diff kept
            if plan is not None:
                plan.drop(name)            # its own place only, not that of another entry of its path
            message = exc.code if isinstance(exc, SystemExit) else f"{type(exc).__name__}: {exc}"
            # a side's source can be a URL with a SAS token, which an error can quote (the commit security review)
            inside[name] = {"error": cli._printable(cli.scrub(str(message)))[:300]}
            continue
        finally:
            for session in sides:
                session.close()
        # with the inner comparison's own side order, which images were acquired first and what the contents
        # suggest (the MCP server's round r1221: the inner disks' order left to infer, though the outer images
        # are ordered)
        order = result.summary.get("sides_order") or {}
        if compared is not None:
            compared.add(id(after))
        inside[name] = dict(result.summary.get("counts", {}), volume_a=sides[0].volume.label,
                                     volume_b=sides[1].volume.label,
                                     sides_order={k: order.get(k) for k in ("older", "images_older", "likely_older",
                                                                             "basis") if k in order} or None)
        for row in found:
            rows.append({**row, "path": f"{after['path']}#{row['path']}",
                         # an added file's `from` is where it was made in B (made and moved between them)
                         **({"from": f"{(after if row['change'] == 'added' else before)['path']}#{row['from']}"}
                            if row.get("from") else {}),
                         "detail": "inside the image" + (f"; {row['detail']}" if row.get("detail") else "")})
    if len(images) > MAX_INNER_DIFFS:
        inside["(more)"] = {"error": f"{len(images) - MAX_INNER_DIFFS} more changed images not looked inside: the "
                                     f"first {MAX_INNER_DIFFS} were"}
    return rows


def _estimate(plan, labels, opts, if_changed, inside: dict, unread, not_compared: int) -> Result:
    """--hash-estimate's result: the plan's table, and in words what it cannot know."""
    rows = plan.rows()

    def as_text(rows, _summary):
        def cell(row, key):
            if key == "where":
                return cli._printable(row[key])
            if key == "max_size":
                return "no limit" if row[key] is None else str(row[key])
            return "" if row[key] is None else str(row[key])
        # Lined up as columns, as the limit is chosen by looking down one. `where` last: a path can be long
        keys = [k for k in DIFF_ESTIMATE_COLUMNS[1:] if plan.remote or not k.startswith("fetch")] + ["where"]
        lines = [keys] + [[cell(row, key) for key in keys] for row in rows]
        widths = [max(len(line[i]) for line in lines) for i in range(len(keys))]
        for line in lines:
            yield "  ".join(text.rjust(width) for text, width in zip(line[:-1], widths)) + "  " + line[-1] + "\n"

    def as_json(rows, _summary):
        yield json.dumps(list(rows), indent=1) + "\n"

    whole = [row for row in rows if row["max_size"] == plan.cap and row["where"] == rows[-1]["where"]][-1]
    files, size = whole["files_a"] + whole["files_b"], whole["bytes_a"] + whole["bytes_b"]
    result = Result("diff", [(c, c) for c in DIFF_ESTIMATE_COLUMNS], rows, {"txt": as_text, "json": as_json},
                    {"estimate": True, "a": labels[0], "b": labels[1], "max_size": plan.cap, "files": files,
                     "bytes": size, "possible_files": whole["possible_files"],
                     "possible_bytes": whole["possible_bytes"], "fetch_bytes": whole["fetch_both"],
                     "fetch_unknown_files": whole["fetch_unknown_files"],
                     "fetch_unknown_bytes": whole["fetch_unknown_bytes"],
                     "fetch_pages_kept": not plan.not_kept if plan.remote else None})
    _table_csv(result)
    note = result.notes.append
    note(f"an estimate, no file's contents read: {'--hash-changed' if getattr(opts, 'hash_changed', False) else '--hash'} with "
         + ("no --hash-max-size" if plan.cap is None else f"--hash-max-size {plan.cap}")
         + f" would read {files} files, {size} bytes ({cli._size(size)}), both sides together"
         + (f", and at most {whole['possible_files']} more, {whole['possible_bytes']} bytes "
            f"({cli._size(whole['possible_bytes'])}), to match moved files by their contents"
            if whole["possible_files"] else "") + ". Each row is what a --hash-max-size of max_size would read")
    if not plan.remote:
        note("no remote source was found under these disks, so what would be fetched is not given")
    else:
        note(f"fetch is what would come from the remote source, in the reader's whole pages, less what the cache "
             f"holds already, possible files included; a page both sides need is in fetch_both once. With this limit "
             + ("it is not known" if whole["fetch_both"] is None else
                f"{whole['fetch_both']} bytes ({cli._size(whole['fetch_both'])})")
             + ". A file's own metadata and read-ahead can add to it"
             + (f"; NOT in it, as where they lie is not known (fetch_unknown): {whole['fetch_unknown_files']} files of "
                f"{whole['fetch_unknown_bytes']} bytes" if whole["fetch_unknown_files"] else ""))
        if plan.asks_again:
            note("a source here is not strongly versioned, so what is read is not kept: a page several files share is "
                 "fetched again for each, and the fetch can be more than this")
        elif plan.not_kept:
            note("the cache keeps no pages of a source here, or not all (its disk refused one, or the source is larger than "
                 "any cloud's disk): a page several files share is fetched again for each, and the fetch can be more than this")
        if plan.stopped:
            note("the estimate stopped looking for where files lie at its limit, so the rest are among those whose "
                 "fetch is not known")
    for image, said in inside.items():
        note(f"inside {cli._printable(image)}: " + (f"not estimated: {said['error']}" if "error" in said else
             f"volume {said['volume_a']} against {said['volume_b']}"))
    if inside:
        result.summary["inside_images"] = inside
    if if_changed:
        result.summary["images_if_changed"] = len(if_changed)
        note(f"{len(if_changed)} disk image(s) have the same size and times on both sides"
             + (": --into-images looks inside one only if its contents turn out to differ, and that is not in the "
                "estimate: " if getattr(opts, "into_images", False) else ", and are read whole: ") + if_changed.said(
                    show=cli._printable))
    if unread:
        result.summary["not_compared"] = not_compared
        note(f"warning: {len(unread)} director{'y' if len(unread) == 1 else 'ies'} could not be read, or not whole, "
             f"when an index was built: the {not_compared} entries under them are not compared, and not in the estimate")
    return result


def _inner_source(session, path: str, placeholder: str) -> str | None:
    """The inner: source naming a file of a session's volume, quoted for a shell: inner:DISK#VOLUME:PATH, or None
    when it cannot be written safely. DISK is the session's saved name; a disk given as a path or URL is not repeated
    (a URL can hold a SAS token: the commit security review of d7b392bc), the placeholder standing for it. A "#" in
    any part could split the selector elsewhere (the path comes from the evidence): no source is made then."""
    import shlex

    disk = getattr(session, "disk_name", None)
    try:
        saved = disk is not None and disk in cli._load_sources()
    except Exception:          # noqa: BLE001 - no sources file: no saved name
        saved = False
    disk = disk if saved else placeholder
    volume = getattr(getattr(session, "volume", None), "label", None) or "0"
    if "#" in disk or "#" in volume or "#" in path:
        return None
    return shlex.quote(f"inner:{disk}#{volume}:{path}")


INSIDE = "not hashed: an image; its largest file system is compared inside"      # --hash-changed with --into-images
NOT_INSIDE = "not hashed: an image that was not compared inside either, so its contents are not checked (--hash reads it)"
OVER_SIZE = "more than its size in the index"      # why a file has no digest, in a diff with expect_builds


class IndexChanged(Exception):
    """A diff was asked for of other builds of the indexes than those that are there now."""


def run_diff(a, b, opts, log=lambda message: None) -> Result:
    expected = getattr(opts, "expect_builds", None)
    keep_sizes = expected is not None or getattr(opts, "held_sizes", False)     # held_sizes: from _diff_into_images
    if expected is not None:
        # Before anything of the volumes is read, and held to the end: whoever asked had allowed what a diff of those
        # indexes would read, and one built again in between, just after it had looked, could make it read far more (the
        # Daybreak review of the cdexp MCP server, 2026-12-25)
        for side, session in (("a", a), ("b", b)):
            if session.index.hold() != expected[side]:
                raise IndexChanged(f"the index of side {side} is not the one this diff was asked for: the volume was indexed "
                                   f"again. No file was read; look at the volumes again before you repeat it")
    order = diff_order(a, b)
    swapped = False
    likely = getattr(opts, "older_first", False) == "likely"
    by_inference = likely and order["older"] is None and order.get("likely_older") == "B"
    if getattr(opts, "older_first", False) and (order["older"] == "B" or by_inference):
        # --older-first: the earlier side as A, so "added" is what appeared and "removed" what went. With "likely"
        # (--older-first-likely) the sides' own contents may decide it too, when nothing certain does (the MCP
        # server's round r1203: two inner disks, both images' acquisitions known, sides_order's older null)
        a, b, swapped = b, a, True
        opts = argparse.Namespace(**{**vars(opts), "root_a": getattr(opts, "root_b", None),
                                     "root_b": getattr(opts, "root_a", None),
                                     "label_a": getattr(opts, "label_b", None),
                                     "label_b": getattr(opts, "label_a", None)})
        order = {"older": None, "likely_older": "A", "basis": order["basis"]} if by_inference else \
            {"older": "A", "basis": order["basis"]}
    builds = {"a": a.index.build_id(), "b": b.index.build_id()}         # of the indexes that are read here
    case_insensitive = a.case_insensitive and b.case_insensitive
    into_images = bool(getattr(opts, "into_images", False))
    images: list = []               # changed disk images, (row in A, row in B)
    same_fs =a.volume.fs_type == b.volume.fs_type
    # Each Time Machine backup is in a folder named for its own time, so two backups are compared from inside
    # those folders (or from folders the caller names, e.g. a backup's /<time>.backup/Data against a live volume).
    roots = (_diff_root(a, getattr(opts, "root_a", None)), _diff_root(b, getattr(opts, "root_b", None)))
    # A folder against a whole volume is a copy kept on another volume (a backup against the Mac): its record
    # numbers are that volume's own, so only their paths are matched.
    same_place = same_fs and (roots[0] == "/") == (roots[1] == "/")
    compare_refs = same_place and a.volume.fs_type not in LISTING_REFS
    # What Time Machine changes in every copy it makes, which with a backup on either side would mark every file:
    # an ACL so backups cannot be changed by hand, xattrs of its own, and times through a lossier conversion (up
    # to 1280 ns off, seen on macOS 27).
    in_backup = any(TM_BACKUP_FOLDER.match("/" + root.split("/")[1]) for root in roots if root != "/")
    ignored = TM_XATTRS if in_backup else set()
    slack = TM_TIME_SLACK if in_backup else 0
    with_deleted = bool(getattr(opts, "deleted", False))
    # --hash-estimate: every step of a hashed diff but the reading, each file it would hash told to the plan instead.
    # An image inside gets its own place in the plan of the diff it is in (_diff_into_images)
    plan = place = None
    if getattr(opts, "hash_estimate", False):
        from .. import hashplan

        plan, where = getattr(opts, "_plan", None) or (hashplan.Plan(getattr(opts, "hash_max_size", None)), "(volumes)")
        nested_plan = getattr(opts, "_plan", None) is not None
        place = plan.place(where)
    if_changed = Capped(MAX_ESTIMATE_NAMED)     # images only their contents can tell apart, named by --hash-estimate
    # --hash-changed: only the pairs whose entries differ already are read (the MCP server's round r1229: where --hash reads
    # too much, a "modified" file inside an image rested on its size and time)
    only_changed = bool(getattr(opts, "hash_changed", False))
    if only_changed and getattr(opts, "hash", False):
        raise SystemExit("--hash reads what --hash-changed does, and more: give one of them")
    hashing = bool(getattr(opts, "hash", False)) or only_changed or plan is not None
    # --hash-max-size: files larger than this are not read for --hash (the MCP server's round r1205, item 1: a hashed
    # diff of two large images spent its time on a few big files); each says so in its hash column
    hash_cap = getattr(opts, "hash_max_size", None)
    over_cap = f"not hashed: larger than {hash_cap} bytes (--hash-max-size)"

    def too_big(row) -> bool:
        # an estimate gives every limit's reads, so it leaves out none
        return hash_cap is not None and plan is None and (row["size"] or 0) > hash_cap
    # --under and --exclude, on paths as compared (relative to the roots), as find's filters are.
    keep_inside = cli.find_filter(getattr(opts, "under", None), None, getattr(opts, "exclude", None) or (),
                                  case_insensitive)
    # --under naming a file compares that file: find's filter keeps only what is inside a folder, so a file named
    # gave 0 rows and no word (the MCP server's round r1217). The named entry itself kept too (--exclude still
    # applied to it)
    under = getattr(opts, "under", None)
    named = "/" + under.strip("/") if under and under.strip("/") else None
    leave = cli.find_filter(None, None, getattr(opts, "exclude", None) or (), case_insensitive)

    def keep(row) -> bool:
        if named is not None and key_of(row["path"]) == key_of(named):
            return leave(row)
        return keep_inside(row)
    labels = (getattr(opts, "label_a", None) or f"A (volume {getattr(a.volume, 'label', '?')})",
              getattr(opts, "label_b", None) or f"B (volume {getattr(b.volume, 'label', '?')})")

    def same_time(x, y) -> bool:
        return x == y or (x is not None and y is not None and abs(x - y) <= slack)

    def from_to(x, y) -> str:
        times = cli._time(x), cli._time(y)
        return " -> ".join(times if times[0] != times[1] else (cli._time_full(x), cli._time_full(y)))    # (within one second)

    def streams(row) -> dict:
        found = json.loads(row["streams"] or "{}")
        return {name: size for name, size in found.items() if name not in ignored}

    def relative(path: str, root: str) -> str:
        return path if root == "/" else path[len(root):] or "/"

    def entries(session, root):
        # Several live entries can share a path (a second record planted under a name already in use, or a
        # case-only twin in a case-sensitive NTFS directory): keep them all, never just the last one.
        rows = {}
        query, params = "SELECT * FROM entries" + ("" if with_deleted else " WHERE deleted = 0"), ()
        if root != "/":
            query += (" WHERE" if with_deleted else " AND") + " (path = ? OR substr(path, 1, ?) = ?)"
            params = (root, len(root) + 1, root + "/")
        for row in session.index.db.execute(query, params):
            path = relative(row["path"], root)
            if path != "/" and not keep({"path": path, "kind": row["kind"]}):
                continue
            rows.setdefault(path.lower() if case_insensitive else path, []).append(row)
        return rows

    def key_of(path: str) -> str:
        return path.lower() if case_insensitive else path

    def same_clusters(session, old_row, new_row) -> bool:
        """exFAT: a deleted entry and a live one that name one first cluster and size (a move leaves the old entry
        naming the clusters the new one holds). False where either cannot be told."""
        if session.volume.fs_type != "exfat" or old_row["size"] != new_row["size"]:
            return False
        try:
            old_cluster = (cli._ntfs_extra(old_row).get("exfat_deleted") or {}).get("cluster")
            new_cluster = session.volume.fs.entry_at(int(new_row["ref"])).first_cluster
        except Exception:
            return False
        return isinstance(old_cluster, int) and old_cluster >= 2 and old_cluster == new_cluster

    def born_alike(x, y) -> bool | None:
        """Whether two entries of one record number were created at the same moment: a move or rename keeps a
        record's created time, a record used again for another file or folder has that one's (the cdexp MCP server's
        round r1109: a Recycle Bin folder in a shadow copy and Eraser's Logs folder, made after it in the same MFT
        record, were called one directory moved). None when either side has none."""
        if x["btime"] is None or y["btime"] is None:
            return None
        return x["btime"] == y["btime"]

    def same_path(x, y):
        return shift(key_of(relative(x["path"], roots[0]))) == key_of(relative(y["path"], roots[1]))

    def pair(befores, afters):
        """(before, after) pairs for one path; an entry left without a partner was removed or added. Live entries
        pair with live ones first, and deleted with deleted (with --deleted), each by record number first."""
        if len(befores) == 1 and len(afters) == 1:
            return [(befores[0], afters[0])]
        befores, afters, pairs = list(befores), list(afters), []

        def alike(x, y):
            return x["deleted"] == y["deleted"]
        tests = ([lambda x, y: same_path(x, y) and alike(x, y) and x["ref"] == y["ref"]] if compare_refs else []) + \
            [lambda x, y: same_path(x, y) and alike(x, y)] + \
            ([lambda x, y: same_path(x, y) and x["ref"] == y["ref"]] if compare_refs else []) + [same_path]
        for same in tests:
            for before in list(befores):
                after = next((y for y in afters if same(before, y)), None)
                if after is not None:
                    pairs.append((before, after))
                    befores.remove(before)
                    afters.remove(after)
        return pairs + [(before, None) for before in befores] + [(None, after) for after in afters]

    progress = {"done": 0, "total": 0, "hashed": 0, "said": 0.0}

    def tell(force: bool = False) -> None:
        """A progress line at most every 2 s: paths compared of the total, and bytes hashed. It is the GUI job's
        progress and where its cancel takes effect (the MCP server's round r1110b, item 1: a hashed diff of two 8 GB
        images said nothing for 23 minutes, and its cancel did not stop it)."""
        now = time.monotonic()
        if force or now - progress["said"] >= 2:
            progress["said"] = now
            log(f"read {progress['done']} of {progress['total']} paths compared"
                + (f", {progress['hashed']} bytes hashed" if hashing and plan is None else ""))

    digests: dict[int, str | None] = {}     # by id() of a row a move may be matched by: each is read once

    def moved_digest(session, row) -> str | None:
        """digest, kept: several files that left a path can be held against the same ones that appeared, and each of
        those was read again for every one of them (from the source, for one not strongly versioned)."""
        if id(row) not in digests:
            digests[id(row)] = digest(session, row)
        return digests[id(row)]

    from .. import files

    unread_rows: set = set()    # id() of each row whose contents the disk's source did not give
    cut_rows: set = set()       # id() of each row whose contents end where its archive is cut short (digest)
    over_rows: set = set()      # id() of each row whose contents go on past the size that its index has (expect_builds)
    never_read: dict = {}       # id() of each row partly on sectors its image's acquisition could not read -> how much
    archives = "archive" in (a.volume.fs_type, b.volume.fs_type)

    def digest(session, row) -> str | None:
        """SHA-256 of a file's contents (--hash), or None when they cannot be read, or not all of them are there.

        With expect_builds, whoever asked had allowed what the sizes in those indexes come to (inside an image, those of
        the index made of it). That is of contents: what an archive's member needs of its stored bytes has no such limit
        (docs/reference/gui-api.md, expect_builds). An entry's size and what
        opens as its contents can differ (an MFT record whose attribute list could not be read when the index was built, a
        crafted one), so no more than one byte past that size is read, and such a file has no digest."""
        found, held, got = bulkhash.sha256(), row["size"] or 0, 0
        limit = {"length": held + 1} if keep_sizes else {}
        try:
            look = neverread.Look(session.volume, session.disk, row)
            for data in look.over(files.stream(session.volume, session.disk, row, **limit)) if look.gap is None else ():
                got += len(data)
                if limit and got > held:
                    over_rows.add(id(row))
                    return None
                found.update(data)
                progress["hashed"] += len(data)
                tell()          # inside a large file too: a cancel need not wait for its end
        except files.CutShort:
            cut_rows.add(id(row))
            return None
        except Exception as exc:        # a cancel (jobs.Cancelled, a BaseException) goes through
            if unanswered(exc) is not None:
                unread_rows.add(id(row))
            return None
        if look.gap is not None:
            never_read[id(row)] = look.gap
            return None
        return found.hexdigest()

    def not_read(before, first, after, second) -> str:
        """Why two files' contents were not compared: `first` and `second` are their digests, None for what could
        not be read, or is cut short: what there is of a file is never compared as if it were the whole. The bytes an
        image has for sectors its acquisition could not read are nobody's: two files that have them, alike or not, are
        not known to be the same or to differ."""
        lost = [(side, never_read[id(row)]) for side, row in (("A", before), ("B", after)) if id(row) in never_read]
        why = [None if mine is not None else "cut short" if id(row) in cut_rows else NOT_READ if id(row) in unread_rows
               else OVER_SIZE if id(row) in over_rows
               else "unreadable"
               for row, mine in ((before, first), (after, second))]
        if lost:
            return "cannot be told: " + " and ".join(
                f"{'up to ' if gap.watched else ''}{gap.bytes} bytes on side {side}" for side, gap in lost) + \
                " lie on sectors the acquisition could not read" + "".join(
                    f"; {said} on side {side}" for side, said, row in (("A", why[0], before), ("B", why[1], after))
                    if said and id(row) not in never_read)
        if why[0] == why[1]:
            return f"{why[0]} on both sides"
        return "; ".join(f"{said} on side {side}" for said, side in zip(why, "AB") if said)

    def cut_apart(before, after) -> str | None:
        """What the index alone says of a pair of files whose archives are cut short inside them, not alike. A tar's
        cut member has the size and time the tar records for the whole, so nothing else would tell it from that."""
        if not archives or before["kind"] != "file" or after["kind"] != "file":
            return None
        cut = files.cut_short(before), files.cut_short(after)
        if cut[0] == cut[1]:
            return None
        return "cut short on " + ("both sides, not at the same place" if all(cut) else "side A" if cut[0] else "side B")

    old, new = entries(a, roots[0]), entries(b, roots[1])
    # A directory either index could not read (a remote read that kept failing, damage) holds entries one side does
    # not list: they would show as removed or added. They are left out, counted, and named in a note.
    unread = {}
    for side, session, root in (("A", a, roots[0]), ("B", b, roots[1])):
        for path in session.index.unreadable():
            if path == root or path.startswith(root.rstrip("/") + "/") or root == "/":
                unread.setdefault(key_of(relative(path, root)), []).append(side)
            elif root.startswith(path.rstrip("/") + "/"):
                unread.setdefault("/", []).append(side)       # the root compared is under it: nothing below is known

    def under_unread(key: str) -> bool:
        return any(key != gap and (gap == "/" or key.startswith(gap + "/")) for gap in unread)

    def nothing_under() -> list[str]:
        """--under naming nothing said, not a silent 0 rows (the MCP server's round r1217)."""
        if named is None or any(key_of(p) == key_of(named) or key_of(p).startswith(key_of(named) + "/")
                                for side in (old, new) for p in side):
            return []
        return [f"--under {cli._printable(named)}: nothing at or inside that path on either side (relative to each "
                f"side's root)" + ("" if with_deleted else "; deleted entries were not compared (--deleted compares "
                                                           "them)")]

    not_compared = 0
    if unread:
        for side in (old, new):
            for key in [k for k in side if under_unread(k)]:
                not_compared += len(side.pop(key))
    stable = compare_refs and a.volume.fs_type in STABLE_REFS
    shift = lambda key: key   # noqa: E731 (an old path's key at its place in B, once directory moves are known)
    # A directory moved on a volume whose record numbers survive a move (NTFS, ext, APFS, ...): matched by its
    # record, then its whole subtree compared at the new place, so a move is one line, not one per file.
    moved_dirs: dict[str, str] = {}
    moved_from: dict[str, str] = {}   # each moved directory's path in A as stored (keys are lowercase where case is not
    moved_how: dict[str, str] = {}
    reused: list[tuple[str, str]] = []    # (path in A, path in B) of records another file or folder took up
    if stable:                        # told apart, and must not be shown)
        new_dirs = {row["ref"]: (key, row) for key, rows in new.items() for row in rows
                    if row["kind"] == "dir" and not row["deleted"] and row["ref"] is not None}
        for key, rows in sorted(old.items()):
            for row in rows:
                target, there = new_dirs.get(row["ref"], (None, None)) if row["kind"] == "dir" and not row["deleted"] \
                    else (None, None)
                if target is not None and target != key and key not in new and \
                        not any(key.startswith(moved + "/") for moved in moved_dirs):
                    born = born_alike(row, there)
                    if born is False:     # the record number freed and used again by another folder: not a move
                        reused.append((row["path"], there["path"]))
                        continue
                    moved_dirs[key] = target
                    moved_from[key] = row["path"]
                    moved_how[key] = "directory, same record" + (
                        " and created time" if born else " (no created time on both sides to check it by)")
    if moved_dirs:
        def moved_key(key):
            for source, target in moved_dirs.items():
                if key == source or key.startswith(source + "/"):
                    return target + key[len(source):]
            return key
        shifted: dict = {}
        for key, rows in old.items():
            shifted.setdefault(moved_key(key), []).extend(rows)
        old, shift = shifted, moved_key

    changes = []
    offsets: Counter = Counter()    # B's modified time less A's, in whole minutes, for each matching file that differs
    in_a: dict = {}                 # id() of a B row deleted in B -> the live row A had at that path
    accessed_only, list_atime = [0], bool(getattr(opts, "atime", False))
    accessed_files: list = []
    added_then_moved = [0]
    hashed: dict[int, str] = {}   # --hash: what became of each compared file pair, by id() of its B row
    every = sorted(set(old) | set(new))
    progress["total"] = len(every)
    tell(True)
    for key in every:
        progress["done"] += 1
        tell()
        shared = max(len(old.get(key, ())), len(new.get(key, ())))
        note = f"{shared} entries share this path" if shared > 1 else None
        for before, after in pair(old.get(key, []), new.get(key, [])):
            if before is not None and after is not None and before["deleted"] and after["deleted"]:
                continue           # deleted on both sides: no change between them
            if before is None:
                if after["deleted"]:
                    changes.append(("deleted", after, "; ".join(filter(None, ["not in A: made and deleted between "
                                                                              "them", note]))))
                else:
                    changes.append(("added", after, note))
            elif after is None:
                if not before["deleted"]:
                    changes.append(("removed", before, note))
            elif not before["deleted"] and after["deleted"]:
                changes.append(("deleted", after, "; ".join(filter(None, ["live in A, deleted in B", note]))))
                in_a[id(after)] = before            # its live copy in A, for --hash on a move
            elif before["deleted"] and not after["deleted"]:
                changes.append(("added", after, "; ".join(filter(None, ["a deleted entry of this path in A", note]))))
            elif before["kind"] != "dir" or after["kind"] != "dir":
                what, told = [], False
                if before["kind"] != after["kind"]:
                    what.append(f"kind {before['kind']} -> {after['kind']}")
                if before["size"] != after["size"]:
                    what.append(f"size {before['size']} -> {after['size']}")
                if not same_time(before["mtime"], after["mtime"]):
                    what.append(f"modified {from_to(before['mtime'], after['mtime'])}")
                    if before["mtime"] is not None and after["mtime"] is not None:
                        offsets[round((after["mtime"] - before["mtime"]) / 60e9)] += 1
                if before["ref"] != after["ref"] and compare_refs:
                    what.append(f"record {before['ref']} -> {after['ref']}")
                elif same_place and not compare_refs and None not in (before["btime"], after["btime"]) \
                        and not same_time(before["btime"], after["btime"]):     # another file at that path
                    what.append(f"created {from_to(before['btime'], after['btime'])}")
                if streams(before) != streams(after):
                    what.append("streams changed")
                to_hash = hashing and before["kind"] == after["kind"] == "file" and (bool(what) or not only_changed)
                if to_hash and before["size"] != after["size"]:
                    hashed[id(after)] = "not hashed: sizes differ"
                elif to_hash and only_changed and into_images and after["name"].lower().endswith(INNER_IMAGES):
                    hashed[id(after)] = INSIDE
                elif to_hash and too_big(after):
                    hashed[id(after)] = over_cap
                elif to_hash and plan is not None:
                    place.add(a, before, 0, after["size"])
                    place.add(b, after, 1, after["size"])
                    if not what and after["name"].lower().endswith(INNER_IMAGES):
                        if_changed.add(after["path"])
                elif to_hash:
                    # The same size and times can hide new contents (a forged timestamp): compare them.
                    first, second = digest(a, before), digest(b, after)
                    if first is None or second is None:
                        hashed[id(after)] = said = not_read(before, first, after, second)
                        if said.startswith("cannot be told"):
                            told = not what         # all else is the same: neither "modified" nor left out
                            what.append(f"whether the contents are the same {said}")
                        else:
                            what.append(f"contents not compared: {said}" if any(
                                why in said for why in ("cut short", NOT_READ, OVER_SIZE)) else
                                        f"contents not readable{said.removeprefix('unreadable')}")
                    elif first != second:
                        what.append("contents differ (SHA-256)")
                        hashed[id(after)] = "differs"
                    else:
                        hashed[id(after)] = "same"
                cut = cut_apart(before, after)
                if cut and "cut short" not in hashed.get(id(after), ""):
                    what.append(cut)
                if not what and before["atime"] is not None and after["atime"] is not None \
                        and not same_time(before["atime"], after["atime"]):
                    # its accessed time alone (the MCP server's round r1220: $I8FAFWF.doc read 07-03 -> 07-05,
                    # found only by comparing find by hand): counted always, listed with --atime, as reading a
                    # file sets it and they are many. After the hashes: a file whose contents differ changed more than that
                    accessed_only[0] += 1
                    if len(accessed_files) < MAX_ACCESSED_NAMED:        # the first by path, named (round r1224)
                        accessed_files.append({"path": after["path"], "accessed_a": cli._time_full(before["atime"]),
                                               "accessed": cli._time_full(after["atime"])})
                    if list_atime:
                        what.append(f"accessed only: {cli._time(before['atime'])} -> {cli._time(after['atime'])}")
                if what and after["kind"] == "file" and after["name"].lower().endswith(INNER_IMAGES):
                    images.append((before, after))
                    if not into_images:
                        # ready to use, not a pattern to fill in (the MCP server's round r1218: "inner:DISK_A#..."
                        # left the agent to open, index and diff both images by hand, five calls)
                        first, second = _inner_source(a, before["path"], "DISK_A"), \
                            _inner_source(b, after["path"], "DISK_B")
                        what.append("a disk image: diff what is inside it in the same call with --into-images (API "
                                    "into_images: true)" + (f", or on its own: cdexp diff {first} {second}"
                                                            if first and second else ""))
                    else:
                        what.append("a disk image: its contents are compared below, as IMAGE#PATH")
                if what:
                    changes.append(("undetermined" if told else "modified", after,
                                    "; ".join(what + ([note] if note else []))))
                    in_a[id(after)] = before        # its row in A, for modified_a

    # Files that left one path and appeared at another: the same record (where record numbers survive), or the same
    # creation time and size, or with --hash the same contents. Only a one-to-one match counts.
    # A file that left one path: removed, or (with --deleted) left there as a deleted entry, as copying it elsewhere
    # and deleting it does, or as moving it does on FAT and exFAT. A deleted entry A does not have is a file made
    # and moved between them (usb-0716's PDFs: made in the root after A, then moved into a folder).
    removed = [c for c in changes if c[1]["kind"] == "file" and (c[0] == "removed" or (
        c[0] == "deleted" and c[2].startswith(("live in A", "not in A"))))]
    added = [c for c in changes if c[0] == "added" and c[1]["kind"] == "file" and not c[2]]
    # by size, in their order: each removed file looked only at those of its size (the whole added list was scanned for
    # each removed file, O(removed x added): a diff of many changes all but hung; the engineering review's D-602)
    added_by_size: dict = {}
    for c in added:
        added_by_size.setdefault(c[1]["size"], []).append(c)
    moves = []
    used = set()
    settled = set()         # --hash-estimate: the changes whose reads are certain, by id()
    by_contents = set()     # --hash-estimate: the sizes at which a file's contents would decide what matches it
    # by record first, for every file that left its path: a deleted file made in the same tick as a renamed one took
    # that one's new name by "same created time and size" (0 against 0@replayed of an ext4 volume; ext4's clock ticks
    # every few milliseconds)
    by_record: dict = {}            # id() of a removed change -> the added ones with its record
    alike: Counter = Counter()      # (size, created) of the removed files their record did not settle
    for gone in removed:
        row = gone[1]
        same = [c for c in added_by_size.get(row["size"], ()) if id(c) not in used and c[1]["ref"] == row["ref"]] \
            if stable and row["ref"] is not None else []
        by_record[id(gone)] = found = [c for c in same if born_alike(row, c[1]) is not False]
        reused.extend((row["path"], c[1]["path"]) for c in same if born_alike(row, c[1]) is False)
        if len(found) == 1:
            used.add(id(found[0]))
        elif not found:
            alike[row["size"], row["btime"]] += 1
    for gone in removed:
        row = gone[1]
        candidates = [c for c in added_by_size.get(row["size"], ()) if id(c) not in used]
        found = by_record[id(gone)]
        how = "same record" + (" and created time" if found and born_alike(row, found[0][1]) else
                               " (no created time on both sides to check it by)" if found else "")
        if not found and row["btime"] is not None and alike[row["size"], row["btime"]] == 1:
            found, how = [c for c in candidates if c[1]["btime"] == row["btime"]], "same created time and size"
        if not found and hashing and not only_changed and candidates and len(candidates) <= 16 and not too_big(row):
            if plan is not None:
                by_contents.add(row["size"])
                continue
            mine = moved_digest(b if gone[0] == "deleted" else a, row)   # a deleted row is B's
            found = [c for c in candidates if mine is not None and moved_digest(b, c[1]) == mine]
            how = "same contents (SHA-256) and size"
        if len(found) == 1:
            if plan is not None and row["size"] not in by_contents:
                # What a run reads of a file matched by its record or created time: its copy in A and the moved one,
                # or, where A never had it, the moved one and its old deleted entry
                in_first = gone[1] if gone[0] == "removed" else in_a.get(id(gone[1]))
                place.add(a if in_first is not None else b, in_first if in_first is not None else gone[1],
                          0 if in_first is not None else 1, row["size"])
                place.add(b, found[0][1], 1, row["size"])
                settled.update((id(gone), id(found[0])))
            used.add(id(found[0]))
            moves.append((gone, found[0], how))
            if how.startswith("same contents"):
                hashed[id(found[0][1])] = "same"
    if plan is not None:
        # Once contents decide a match at some size, what they turn out to be decides the rest of the matches at that
        # size too: a run reads some of these files, each at most once
        for change in removed + added:
            row = change[1]
            if row["size"] in by_contents and id(change) not in settled:
                place.add(a if change[0] == "removed" else b, row, 0 if change[0] == "removed" else 1, row["size"], True)
                if change[0] == "deleted" and id(row) in in_a:
                    place.add(a, in_a[id(row)], 0, row["size"], True)
        place.finish()
        inside = {}
        if into_images and images:
            _diff_into_images(a, b, images, opts, inside, log, plan)
        if nested_plan:
            return Result("diff", [], [], {})
        result = _estimate(plan, labels, opts, if_changed, inside, unread, not_compared)
        result.notes.extend(nothing_under())
        result.summary["index_builds"] = builds
        return result
    moved_ids, moved_rows = set(), []
    for gone, arrived, how in moves:
        if hashing and id(arrived[1]) not in hashed:
            # Matched by record or by created time and size: its contents compared too, as a modified file's are
            # (a file moved and then changed keeps its record and size)
            # Side A's copy: the removed row itself, or, for a file deleted in B, the live row A had (B's deleted
            # entry is often unreadable). A file made after A and moved before B has no copy on side A at all.
            source = gone[1] if gone[0] == "removed" else in_a.get(id(gone[1]))
            first = moved_digest(a, source) if source is not None and not too_big(arrived[1]) else None
            second = moved_digest(b, arrived[1]) if not too_big(arrived[1]) else None
            if too_big(arrived[1]):
                hashed[id(arrived[1])] = over_cap
            elif source is None and gone[0] == "deleted":
                # Made after A and moved before B: no copy on side A, but B keeps the old (deleted) entry where it
                # was, often still readable (the MCP server's round r1218: two moved PDFs said only "not on side A",
                # so "the same before and after the move" had to be shown another way). Its clusters may have been
                # reused since, so a difference says that, not that the file changed
                old_entry = moved_digest(b, gone[1])
                if id(gone[1]) in never_read or id(arrived[1]) in never_read:
                    hashed[id(arrived[1])] = ("not on side A: made after A; whether it is the same as its old deleted "
                                              "entry in B cannot be told: partly on sectors the acquisition could not "
                                              "read")
                elif old_entry is None and same_clusters(b, gone[1], arrived[1]):
                    # its clusters are in use again, held by the moved file: the two entries name one first cluster
                    # and size, as a move leaves them (the MCP server's round r1221: "unreadable", though the old
                    # entry's clusters were the new file's). Said as what the entries name: directory entries are
                    # the evidence's own and can be edited, and the contents are not compared (the commit security
                    # review of dac3c3cc)
                    hashed[id(arrived[1])] = ("not on side A: made after A; its old deleted entry in B names the same "
                                              "first cluster and size as the moved file, as a move leaves it (from the "
                                              "directory entries; contents not compared)")
                elif old_entry is None:
                    hashed[id(arrived[1])] = "not on side A: made after A; its old deleted entry in B unreadable"
                elif second is None:
                    hashed[id(arrived[1])] = "not on side A: made after A; unreadable on side B"
                elif old_entry == second:
                    hashed[id(arrived[1])] = "not on side A: made after A; the same as its old deleted entry in B"
                else:
                    hashed[id(arrived[1])] = ("not on side A: made after A; differs from its old deleted entry in B, "
                                              "whose clusters may have been used again since")
            elif source is None:
                hashed[id(arrived[1])] = "not on side A: made after A"
            elif first is None or second is None:
                hashed[id(arrived[1])] = not_read(source, first, arrived[1], second)
            else:
                hashed[id(arrived[1])] = "same" if first == second else "differs"
                if first != second:
                    how += "; contents differ (SHA-256)"
        cut = cut_apart(in_a.get(id(gone[1]), gone[1]), arrived[1])
        how += f"; {cut}" if cut else ""
        moved_ids.update((id(gone), id(arrived)))         # taken out once, below (each remove() was O(n))
        if gone[0] == "deleted":
            how += "; the old one is a deleted entry in B" + (
                ", not in A: made and moved between them" if gone[2].startswith("not in A") else "")
        if b.volume.fs_type in ("fat", "exfat"):
            # a move there writes a new entry carrying the file's own times; nothing keeps when (the cdexp MCP
            # server's round 14: an agent read the move's time from the file's modified time)
            how += (f"; when it moved is not recorded: {'exFAT' if b.volume.fs_type == 'exfat' else 'FAT'} keeps no "
                    f"change time, and the moved entry carries the file's own times")
        if gone[0] == "deleted" and gone[2].startswith("not in A"):
            # not in A at all: added, and moved before B (the MCP server's rounds r1220 and r1221: counted as
            # "moved", which reads as a file A had). An added row that keeps where it was made, in `from`
            moved_rows.append(("added", arrived[1], "made and moved between them: " + how, gone[1]["path"]))
            added_then_moved[0] += 1
        else:
            moved_rows.append(("moved", arrived[1], how, gone[1]["path"]))
            in_a.setdefault(id(arrived[1]), in_a.get(id(gone[1]), gone[1]))   # A's row (a deleted one's live copy)
    if moved_ids:
        changes[:] = [c for c in changes if id(c) not in moved_ids] + moved_rows
    for source, target in sorted(moved_dirs.items()):
        row = next(r for r in new[target] if r["kind"] == "dir")
        changes.append(("moved", row, moved_how[source], moved_from[source]))
    changes.sort(key=lambda c: (c[1]["path"].lower() if case_insensitive else c[1]["path"], c[0]))

    if opts.only:
        changes = [change for change in changes if change[0] in opts.only]
    as_images: list = []        # (id() of B's row, its row here) of the images that --hash-changed left to be compared inside
    rows, noise_mode = [], getattr(opts, "noise", None) or "include"
    noise_counts: Counter = Counter()
    category_counts: Counter = Counter()
    for change in changes:
        kind, row, detail = change[:3]
        found = {"change": kind, "path": row["path"], "kind": row["kind"], "size": row["size"], "detail": detail}
        # the row's own times (B's; A's for a removed one) and, where A had it, A's modified time: an added file
        # dated without an ls of its own (the MCP server's rounds r1220 and r1221: docs.zip's added files undated,
        # and mtime_a and mtime_b asked for). FAT's are its writer's local clock, with no zone
        earlier = in_a.get(id(row))
        found.update(created=_ns_text(row["btime"]), modified=_ns_text(row["mtime"]),
                     modified_a=_ns_text(earlier["mtime"]) if earlier is not None else None)
        if len(change) > 3:          # a move's source; an added file's, where it was made and moved from
            found["from"] = change[3]
        found["noise"] = bool(DIFF_NOISE.search(relative(row["path"], roots[1] if kind != "removed" else roots[0]))
                              or (len(change) > 3 and DIFF_NOISE.search(change[3] or "")))
        found["category"] = _diff_category(relative(row["path"], roots[1] if kind != "removed" else roots[0]))
        if found["category"]:
            category_counts[found["category"]] += 1
        if found["noise"]:
            noise_counts[kind] += 1
        if (noise_mode == "exclude" and found["noise"]) or (noise_mode == "only" and not found["noise"]):
            continue
        if hashing:    # what --hash did with this row: compared files only; null for the rest
            found["hash"] = hashed.get(id(row))
            if found["hash"] == INSIDE:
                as_images.append((id(row), found))
        rows.append(found)
    inside: dict = {}
    if into_images and images:
        compared: set = set()
        rows += _diff_into_images(a, b, images, opts, inside, log, compared=compared)
        for number, row in as_images:       # not read as a file: said as it turned out, by the entry and not by its path,
            if number not in compared:      # which two can share (the commit security reviews of c8d81e8a and ba2a9320)
                row["hash"] = NOT_INSIDE
    counts = {c: sum(1 for x in rows if x["change"] == c) for c in DIFF_CHANGES}
    by_folder = _diff_by_folder(rows, roots, case_insensitive, getattr(opts, "folder_depth", None) or DIFF_FOLDER_DEPTH)
    marks = {"added": "+", "removed": "-", "modified": "M", "moved": "R", "deleted": "D", "undetermined": "?"}

    def as_text(rows, _summary):
        for row in rows:
            source = f"{cli._printable(row['from'])} -> " if row.get("from") else ""
            yield f"{marks[row['change']]} {source}{cli._printable(row['path'])}" + (
                f"   ({row['detail']})" if row["detail"] else "") + (
                f"   [hash: {row['hash']}]" if row.get("hash") else "") + ("   [noise]" if row.get("noise") else "") + "\n"

    def as_json(rows, _summary):
        yield json.dumps(list(rows), indent=1) + "\n"

    result = Result("diff", [("change", "change"), ("path", "path"), ("kind", "kind"), ("size", "size"),
                             ("created", "created"), ("modified", "modified"), ("modified_a", "modified_a"),
                             ("detail", "detail"), ("from", "from")] + ([("hash", "hash")] if hashing else [])
                    + [("noise", "noise"), ("category", "category")], rows, {"txt": as_text, "json": as_json},
                    {"counts": counts, "a": labels[0], "b": labels[1], "accessed_only": accessed_only[0],
                     "accessed_only_files": accessed_files,
                     "added_then_moved": added_then_moved[0],
                     "noise": {c: noise_counts.get(c, 0) for c in DIFF_CHANGES}, "by_folder": by_folder["folders"],
                     "categories": dict(category_counts.most_common())})
    _table_csv(result)
    if accessed_only[0] and not list_atime:
        said = "; ".join(f"{cli._printable(f['path'])} ({f['accessed_a']} -> {f['accessed']})"
                          for f in accessed_files[:MAX_ACCESSED_SAID])
        more = accessed_only[0] - MAX_ACCESSED_SAID
        result.notes.append(f"{accessed_only[0]} file(s) changed only their accessed time (summary accessed_only): not "
                            f"listed, as reading a file sets it; --atime (API atime: true) lists them as modified. "
                            f"{said}" + (f"; and {more} more (the first {MAX_ACCESSED_NAMED} by path are in "
                                          f"summary.accessed_only_files)" if more > 0 else ""))
    if category_counts:
        result.notes.append("category names what kind of file a row is, to filter by: " + ", ".join(
            f"{n} {name}" for name, n in category_counts.most_common()) + " (summary.categories). A category is not "
            "noise: cookies name the sites visited and stay in every view, while caches and the certificate cache are "
            "also marked noise; Windows upkeep is what Windows writes as it runs, told by the files' names and places")
    if inside:
        result.summary["inside_images"] = inside
        for image, said in inside.items():
            result.notes.append(f"inside {cli._printable(image)}: " + (said["error"] if "error" in said else
                                f"volume {said['volume_a']} against {said['volume_b']}, " + ", ".join(
                                    f"{said.get(c, 0)} {c}" for c in DIFF_CHANGES if said.get(c)) or "no changes")
                                + (" (its rows' paths are IMAGE#PATH)" if "error" not in said else ""))
    if by_folder["folders"]:
        top = by_folder["folders"][:10]
        result.notes.append(
            f"by folder ({by_folder['depth']} levels below the root compared; summary.by_folder lists the "
            f"{len(by_folder['folders'])} with the most changes of {by_folder['count']}): "
            + "; ".join(f"{cli._printable(f['folder'])} {f['total']}"
                        + " (" + ", ".join(f"{f[c]} {c}" for c in DIFF_CHANGES if f[c])
                        + (f", {f['noise']} noise" if f["noise"] else "") + ")" for f in top))
    if sum(noise_counts.values()):
        result.notes.append(
            f"noise (what the system changes on its own: Spotlight, fseventsd, ._ and .DS_Store files, the search "
            f"index's data, browser caches, paging files), of the changes found: "
            + ", ".join(f"{noise_counts[c]} of {sum(1 for ch in changes if ch[0] == c)} {c}" for c in DIFF_CHANGES
                        if noise_counts.get(c)) + ("; left out (--noise exclude)" if noise_mode == "exclude" else
                                                   "; only these listed (--noise only)" if noise_mode == "only" else
                                                   "; marked noise, --noise exclude leaves them out"))
    if offsets:
        # The cdexp MCP server's round 30: FAT keeps local time and UDF UTC, so a copy of the same files on each
        # differs by the time zone in every modified time, which reads as every file changed
        minutes, n = offsets.most_common(1)[0]
        if minutes and n >= DIFF_OFFSET_FILES and n >= 0.8 * sum(offsets.values()):
            sign, whole = "+" if minutes > 0 else "-", abs(minutes)
            result.summary["time_offset_minutes"] = minutes
            result.notes.append(f"{n} of the {sum(offsets.values())} matching files whose modified times differ are "
                                f"B = A {sign}{whole // 60}:{whole % 60:02} (to the minute): one offset for them all "
                                f"is a time zone or clock between the sides (FAT keeps local time; NTFS and HFS+ keep "
                                f"UTC), not that many edits; compare sizes or use --hash")
    added_files = sum(1 for c in changes if c[0] == "added" and c[1]["kind"] == "file")
    if not with_deleted and added_files and b.volume.fs_type in ("fat", "exfat"):
        # On FAT and exFAT a move leaves the file's old entry deleted, and without --deleted no deleted entry is read,
        # so a moved file reads as added (the MCP server's round r1212: usb-0716's four PDFs moved into a folder).
        # How many of them have a deleted entry of the same size and created time in B, said too: round r1217 still
        # read them as added
        arrived = {(c[1]["size"], c[1]["btime"]) for c in changes
                   if c[0] == "added" and c[1]["kind"] == "file" and c[1]["btime"] is not None}
        twins = sum(1 for _ in {(r["size"], r["btime"]) for r in b.index.db.execute(
            "SELECT size, btime FROM entries WHERE deleted = 1 AND kind = 'file' AND btime IS NOT NULL")} & arrived)
        result.notes.append(f"{added_files} file(s) added on {'exFAT' if b.volume.fs_type == 'exfat' else 'FAT'}"
                            + (f", {twins} of them with a deleted entry in B of the same size and created time (most "
                               f"likely moved there after A)" if twins else "")
                            + ": a move there leaves the old entry deleted, which this diff did not read; run it with "
                              "--deleted to pair a moved file with the entry it left")
    if getattr(opts, "label_a", None) or getattr(opts, "label_b", None):
        result.notes.append(f"A is {cli._printable(labels[0])}, B is {cli._printable(labels[1])}")
    # .fseventsd is noise as files, but a change in it is macOS writing its file-system event log: a Mac mounted the
    # volume between the sides (the MCP server's round r1217: counted as noise, it was not seen)
    mac_writes = sum(1 for change in changes if _FSEVENTSD.search(change[1]["path"] or ""))
    if mac_writes:
        result.notes.append(f"{mac_writes} change(s) in /.fseventsd: macOS keeps its file-system event log there, so a "
                            f"Mac mounted this volume between the sides (listed as noise; the fsevents analysis reads "
                            f"what it recorded)")
    result.notes.extend(nothing_under())
    if never_read:
        result.summary["never_read"] = len(never_read)
        result.notes.append(f"{len(never_read)} file(s) not hashed: they lie partly on sectors the image's acquisition "
                            f"could not read, so whether their contents are the same cannot be told (change "
                            f"undetermined where nothing else of the file differs)")
    if unread:
        result.summary["not_compared"] = not_compared
        result.summary["unread_directories"] = {p: sides for p, sides in sorted(unread.items())}
        unread_again = index.meta_try_again(a.index.meta(), b.index.meta())
        gaps = "; ".join(f"{cli._printable(p)} (not read in {' and '.join(sides)})" for p, sides in sorted(unread.items())[:10])
        result.notes.append(f"warning: {len(unread)} director{'y' if len(unread) == 1 else 'ies'} could not be read, or not whole, "
                            f"when an index was built ({gaps}"
                            f"{'; ...' if len(unread) > 10 else ''}): the {not_compared} entries under them are not "
                            f"compared, as one side does not list them; " + unread_again)
    # Where each side was compared from, and whether diff chose it (a Time Machine side's backup folder, with no
    # root given): paths in the rows, and under and exclude, are relative to these (asked by the MCP server,
    # 2026-11-11: an absolute-path exclude does not match a side compared from inside a folder)
    result.summary["index_builds"] = builds
    result.summary["roots"] = {
        "a": roots[0], "b": roots[1],
        "a_chosen": roots[0] != "/" and not getattr(opts, "root_a", None),
        "b_chosen": roots[1] != "/" and not getattr(opts, "root_b", None)}
    if roots != ("/", "/"):
        result.notes.append(f"compared {a.volume.label} from {cli._printable(roots[0])} with {b.volume.label} from "
                            f"{cli._printable(roots[1])}: under and exclude, and the matching of one side's paths "
                            f"with the other's, are relative to those folders; a row's path is the whole path on "
                            f"its volume, the folder included")
    if ignored:
        result.notes.append("a Time Machine backup is compared without what Time Machine changes in every copy: its "
                            "ACL and xattrs (" + ", ".join(sorted(ignored)) + "), and times within 2 microseconds"
                            + ("" if compare_refs else "; nor are record numbers, which are each volume's own"))
    elif not same_place and same_fs:
        result.notes.append("record numbers are not compared: a folder against a whole volume is a copy on another volume")
    if getattr(opts, "under", None) or getattr(opts, "exclude", None):
        result.notes.append("only paths " + " and ".join(filter(None, [
            f"under {cli._printable(opts.under)}" if getattr(opts, "under", None) else None,
            ("not matching " + ", ".join(cli._printable(x) for x in opts.exclude)) if getattr(opts, "exclude", None)
            else None])) + " (relative to the folders compared)")
    found = [_acquired(session, outer=True) for session in (a, b)]
    if all(value for value, _ in found):
        result.summary["acquired"] = {"a": found[0][0], "b": found[1][0]}
        if any(depth for _, depth in found):     # an inner disk's: the image it is a file in
            result.summary["acquired_from"] = {side: "its own image" if not depth else
                                               "the image it is a file in" if depth == 1 else f"{depth} images out"
                                               for side, (_, depth) in zip("ab", found)}
    result.summary["sides_order"] = {**order, "swapped": swapped,
                                     **({"swapped_on": "likely_older, an inference"} if swapped and
                                        order.get("older") is None else {})}
    if swapped and order.get("older") is None:
        result.notes.append(f"--older-first-likely: the sides were swapped on an inference, so A is likely the "
                            f"earlier ({order['basis']}): \"added\" is what appeared after it, \"removed\" what went, "
                            f"if that inference holds")
    elif swapped:
        result.notes.append(f"--older-first: the sides were swapped, so A is the earlier ({order['basis']}): "
                            f"\"added\" is what appeared after it, \"removed\" what went")
    elif order["older"] == "B":
        result.notes.append(f"B is the earlier side ({order['basis']}): \"added\" means it was in the earlier one "
                            f"and is gone from the later; \"removed\" that it appeared later. --older-first "
                            f"(older_first) swaps them to read the changes forward in time")
    elif order["older"] is None and (order.get("likely_older") or order.get("images_older")):
        # said in a note, which the command line prints: its rows carry no summary, so the inference reached only
        # the API (the cdexp MCP server, 2026-11-12)
        result.notes.append(f"which side shows the earlier moment: {order['basis']}")
    if reused:
        result.summary["records_reused"] = len(reused)
        result.notes.append(f"{len(reused)} record number(s) held another file or folder on each side (the created "
                            f"times differ: freed and used again), so they are not taken for moves, e.g. "
                            + "; ".join(f"{cli._printable(x)} in A, {cli._printable(y)} in B" for x, y in reused[:3]))
    if hashing:
        tally = collections.Counter(r["hash"] for r in rows if r.get("hash"))
        result.summary["hash"] = dict(tally)
        result.notes.append(("--hash-changed: " if only_changed else "--hash: ") + (
            ", ".join(f"{n} {what}" for what, n in sorted(tally.items())) or
            "no file pair of the same size changed in another way") + (
            f"; a file with the same size, times{' and record' if compare_refs else ''} on both sides was NOT read, so one whose contents alone changed is not "
            "listed, and no move is matched by contents (--hash does both)" if only_changed else
            "; a file with the same size and times is hashed too, and listed only if it differs"))
    shown = [f"{counts[c]} {c}" for c in ("added", "removed", "modified")] + \
        [f"{counts[c]} {c}" for c in ("moved", "deleted") if counts[c] or (c == "deleted" and with_deleted)]
    result.notes.append(", ".join(shown))
    return result


def run_timeline(session, opts, log=lambda message: None) -> Result:
    from .. import zoneofrecord

    fs_type = session.volume.fs_type
    if getattr(opts, "clock_corrected", False) and fs_type != "ntfs":
        raise SystemExit("--clock-corrected reads the clock changes this Windows volume logged: an NTFS volume's")
    # FAT (and exFAT without an offset) recorded the writer's wall clock: put on UTC with the zone of record, or, with
    # none, left as that clock (and said so), as a bodyfile has no field for a zone.
    zone = session.zone() if fs_type in ("fat", "exfat") else None
    wall_seen = [0]
    fractions = bool(getattr(opts, "fractions", False))
    windows = clock = None
    clock_notes: list = []
    corrected, ambiguous, outside = collections.Counter(), collections.Counter(), collections.Counter()
    if getattr(opts, "clock_corrected", False):
        clock = _ops.clock_known(session, log, notes=clock_notes)
        windows = clock.windows

    def correct(ns, said: list, key: str):
        """The time, less its clock's error where it falls in a wrong clock's stretch (noted in `said`)."""
        if clock is None or ns is None:
            return ns
        # judged as every --clock-corrected row and check_times are: a time an estimate alone covers was passed by
        # with nothing in its name, beside corrected ones (the MCP server's evaluation rounds)
        verdict, _fixed, offered, _why = clock_judged(clock, ns)
        if verdict in ("estimated", "measured"):
            outside[verdict] += 1
            said.append(f"{key} not corrected, {verdict} {_ops._offered_text(offered) or 'only'}")
            return ns
        for w in windows if verdict not in (None, "after_correction") else ():
            if w["since"] <= ns <= w["old"]:
                if w["both"][0] <= ns <= w["both"][1]:
                    ambiguous[w["since"], w["old"], w["error"]] += 1
                    said.append(f"{key} clock not known, most likely right; if set back, then "
                                f"{_ns_text(ns - w['error'])}" if w.get("doubt") else
                                f"{key} may be on a clock {w['error'] / 1e9:+.0f} s off, then "
                                f"{_ns_text(ns - w['error'])}")
                    return ns
                corrected[w["since"], w["old"], w["error"]] += 1
                said.append(f"{key} {-w['error'] / 1e9:+.0f} s")
                return ns - w["error"]
        if verdict in ("slow", "ambiguous"):
            outside[verdict] += 1
            said.append(f"{key} not corrected, may be on a wrong clock (clock-changes --check-time says how)")
        elif verdict == "not_known":
            outside[verdict] += 1
        return ns

    def seconds(ns, wall=False):
        if ns is None:
            return 0
        if wall:
            wall_seen[0] += 1
            if zone is not None:
                ns = zoneofrecord.wall_to_utc_ns(ns, zone)
                if ns is None:
                    return 0
        if fractions:       # whole seconds and a decimal part, to the 100 ns NTFS and FAT's 10 ms keep (no float error)
            return seconds_with_fraction(ns)
        return int(ns) // 1_000_000_000

    def times(row, keys, wall):
        said: list = []
        out = {out: seconds(correct(row[key], said, out), key in wall) for out, key in keys}
        return out, (f" (clock-corrected: {', '.join(said)})" if said else "")

    def rows():
        for row in session.index.timeline(include_deleted=not opts.no_deleted):
            name = cli._printable(row["path"]) + (" (deleted)" if row["deleted"] else "")
            mode = TIMELINE_MODES.get(row["kind"], "-/----------")
            wall = zoneofrecord.wall_keys(row, fs_type) if fs_type in ("fat", "exfat") else set()
            found, said = times(row, (("atime", "atime"), ("mtime", "mtime"), ("ctime", "ctime"), ("crtime", "btime")),
                                wall)
            yield {"name": name + said, "inode": row["ref"] or 0, "mode": mode, "size": row["size"] or 0, **found}
            if row["fn_btime"] is not None:  # NTFS $FILE_NAME times, useful for spotting timestomping
                found, said = times(row, (("atime", "fn_atime"), ("mtime", "fn_mtime"), ("ctime", "fn_ctime"),
                                          ("crtime", "fn_btime")), set())
                yield {"name": name + " ($FILE_NAME)" + said, "inode": row["ref"] or 0, "mode": mode,
                       "size": row["size"] or 0, **found}

    def as_bodyfile(rows, _summary):
        for r in rows:
            yield "|".join(["0", _body_name(r["name"]), str(r["inode"]), r["mode"], "0", "0", str(r["size"]),
                            str(r["atime"]), str(r["mtime"]), str(r["ctime"]), str(r["crtime"])]) + "\n"

    result = Result("timeline", [("name", "name"), ("inode", "inode"), ("mode", "mode"), ("size", "size"),
                                 ("atime", "accessed (s)"), ("mtime", "modified (s)"), ("ctime", "changed (s)"),
                                 ("crtime", "created (s)")], [], {"bodyfile": as_bodyfile})

    def noted():
        yield from rows()
        if windows is not None:
            shown = "; ".join(f"{_ns_text(w['since'])} to {_ns_text(w['old'])}, {w['error'] / 1e9:+.0f} s "
                              f"({'inferred from record order' if w.get('inferred') else 'record %s' % w['record']}): "
                              f"{corrected[w['since'], w['old'], w['error']]} corrected, "
                              f"{ambiguous[w['since'], w['old'], w['error']]} left as written, their names giving the corrected time (the clock ran "
                              f"those times twice: written before the change or after it)" for w in windows)
            result.notes.append(
                "--clock-corrected: " + (f"times written on a wrong clock corrected, on the inference that each "
                                         f"large clock change set the clock right, and the clock had been wrong since "
                                         f"the boot or change before it (clock-changes' wrong_since); a corrected "
                                         f"entry's name says which times and by how much: {shown}"
                                         if windows else "no large clock change with a known start: nothing corrected")
                + (f"; {n} time(s) in a session whose correction is only estimated or measured, left as written, their "
                   f"names giving the estimate, which holds to some seconds at best: do not compare one with a corrected "
                   f"time as if both were known" if (n := outside["estimated"] + outside["measured"]) else "")
                + (f"; {n} that may be on a wrong clock, left as written, said in their names"
                   if (n := outside["slow"] + outside["ambiguous"]) else "")
                + (f"; {n} on a clock not known, left as written and not marked in their names"
                   if (n := outside["not_known"]) else ""))
            result.notes.extend(clock_notes)
        if wall_seen[0]:
            result.notes.append(
                f"{wall_seen[0]} times are the writer's wall clock: put on UTC with {zone.label} ({zone.source})"
                if zone else f"{wall_seen[0]} times are the writer's wall clock with no zone of record: written as "
                             f"if UTC (set one with `cdexp zone`)")
    result.rows = noted()
    return result


def run_collect_dry(session, opts) -> Result:
    names, selected, total, warning = select_collect(session, opts)
    rows = [{"path": entry["path"] + (f":{stream}" if stream else ""),
             "size": (json.loads(entry["streams"] or "{}").get(stream, 0) if stream else entry["size"]),
             "deleted": bool(entry["deleted"])} for entry, stream in selected]

    def as_text(rows, _summary):
        for r in rows:
            yield cli._printable(r["path"]) + "\n"

    return Result("collect", [("path", "path"), ("size", "size"), ("deleted", "deleted")], rows, {"txt": as_text},
                  {"targets": names, "files": len(rows), "bytes": total},
                  [f"targets {', '.join(names)}: {len(rows)} files, {cli._size(total)}"]
                  + ([f"warning: {warning}"] if warning else [])
                  + [n for n in [_ops.collect_unmatched(session, names, selected)] if n])


def _hashset_row(row: dict, item: dict) -> tuple[str, str]:
    """How a set's row (its {algorithm: hex}) stands to a hashed file: ("match", its strongest algorithm) when every
    hash the row has equals the file's and it has a SHA-384, SHA-256 or SHA-1; ("md5-only", "md5") when it has an MD5 alone and
    that equals; ("conflict", what differs) when one hash equals and another does not: another file's row."""
    order = ("sha384", "sha256", "sha1", "md5")
    equal = [a for a in order if a in row and item.get(a) == row[a]]
    differ = [a for a in order if a in row and item.get(a) and item.get(a) != row[a]]
    if differ:
        return "conflict", f"{' and '.join(equal)} equal, {' and '.join(differ)} differ"
    if any(a in equal for a in ("sha384", "sha256", "sha1")):
        return "match", equal[0]
    return ("md5-only", "md5") if equal else ("none", "")


MAX_CUT_NAMED = 10       # files cut short named in hashset's note


def _hashset_deleted_note(recovery, zeros) -> str:
    """What a deleted file's hash is worth, from files.deleted_clusters' answer and what onlyzeros.Zeros saw."""
    from .. import onlyzeros

    blank, only = onlyzeros.said_of(zeros, recovery), onlyzeros.all_zeros(zeros, recovery)
    if recovery is None:
        return "deleted: its contents are in no cluster, so not a later file's"
    if isinstance(recovery, str):
        said = "deleted: its clusters may have been reused, so this may not be the file's hash"
    elif recovery[1]:
        said = (f"deleted: {recovery[1]} of its {recovery[0]} cluster(s) are in use again, so this is most likely not the "
                f"file's hash")
    elif only:
        said = "deleted: its clusters are free now"
    else:
        said = "deleted: its clusters are free now, so this is most likely the file's hash"
    if only:
        blank += ", so this is the hash of zeros, which may not be the file's: not matched with a set"
    return f"{said}; {blank}" if blank else said


def run_hashset(session, opts, log) -> Result:
    """The volume's files (or those under opts.path) hashed (MD5, SHA-1, SHA-256, SHA-384) and looked up in hash sets
    (hashset.py): registered sets by name (opts.sets), and on the CLI set files given directly (opts.set_files, as
    (kind, path)). Rows by opts.show: matches (in any set, the default), known-bad, not-known-good (every file no
    known-good set holds: what is left to look at once known software is set aside) or all. Deleted files only with
    opts.deleted: their clusters may have been reused, so their hashes may not be the file's."""
    import re as _re

    from .. import cli as _cli, files, hashset, onlyzeros

    show = getattr(opts, "show", None) or "matches"
    if show not in HASHSET_SHOW:
        raise SystemExit(f"--show is one of {', '.join(HASHSET_SHOW)}")
    sets = []
    try:
        for name in getattr(opts, "sets", None) or []:
            sets.append(hashset.named(_cli.CONFIG, name))
        for kind, path in getattr(opts, "set_files", None) or []:
            sets.append(hashset.load(Path(path).stem, kind, path))
    except hashset.HashSetError as exc:
        raise SystemExit(str(exc))
    if not sets:
        raise SystemExit("name a hash set: --set NAME (see `cdexp hashsets list`), or --known-good PATH or "
                         "--known-bad PATH")
    max_size = getattr(opts, "max_size", None)
    build = session.index.build_id()        # before the files are listed: a new index can take its place while they are hashed
    found, missing = _ops._artifact_files(session, opts, _re.compile(r".*"), lambda name: True)
    if missing:
        raise SystemExit("; ".join(_ops.not_read_paths(session, missing)))
    deleted = bool(getattr(opts, "deleted", False))
    entries = [row for (_, gone), row in found.items() if deleted or not gone]
    total = sum(row["size"] or 0 for row in entries if max_size is None or (row["size"] or 0) <= max_size)
    log(f"hashing {len(entries)} file(s), {total} bytes, against {len(sets)} hash set(s)")
    hashed: list = [None] * len(entries)
    unproven: set[int] = set()           # rows (by place in `hashed`) whose hash is of zeros read for a deleted file
    cut: list[str] = []             # files not hashed because their archive is cut short inside them
    failed: list[str] = []          # files not hashed because they could not be read
    never_read: list[str] = []      # and because they are partly on sectors the acquisition could not read
    too_big = 0                     # and because the examiner's --max-size leaves them out
    done = 0
    # read in the order that costs least, given by path
    order = files.reading_order(session.volume, list(enumerate(entries)), lambda numbered: numbered[1])
    for n, (place, row) in enumerate(order, 1):
        item = {"path": row["path"], "deleted": bool(row["deleted"]), "size": row["size"], "md5": None,
                "sha1": None, "sha256": None, "sha384": None, "note": None, "clusters": None,
                "clusters_in_use": None}
        if max_size is not None and (row["size"] or 0) > max_size:
            item["note"] = f"not hashed: {row['size']} bytes, over --max-size {max_size}"
            too_big += 1
        else:
            digests = (bulkhash.md5(usedforsecurity=False), bulkhash.sha1(usedforsecurity=False), bulkhash.sha256(), bulkhash.sha384())
            try:
                zeros = onlyzeros.of_entry(session.volume, row)
                look = neverread.Look(session.volume, session.disk, row)
                chunks = look.over(files.stream(session.volume, session.disk, row)) if look.gap is None else ()
                for chunk in onlyzeros.passing(chunks, zeros):
                    for digest in digests:
                        digest.update(chunk)
                    done += len(chunk)
                if look.gap is not None:    # what the image has there is nobody's: a hash of it is not the file's
                    raise files.NeverRead(neverread.said_with(look.gap, session.volume, row))
                item["md5"], item["sha1"], item["sha256"], item["sha384"] = (d.hexdigest() for d in digests)
                if row["deleted"]:
                    recovery = files.deleted_clusters(session.volume, row)
                    if isinstance(recovery, tuple):
                        item["clusters"], item["clusters_in_use"] = recovery
                    item["note"] = _hashset_deleted_note(recovery, zeros)
                    if onlyzeros.all_zeros(zeros, recovery):
                        unproven.add(place)
                else:
                    item["note"] = "; ".join(filter(None, (files.encrypted_said(session.volume, row), files.damage_passed_said(session.volume, row)))) or None
            except files.CutShort as exc:       # its archive ends inside it: a hash of what is there is not the file's
                item["note"] = f"not hashed: {_cli._printable(str(exc))[:200]}"
                cut.append(row["path"])
            except files.NeverRead as exc:
                item["note"] = f"not hashed: {exc}"
                never_read.append(row["path"])
            except Exception as exc:
                item["note"] = _cli._printable(unread_because(exc))
                failed.append(row["path"])
        hashed[place] = item
        if n % HASHSET_LOG_EVERY == 0:
            log(f"hashed {n} of {len(entries)} file(s), {done} of {total} bytes")
    wanted = {a: {h[a] for h in hashed if h[a]} for a in ("md5", "sha1", "sha256", "sha384")}
    matched: dict = {}                   # (algorithm, digest) -> [(set, [(name in it, {algorithm: hex of its row})])]
    notes = []
    for hash_set in sets:
        try:
            for key, held in hash_set.rows_for(wanted).items():
                matched.setdefault(key, []).append((hash_set, held))
        except hashset.HashSetError as exc:
            raise SystemExit(str(exc))
        notes += hash_set.notes
    counts = {"files": len(hashed), "hashed": sum(1 for h in hashed if h["md5"]), "known_good": 0, "known_bad": 0,
              "conflicts": 0, "md5_only": 0, "unmatched": 0, "only_zeros": 0,
              # the files that have no hash, so no answer, by why (with `hashed`, they make up `files`); `unmatched` counts them too
              "not_read": len(failed), "cut_short": len(cut), "never_read": len(never_read), "over_max_size": too_big}
    # how much of the volume was looked up in a known-bad set, for a client that finds no match of a file (the GUI's exports)
    if not any(s.kind == "known-bad" for s in sets):
        counts["known_bad_compared"] = "no"
    elif opts.path or unproven or any(not h["sha256"] for h in hashed) or session.index.problems() or len(hashed) != \
            session.index.db.execute("SELECT count(*) FROM entries WHERE kind = 'file' AND (? OR NOT deleted)", (deleted,)).fetchone()[0] \
            or session.index.build_id() != build:        # (asked last)
        counts["known_bad_compared"] = "part"       # (of files with one path, one is hashed; and what no index lists cannot be)
    else:
        counts["known_bad_compared"] = "all" if deleted else "live"
    counts["index_build"] = build
    result = Result("hashset", [(c, c.replace("_", " ")) for c in HASHSET_COLUMNS], [], {}, counts)

    def rows():
        for place, item in enumerate(hashed):
            hits = {}                    # set name -> (set, how, algorithm, name): the set's best row for this file
            for algorithm in ("sha384", "sha256", "sha1", "md5"):
                for hash_set, held in matched.get((algorithm, item[algorithm]), ()) if item[algorithm] else ():
                    for name, row in held:
                        how, by = _hashset_row(row, item)
                        if HASHSET_RANK[how] > HASHSET_RANK[hits.get(hash_set.name, (None, "none"))[1]]:
                            hits[hash_set.name] = (hash_set, how, by, name)
            held_zeros = place in unproven and [s for s, how, _, _ in hits.values() if how != "conflict"]
            if place in unproven:       # the hash of so many zeros names no file: listed where it would have matched
                hits = {}
                counts["only_zeros"] += 1
            if held_zeros:
                item["note"] += f" (the hash of these zeros is in {', '.join(s.name for s in held_zeros)})"
            bad = any(s.kind == "known-bad" and how in ("match", "md5-only") for s, how, _, _ in hits.values())
            good = any(s.kind == "known-good" and how == "match" for s, how, _, _ in hits.values())
            conflict = any(how == "conflict" for _, how, _, _ in hits.values())
            weak = any(how == "md5-only" for _, how, _, _ in hits.values())
            verdict = "known-bad" if bad else "known-good" if good else "conflict" if conflict else \
                "md5-only" if weak else None
            counts[{"known-bad": "known_bad", "known-good": "known_good", "conflict": "conflicts",
                    "md5-only": "md5_only"}.get(verdict, "unmatched")] += 1
            if held_zeros and (show == "matches" or show == "known-bad" and any(s.kind == show for s in held_zeros)):
                pass
            elif show == "matches" and not hits or show == "known-bad" and not bad or \
                    show == "not-known-good" and good and not bad:
                continue
            said = "; ".join(f"{s.name} ({s.kind}, {HASHSET_SAID[how].format(by=by)}"
                             + (f": {_cli._printable(n)}" if n else "") + ")" for s, how, by, n in hits.values())
            yield dict(item, verdict=verdict, sets=said or None)
        result.notes.append(f"{counts['files']} file(s), {counts['hashed']} hashed: {counts['known_bad']} known-bad, "
                            f"{counts['known_good']} known-good, {counts['conflicts']} conflict(s), "
                            f"{counts['md5_only']} matched by MD5 alone, {counts['unmatched']} in no set; "
                            f"shown: {show}. Sets: " + "; ".join(s.describe() for s in sets) + ". A file matches a "
                            f"set's row when every hash the row has equals the file's; known-good (set aside) needs "
                            f"the row to have a SHA-384, SHA-256 or SHA-1. A row whose MD5 or SHA-1 equals the file's while "
                            f"another of its hashes does not is another file's: a conflict, shown (a planted "
                            f"collision looks like this). A row with an MD5 alone is a lead, never set aside. A file "
                            f"a known-bad set holds is known-bad even if a known-good set holds it too")
        if counts["only_zeros"]:
            result.notes.append(f"{counts['only_zeros']} deleted file(s) read as only zeros: each one's note says what can have "
                                f"caused it. Such a hash is of zeros and is matched "
                                f"with no set; a row is shown where a set holds that hash, its verdict empty")
        if counts["conflicts"]:
            result.notes.append(f"{counts['conflicts']} file(s) share a weak hash (MD5 or SHA-1) with a set's row whose "
                                f"other hashes differ: not the file the set names; look at them (verdict conflict)")
        if cut:             # said whatever `show` lists: these can match nothing, so no row need name them
            result.notes.append(f"{len(cut)} file(s) not hashed, so in no set: cut short, not the whole file, as their "
                                f"archive ends inside them: " + ", ".join(_cli._printable(p) for p in cut[:MAX_CUT_NAMED])
                                + (f", and {len(cut) - MAX_CUT_NAMED} more" if len(cut) > MAX_CUT_NAMED else ""))
        if failed:
            result.notes.append(f"{len(failed)} file(s) not read, so not hashed and looked up in no set, though counted "
                                f"among those in no set: "
                                + ", ".join(_cli._printable(p) for p in failed[:MAX_CUT_NAMED])
                                + (f", and {len(failed) - MAX_CUT_NAMED} more" if len(failed) > MAX_CUT_NAMED else ""))
        if never_read:
            result.notes.append(f"{len(never_read)} file(s) not hashed, so in no set: they lie partly on sectors the "
                                f"image's acquisition could not read: "
                                + ", ".join(_cli._printable(p) for p in never_read[:MAX_CUT_NAMED])
                                + (f", and {len(never_read) - MAX_CUT_NAMED} more" if len(never_read) > MAX_CUT_NAMED
                                   else ""))
        if too_big:
            result.notes.append(f"{too_big} file(s) not hashed, so in no set: each is over --max-size {max_size}")
        result.notes.extend(notes)

    result.rows = rows()

    def as_csv(rows, _summary):
        yield _csv_line(HASHSET_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in HASHSET_COLUMNS])

    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result
