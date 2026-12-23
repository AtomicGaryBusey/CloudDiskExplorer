"""Deleted files of F2FS and ReiserFS (their own analyses) and JFFS2 (the index lists them) against the guest's record.
compare.py's helpers judge the names, times and contents; this gives them each reader's rows in one form."""

from __future__ import annotations

import hashlib
import re

import compare as c


def f2fs_rows(session):
    """One dict to a file f2fs-deleted gives: its row, what it reads as its contents, and whether it warns."""
    fs = session.volume.fs
    found = {(i["nid"], i["block"]): i for i in fs.history()}
    for row in c.analysis("f2fs-deleted", session)[0]:
        if not row["state"].startswith("deleted"):
            continue
        item = found[row["node_id"], row["inode_block"]]
        pieces, notes = fs.history_pieces(item)
        held = re.match(r"(\d+) of (\d+) bytes", row["data"] or "")
        warned = bool(notes) or bool(row["live_overlap"] or row.get("reused_by")) or bool(held) and held[1] != held[2]
        yield {"ino": row["node_id"], "created": row["created"], "row": row, "warned": warned, "said": row["data"],
               "data": b"".join(fs.read_pieces(pieces, row["size"])) if row["size"] and pieces else None,
               "times": {"mtime": row["modified"], "atime": row["accessed"], "btime": row["created"]}, "unit": 1}


def reiserfs_rows(session):
    import cdexp.ops  # noqa: F401 - first: linuxfs and ops import each other
    from cdexp.analyses.linuxfs import _read_pieces

    fs = session.volume.fs
    found = {"/".join(map(str, i["object"])): i for i in fs.history()}
    for row in c.analysis("reiserfs-deleted", session)[0]:
        if row["found_in"].endswith("not deleted"):
            continue
        item, data, warned = found[row["object"]], None, bool(row["live_overlap"] or row.get("reused_by"))
        if row["size"]:
            pieces = fs._pieces(item["object"], row["size"], item["items"])
            data = b"".join(_read_pieces(fs.fh, pieces, row["size"])) if any(
                p[2] is not None or p[3] is not None for p in pieces) else None
            warned |= "the rest" in (row["data"] or "")
        yield {"ino": item["object"][1], "created": None, "row": row, "warned": warned, "data": data,
               "said": f"{row['data']} [{row['found_in']}, transaction {row['transaction']}]",
               "times": {"mtime": row["modified"], "atime": row["accessed"]}, "unit": c.SECOND}


def jffs2_rows(session):
    import json

    from cdexp import cli, files

    for row in session.index.db.execute("SELECT * FROM entries WHERE deleted = 1").fetchall():
        entry = session.volume.fs.entry(row["ref"])
        note = json.loads(row["ntfs"] or "{}").get("recovery_note") or ""
        out = {"path": row["path"], "name": row["name"], "kind": row["kind"], "size": row["size"], "sha256": None}
        name_only = "the name only" in note
        data = None
        if row["kind"] == "file" and row["size"] and not name_only:
            try:
                data = b"".join(files.stream(session.volume, session.disk, row))
            except Exception:       # noqa: BLE001
                data = None
        yield {"ino": entry.ino, "created": None, "row": out, "warned": "in no node left" in note, "said": note,
               "data": data, "name_only": name_only, "unit": c.SECOND,
               "times": {} if name_only else {"mtime": cli._time_full(row["mtime"]), "atime": cli._time_full(row["atime"])}}


ROWS = {"f2fs": f2fs_rows, "reiserfs": reiserfs_rows, "jffs2": jffs2_rows}


def file_of(r, candidates, fs_type):
    """The record of the file a row is about, among those that had its inode number: by its creation time, else by a
    name it had; None where neither tells."""
    if r["created"] is not None and any(g.get("btime") for g in candidates):
        return next((g for g in candidates if g["btime"] == c.ns_of(r["created"])), None)
    name = c.spelled(r["row"]["name"] or "")
    named = [g for g in candidates if name in {p.rsplit("/", 1)[1] for p in g["paths"]}]
    if len(named) == 1:
        return named[0]
    # ReiserFS gives a freed number out again soon, to the files that keep extended attributes too: with another name
    # or none, which file is meant is not known
    return candidates[-1] if candidates and not named and fs_type != "reiserfs" else None


def compare(session, report, result):
    c.prepared(result)
    volume = c.Volume(session)
    fs_type = session.volume.fs_type
    mapped = fs_type != "jffs2"             # FIEMAP's addresses are the volume's
    rows = list(ROWS[fs_type](session))
    by_ino: dict = {}                   # inode number -> the deleted files that had it, in time order
    for gone in result["deleted"]:
        by_ino.setdefault(gone["ino"], []).append(gone)
    mine: dict = {}                     # id(gone) -> its rows
    unmatched = []
    for r in rows:
        r["row"]["path"] = re.sub(r"^(\?|\((folder|directory|inode) )", "(directory of ", r["row"]["path"]) if \
            fs_type != "jffs2" else r["row"]["path"]
        gone = file_of(r, by_ino.get(r["ino"], ()), fs_type)
        if gone is None:
            unmatched.append(r)
        else:
            mine.setdefault(id(gone), []).append(r)
    names_gone = set()
    known = {p.rsplit("/", 1)[1] for g in result["deleted"] for p in g["paths"]} | {
        c.true_path(e["path"]).rsplit("/", 1)[1] for e in result["view"] if e["path"]}
    for g in result["names_gone"]:
        names_gone |= c.paths_over_time(g["path"], g["when"], result["renames"])
    known |= {p.rsplit("/", 1)[1] for p in names_gone}
    seen_live = {e["ino"]: e for e in result["view"] if "ino" in e}
    for gone in result["deleted"]:
        path, kind = c.printable_path(gone["path"]), c.kind_of(gone["mode"])
        report.deleted[f"{kind}s deleted"] += 1
        state = c.state_of(volume, gone) if kind == "file" and mapped else None
        if kind == "file" and gone["size"]:
            report.deleted["files with data"] += 1
            if state:
                report.deleted[f"files with data: blocks {state}"] += 1
        # its last change was before a sync before its deletion, so its last state reached the disk; else an older state
        # is all the disk may hold, which is not a fault of the reader's
        report_at = len(report.differences)
        stored = any(gone["ctime"] < at < gone["when"] for at in result.get("syncs", ()))
        right = False
        for r in mine.get(id(gone), ()):
            row = r["row"]
            if row["kind"] != kind:
                report.add("SILENT deleted: kind", path, f"{row['kind']}, was {kind}")
                continue
            if row["name"] and not row["path"].startswith("/(inode"):
                judged = {**gone, "paths": gone["paths"] | names_gone}      # another name of a hard link
                c.judge_name(report, judged, row["path"], False, path)
            for key, said in r["times"].items():
                true = gone.get(key)
                if said == "-":
                    if true:
                        report.deleted[f"no {key} given"] += 1
                    continue
                c.judge_time(report, path, key, said, true // r["unit"] * r["unit"] if true is not None else None)
            if kind != "file" or r.get("name_only"):
                continue
            if row["size"] != gone["size"]:
                report.deleted["size wrong"] += 1
                older = any(row["size"] == s for _, s, _ in gone["history"])
                report.add("SILENT deleted: size" + (", an earlier state's" if older else ""), path,
                           f"{row['size']}, was {gone['size']}; {r['said']}")
            if r["data"] is None:
                if gone["size"]:
                    report.deleted["contents not given"] += 1
                continue
            if row["sha256"] not in (None, hashlib.sha256(r["data"]).hexdigest()):
                report.add("SILENT deleted: SHA-256 is not that of the data", path)
            right |= c.judge_content(report, gone, r["data"], not r["warned"], path, r["said"], state)
        if not stored:
            report.differences[report_at:] = [(w.replace("SILENT", "NOTE") + ", changed since the last sync", p, d)
                                              for w, p, d in report.differences[report_at:]]
        if kind == "file" and gone["size"] and not right and state == "intact":
            report.deleted["not found though its blocks are intact"] += 1
        if kind == "file" and gone["size"] and id(gone) not in mine:
            report.deleted["files with data: no row"] += 1
    for r in unmatched:
        if r.get("name_only"):
            continue
        report.deleted["rows of no recorded file"] += 1
        if r["row"]["name"] and c.spelled(r["row"]["name"]) not in known and not r["row"]["name"].startswith(
                ("user.", "trusted.", "security.", "system.", "(inode ")) and "xattrs/" not in r["row"]["path"]:
            report.add("SILENT deleted: a name no file had", r["row"]["path"], f"inode {r['ino']}; {r['said']}")
        live = seen_live.get(r["ino"])
        if live and (live.get("btime") == c.ns_of(r["created"]) if r["created"] else c.shown_path(
                live["path"], fs_type).rsplit("/", 1)[1] == r["row"]["name"]) and len(by_ino.get(r["ino"], ())) == 0:
            report.add("SILENT deleted: a live file given as deleted", r["row"]["path"], f"inode {r['ino']}; {r['said']}")
