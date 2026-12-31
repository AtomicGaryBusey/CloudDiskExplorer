"""Compares what cdexp reads from a finished image with what Linux saw of it (guest.py's result), through the functions
the CLI uses: cli.Session, its index, files.stream and the deleted-file analyses.

    compare(result, image) -> {"differences": [(class, path, detail)], "deleted": Counter, "live": Counter}

Classes start with how bad they are:
    SILENT   cdexp gives something Linux does not see (or not what a deleted file held), and says nothing
    LOUD     cdexp says it could not, where Linux could
    NOTE     a difference that is not an error by itself (a gap, or a fact cdexp does not give)
"""

from __future__ import annotations

import collections
import datetime
import hashlib
import json
import re
import stat
import zlib
from types import SimpleNamespace

SECOND = 1_000_000_000
UNWRITTEN, INLINE, ENCODED, UNPLACED = 0x800, 0x200, 0x8, 0x2 | 0x4       # FIEMAP_EXTENT_*
WALKED = ("ext", "xfs")         # FIEMAP's addresses are compared for these, and inode numbers
# these keep a byte that is not UTF-8 as \xNN, the others as \uDCNN (cdexp/names.py)
BACKSLASHED = (*WALKED, "f2fs", "reiserfs", "jffs2", "cramfs", "erofs")


def shown(raw: bytes, fs_type: str) -> str:
    """A name or link target as cdexp's index keeps it."""
    text = raw.decode("utf-8", "surrogateescape")
    if any("\udc80" <= c <= "\udcff" for c in text):
        if fs_type in BACKSLASHED:
            return raw.decode("utf-8", "surrogateescape").encode("utf-8", "surrogateescape").decode(
                "utf-8", "backslashreplace")
        return re.sub("[\ud800-\udfff]", lambda m: f"\\u{ord(m.group()):04X}", text)
    return text


def shown_path(path_hex: str, fs_type: str) -> str:
    raw = bytes.fromhex(path_hex)
    return "/" + "/".join(shown(part, fs_type) for part in raw.split(b"/")) if raw else "/"


def printable(raw: bytes) -> str:
    """A name as the analyses print it."""
    from cdexp import extdeleted

    return extdeleted.name_text(raw)


def printable_path(path_hex: str) -> str:
    return "/" + "/".join(printable(p) for p in bytes.fromhex(path_hex).split(b"/"))


def spelled(text: str) -> str:
    """A path as cdexp gave it, in one spelling: control characters as \\xNN, a byte that is not UTF-8 too (the index
    of ext and XFS writes \\xff where the analyses write \\uDCFF)."""
    from cdexp import cli

    return re.sub(r"\\u[dD][cC]([89a-fA-F][0-9a-fA-F])", lambda m: "\\x" + m[1].lower(), cli._printable(text))


def true_path(path_hex: str) -> str:
    return spelled(printable_path(path_hex))


def paths_over_time(path_hex: str, when: int, renames) -> set[str]:
    """Every path the thing that was at `path` at `when` had, by the renames of it and of the folders above it, and what
    its former ones are called now, where a folder in them was renamed after the thing had left it."""
    def moved(path, old, new):
        return new + path[len(old):] if path == old or path.startswith(old + "2f") else path
    out, later, before = {path_hex}, path_hex, path_hex
    for at, old, new in renames:
        if at >= when:
            later = moved(later, old, new)
            out.add(later)
    for i, (at, old, new) in reversed(list(enumerate(renames))):
        if at < when:
            was, before = before, moved(before, new, old)
            if before != was:
                left = before
                for _, former, now in renames[i + 1:]:
                    left = moved(left, former, now) if left != former else left
                    out.add(left)
            out.add(before)
    return {true_path(p) for p in out}


def kind_of(mode: int) -> str:
    return ("dir" if stat.S_ISDIR(mode) else "file" if stat.S_ISREG(mode) else "symlink" if stat.S_ISLNK(mode)
            else "other")


def ns_of(text) -> int | None:
    """An analysis's time text back in nanoseconds."""
    if not text:
        return None
    if found := re.match(r"\(out of range: (-?\d+) ns", text):
        return int(found[1])
    found = re.fullmatch(r"(\d+)-(\d+)-(\d+)T(\d+):(\d+):(\d+)(?:\.(\d+))?Z", text)
    if not found:
        raise ValueError(f"a time not understood: {text!r}")
    whole = datetime.datetime(*map(int, found.groups()[:6])) - datetime.datetime(1970, 1, 1)
    return (whole.days * 86400 + whole.seconds) * SECOND + int((found[7] or "0").ljust(9, "0"))


class Report:
    def __init__(self):
        self.differences: list = []
        self.live: collections.Counter = collections.Counter()
        self.deleted: collections.Counter = collections.Counter()
        self.tool = "deleted"           # the analysis whose rows are being judged

    def add(self, what, path, detail=""):
        self.differences.append((what, path, str(detail)[:400]))


def _damaged_fragment(volume, error, entry) -> bool:
    """Whether cdexp refused an EROFS file for a fragment that cannot be where the image says (mkfs.erofs 1.7.1 writes such
    images, and fsck.erofs calls them damaged), and what Linux gave of it is nothing but zeros: refusing is the better answer.
    Any other refusal, and one where Linux gave a byte that is not 0, is LOUD."""
    return volume.fs_type == "erofs" and ("runs past the packed inode" in error or "has a fragment of its own" in error) and \
        entry["sha256"] == _zeros_sha256(entry["size"])


def _zeros_sha256(size: int) -> str:
    sha, piece = hashlib.sha256(), bytes(1 << 20)
    for _ in range(size >> 20):
        sha.update(piece)
    sha.update(piece[:size & (1 << 20) - 1])
    return sha.hexdigest()


def open_session(image, label="0"):
    from cdexp import cli

    logged: list = []
    cli.log = logged.append
    session = cli.Session(SimpleNamespace(disk=str(image), volume=label, rebuild=True))
    session.index
    return session, logged


# -- live files ------------------------------------------------------------------------------------------------------

def content(session, row):
    """(SHA-256, bytes read, None) or (None, bytes read, the error)."""
    from cdexp import files

    sha, size = hashlib.sha256(), 0
    try:
        for piece in files.stream(session.volume, session.disk, row):
            sha.update(piece)
            size += len(piece)
    except Exception as exc:        # noqa: BLE001 - any error is what is being measured
        return None, size, f"{type(exc).__name__}: {exc}"
    return sha.hexdigest(), size, None


def owner_of(session, row):
    extra = json.loads(row["ntfs"] or "{}")
    if "uid" in extra:
        return extra["uid"], extra["gid"]
    try:
        entry = session.volume.fs.entry(row["ref"])
        return entry.uid, entry.gid
    except Exception:       # noqa: BLE001 - a reader without owners
        return None


def placed(ranges):
    """Byte ranges sorted and joined."""
    out: list = []
    for start, length in sorted(ranges):
        if out and start <= out[-1][1]:
            out[-1][1] = max(out[-1][1], start + length)
        else:
            out.append([start, start + length])
    return out


def compare_entry(session, report, entry, row, path, strict=True):
    """One path Linux and cdexp both have."""
    kind = kind_of(entry["mode"])
    if row["kind"] != kind:
        report.add("SILENT kind", path, f"{row['kind']}, Linux {kind}")
        return
    if session.volume.fs_type == "btrfs" and entry["ino"] == 2:
        report.live["empty folders where a snapshot's source had a subvolume"] += 1
        if any(row[t] is not None for t in ("btime", "mtime", "ctime", "atime")):
            report.add("SILENT times of a folder that Linux makes up", path)
        return
    if kind in ("file", "symlink") and row["size"] != entry["size"]:
        report.add("SILENT size", path, f"{row['size']}, Linux {entry['size']}")
    if row["attributes"] is not None and row["attributes"] != entry["mode"]:
        report.add("SILENT mode", path, f"{row['attributes']:o}, Linux {entry['mode']:o}")
    owner = owner_of(session, row) if path != "/" else None
    if owner is not None and owner != (entry["uid"], entry["gid"]):
        report.add("SILENT owner", path, f"{owner}, Linux {(entry['uid'], entry['gid'])}")
    for name in ("btime", "mtime", "ctime", "atime"):
        ours, theirs = row[name], entry.get(name)
        ours = int(ours) if ours is not None else None
        if ours == theirs or (path == "/" and ours is None):
            continue
        if ours is None and not theirs:
            continue            # a zero time is not a time to cdexp
        if ours is None:
            report.add(f"NOTE no {name}", path, f"Linux {theirs}")
        elif theirs is None:
            report.add(f"NOTE {name} only in cdexp", path, ours)
        elif abs(theirs) > 1 << 63 and float(ours) == float(theirs):    # the index keeps it as a double
            report.add(f"NOTE {name} past 2262, to the microsecond", path, f"{ours}, Linux {theirs}")
        else:
            report.add(f"SILENT {name}", path, f"{ours}, Linux {theirs} (off by {(ours - theirs) / SECOND:.9f} s)")
    if kind == "symlink":
        want = bytes.fromhex(entry["link"])
        if row["link"] is None and not want and "holds only zeros" in (row["ntfs"] or ""):
            report.live["links whose target is only zeros, said"] += 1
        elif row["link"] is None:
            report.add("SILENT no link target", path, f"Linux {want[:80]!r}")
        elif row["link"] not in (shown(want, session.volume.fs_type), want.decode("utf-8", "surrogateescape"),
                                 shown(want, "")):      # "": as the index spells bytes that are not UTF-8 itself
            report.add("SILENT link target", path, f"{row['link'][:80]!r}, Linux {want[:80]!r}")
    if kind == "file" and "sha256" in entry:
        report.live["files read"] += 1
        sha, size, error = content(session, row)
        if error and _damaged_fragment(session.volume, error, entry):
            report.live["files of damaged images that cdexp refuses, and Linux gives only zeros of"] += 1
        elif error:
            report.add("LOUD contents not read", path, error)
        elif sha != entry["sha256"]:
            report.add("SILENT contents", path, f"{size} bytes read of {entry['size']}: another SHA-256")
        elif strict:
            compare_runs(session, report, entry, row, path)
    elif kind == "file" and "read_error" in entry and entry["size"]:
        size, error = content(session, row)[1:]
        if error:
            report.live["files neither Linux nor cdexp reads"] += 1
        else:
            report.add("SILENT contents of a file Linux cannot read", path, f"{size} bytes, Linux errno {entry['read_error']}")
    streams = json.loads(row["streams"] or "{}")
    if entry.get("xattrs") and not streams:
        from cdexp import xattrs                    # (not in the index: `cdexp xattr` reads them)

        found, problems = xattrs.of_entry(session.volume, int(row["ref"])) if "xattrs" in entry else ([], [])
        have = {a["name"].encode("utf-8", "surrogateescape").hex(): a["value"].hex() if a["value"] is not None else None
                for a in found if a["name"] != "system.data"}     # (the end of a small file's contents: Linux lists none)
        report.live["entries whose extended attributes were read"] += 1
        if have != entry["xattrs"] or problems:
            report.add("SILENT extended attributes" if not problems else "LOUD extended attributes", path,
                       f"{have}, Linux {entry['xattrs']} {problems}"[:600])
    elif streams:
        want = {bytes.fromhex(k).decode("utf-8", "surrogateescape"): len(v) // 2 for k, v in entry.get("xattrs", {}).items()}
        if session.volume.fs_type == "jffs2":       # an ACL is given in JFFS2's own form, as cdexp/jffs2.py says
            for name in ("system.posix_acl_access", "system.posix_acl_default"):
                if name in streams and name in want:
                    streams[name] = want[name]
        if streams != want:
            report.add("SILENT extended attributes", path, f"{streams}, Linux {want}")
        else:
            from cdexp import files

            for name, value in entry["xattrs"].items():
                name = bytes.fromhex(name).decode("utf-8", "surrogateescape")
                if session.volume.fs_type == "jffs2" and name.startswith("system.posix_acl_"):
                    continue
                data = b"".join(files.stream(session.volume, session.disk, row, ads=name, size=len(value) // 2))
                if data.hex() != value:
                    report.add("SILENT extended attribute's value", path, name)


def compare_runs(session, report, entry, row, path):
    """Where the file's data is, by its runs and by FIEMAP. On ext and XFS only: FIEMAP's addresses are the volume's."""
    if session.volume.fs_type not in WALKED or entry.get("extents") is None or any(
            e[3] & (INLINE | ENCODED | UNPLACED) for e in entry["extents"]):
        return
    from cdexp import files

    try:
        _, runs, unit = files.open_entry(session.volume, row)
    except Exception as exc:        # noqa: BLE001
        report.add("LOUD runs not read", path, exc)
        return
    block = session.volume.fs.block_size
    size = -(-entry["size"] // block) * block
    want = placed((physical, min(length, size - logical)) for logical, physical, length, flags in entry["extents"]
                  if not flags & UNWRITTEN and logical < size)
    ours = placed((start * unit, count * unit) for start, count in runs if start is not None)
    if ours != want:
        report.add("NOTE runs", path, f"{ours[:6]}, Linux {want[:6]}")


def compare_live(session, report, entries, top="", strict=True):
    """Every entry of a view of Linux's against the index's live ones under `top`."""
    fs_type = session.volume.fs_type
    rows: dict = collections.defaultdict(list)
    for row in session.index.db.execute("SELECT * FROM entries WHERE deleted = 0"):
        if not top or row["path"] == top or row["path"].startswith(top + "/"):
            rows[row["path"][len(top):] or "/"].append(row)
    unread = {p[len(top):] or "/" for p in session.index.unreadable()}
    # a folder under two names: said, its files are listed under one of them
    said = " ".join(json.loads(session.index.meta().get("problems") or "[]"))
    unread |= {p[len(top):] for p in re.findall(r"[(;] ?(/.*?) is also /", said)}
    for entry in entries:
        path = shown_path(entry["path"], fs_type)
        found = rows.get(path)
        report.live["entries"] += 1
        if entry.get("list_error") and path not in unread and strict:
            report.add("NOTE Linux could not list", path, entry["list_error"])
        if not found:
            above = any(path == u or path.startswith(u.rstrip("/") + "/") for u in unread)
            if "error" not in entry:
                report.add("LOUD not listed (its folder is said not to be read, or to have two names)" if above else "SILENT not listed",
                           path, entry.get("mode") and oct(entry["mode"]))
            continue
        row = found[0]
        if len(found) > 1 and "ino" in entry:       # two names shown alike: by inode, where cdexp gives it
            row = next((r for r in found if r["ref"] == entry["ino"]), row)
        found.remove(row)
        if not found:
            del rows[path]
        if "error" not in entry:
            if fs_type in WALKED and row["ref"] != entry["ino"]:
                report.add("SILENT inode", path, f"{row['ref']}, Linux {entry['ino']}")
            compare_entry(session, report, entry, row, path, strict)
    for path, left in rows.items():
        for row in left:
            report.add("SILENT listed, not in Linux", path, row["kind"])


# -- deleted files ---------------------------------------------------------------------------------------------------

class Volume:
    """The image's bytes by the address FIEMAP gave: the volume's own, or on Btrfs a logical one."""

    def __init__(self, session):
        self.fh = session.volume.fh
        if session.volume.fs_type == "btrfs":
            self.fh = session.volume.fs.fs._logical_fh

    def read(self, extents, size) -> bytes | None:
        """A file's bytes from its extents as they were; None where FIEMAP could not place it."""
        out = bytearray(size)
        for logical, physical, length, flags in extents:
            if flags & (ENCODED | UNPLACED | INLINE):
                return None
            length = min(length, size - logical)
            if flags & UNWRITTEN or length <= 0:
                continue
            self.fh.seek(physical)
            data = self.fh.read(length)
            out[logical:logical + len(data)] = data
        return bytes(out)


def state_of(volume, gone) -> str:
    """intact, overwritten, or why it is not known, of a deleted file's own blocks."""
    if not gone["size"]:
        return "empty"
    extents = gone.get("extents")
    if not extents:
        return "holes only" if gone.get("extents") == [] else "not placed"
    if gone["size"] > 256 << 20:
        return "too large"
    if any(e[3] & INLINE for e in extents):
        return "inline"
    if any(e[3] & UNPLACED for e in extents):
        return "never written"
    try:
        data = volume.read(extents, gone["size"])
    except Exception:       # noqa: BLE001 - Btrfs: a chunk since removed
        return "not placed"
    if data is None:
        return "compressed"
    return "intact" if hashlib.sha256(data).hexdigest() == gone["sha256"] else "overwritten"


def analysis(name, session):
    from cdexp import ops

    options = SimpleNamespace(no_hash=False)
    result = getattr(ops, "run_" + name.replace("-", "_"))(session, options, lambda *_: None)
    return list(result.rows), result


def same_file(rows, gone, field="created"):
    """The rows of this inode that are this file: by its creation time where both have one."""
    these = [r for r in rows if r["inode"] == gone["ino"]]
    if gone.get("btime") is not None and any(r[field] for r in these):
        return [r for r in these if ns_of(r[field]) == gone["btime"]]
    return these


def judge_name(report, gone, said, flagged, path):
    """A recovered path against the last one and the ones before; a folder may be given by the path it has now."""
    said, true = spelled(said), true_path(gone["path"])
    names = {p.rsplit("/", 1)[1] for p in gone["paths"]}
    name = said.rsplit("/", 1)[1]
    if said == true:
        report.deleted[f"{report.tool}: name right" + (", though flagged" if flagged else "")] += 1
    elif said in gone["paths"]:
        same = name == true.rsplit("/", 1)[1]
        report.deleted[f"{report.tool}: name right, its folder by another of its paths" if same else f"{report.tool}: name a former one"] += 1
        if not same and not flagged:
            report.add(f"NOTE {report.tool}: a former name", path, said)
    elif re.search(r"/?\((deleted )?directory", said) and name in names:
        report.deleted[f"{report.tool}: name right, folder unknown"] += 1
    elif flagged:
        report.deleted[f"{report.tool}: name wrong, flagged"] += 1
    else:
        report.deleted[f"{report.tool}: name wrong"] += 1
        report.add(f"SILENT {report.tool}: folder of the name" if name in names else f"SILENT {report.tool}: name", path, said)


def judge_time(report, path, name, said, true, note="", older=False):
    """`older`: the row says it is from an earlier copy of the inode, so an earlier time is what it says."""
    if said is None or true is None:
        return
    said = ns_of(said)
    if older and said != true:              # (earlier or later: `utime` sets a time back too)
        report.deleted[f"{report.tool}: {name} of an earlier copy, which the row says"] += 1
    elif said != true:
        report.deleted[f"{report.tool}: {name} wrong"] += 1
        report.add(f"SILENT {report.tool}: {name}", path, f"{said}, was {true} (off by {(said - true) / SECOND:.3f} s) {note}")
    else:
        report.deleted[f"{report.tool}: {name} right"] += 1


def prepared(result):
    """The record of the deleted files, each with every path it had, those of its other hard links too."""
    links = collections.defaultdict(list)
    for name in result["names_gone"]:
        links[name["dev"], name["ino"]].append(name)
    since: dict = {}                    # when the inode's file before this one was deleted
    held = {(n["dev"], n["ino"]) for n in result["names_gone"] if n.get("held")}
    for gone in result["deleted"]:
        gone["held"] = gone["held"] or (gone["dev"], gone["ino"]) in held      # opened as another of its names went
        key, renames = (gone["dev"], gone["ino"]), result["renames"]
        gone["paths"] = paths_over_time(gone["path"], gone["when"], renames).union(*(
            paths_over_time(n["path"], n["when"], renames) for n in links[key]
            if since.get(key, n["when"]) <= n["when"] <= gone["when"]))
        since[key] = gone["when"]
    return result["deleted"]


def ext_deleted(session, report, result):
    """ext-deleted's rows against the record."""
    prepared(result)
    rows, _ = analysis("ext-deleted", session)
    volume = Volume(session)
    last = {}
    for gone in result["deleted"]:
        last[gone["ino"]] = gone            # the inode's last file: its main row
    claimed = set()
    # a deleted folder is freed only when the last open file that was in it is closed
    held = [(p, g["when"]) for g in result["deleted"] if g["held"] for p in g["paths"]]
    for gone in result["deleted"]:
        path = printable_path(gone["path"])
        kind = kind_of(gone["mode"])
        kept = gone["held"] or kind == "dir" and any(p.startswith(d + "/") and w <= gone["when"]
                                                     for p, w in held for d in gone["paths"])
        report.deleted[f"{report.tool}: {kind}s deleted"] += 1
        if gone.get("generation") is not None:      # which file a row is of, also where no creation time says it: on a
            #                                         volume cut off, the last file may never have reached the disk
            mine = [r for r in rows if r["inode"] == gone["ino"] and r["generation"] == gone["generation"]]
        else:                               # a symbolic link, a special file
            known = {g["generation"] for g in result["deleted"] if g["ino"] == gone["ino"] and g.get("generation") is not None}
            mine = [r for r in same_file(rows, gone) if r["generation"] not in known and (gone.get("btime") is not None or
                    (r["earlier_file"] is not None) == (last[gone["ino"]] is not gone))]
            if gone.get("btime") is None and (last[gone["ino"]] is not gone or not kept and any(
                    r["deleted"] and abs(ns_of(r["deleted"]) - gone["when"]) > 2 * SECOND for r in mine)):
                mine = []                   # no creation time: an earlier file's rows cannot be told apart
        state = state_of(volume, gone) if kind == "file" else None
        if kind == "file" and gone["size"]:
            report.deleted[f"{report.tool}: files with data"] += 1
            report.deleted[f"{report.tool}: files with data: blocks {state}"] += 1
        right = False
        for row in mine:
            claimed.add(id(row))
            if row["likely_name"] is not None and row["parent_dir"] is not None:
                judge_name(report, gone, row["parent_dir"].rstrip("/") + "/" + row["likely_name"],
                           row["likely_basis"] in ("only-name-in-slack-now", "only-name-after-deletion"), path)
            for name, key in (("modified", "mtime"), ("accessed", "atime"), ("created", "btime")):
                if name == "accessed" and kind == "symlink" and row[name] and \
                        0 <= gone["when"] - ns_of(row[name]) < SECOND:
                    continue                # the guest read the link for its record, just before it deleted it
                judge_time(report, path, name, row[name], gone.get(key), older=name != "created" and
                           row["earlier_file"] is not None or name == "modified" and row["modified_from"] is not None)
            if row["deleted"] and not kept:               # one held open is freed when it is closed
                off = abs(ns_of(row["deleted"]) - gone["when"])
                if off > 2 * SECOND:
                    report.add(f"SILENT {report.tool}: deletion time", path, f"off by {off / SECOND} s")
            if kind == "symlink" and row["link_target"] is not None:
                if row["link_target"] == printable(bytes.fromhex(gone["link"])):
                    report.deleted[f"{report.tool}: link target right"] += 1
                else:
                    report.add(f"SILENT {report.tool}: link target", path, row["link_target"][:100])
            if kind != "file":
                continue
            size = row["earlier_size"] if row["earlier_size"] is not None and row["extents_zeroed"] else row["size"]
            if size is not None and size != gone["size"]:
                report.deleted[f"{report.tool}: size wrong"] += 1
                older = any(size == s for _, s, _ in gone["history"])
                if (row["recovery"] or "").startswith("an older state of the file"):
                    report.deleted[f"{report.tool}: size of an older state, which the row says"] += 1
                    size = None
                if size is not None:
                    report.add(f"SILENT {report.tool}: size" + (", an earlier state's" if older else ""), path,
                               f"{size}, was {gone['size']}; {row['recovery']}")
            if not row["data_runs"]:
                continue
            fh, data = session.volume.fh, bytearray()
            for run in row["data_runs"].split(";"):
                at, length = map(int, run.split("+"))
                fh.seek(at)
                data += fh.read(length)
            if row["sha256"] not in (None, hashlib.sha256(data).hexdigest()):
                report.add(f"SILENT {report.tool}: SHA-256 is not that of data_runs", path)
            right |= judge_content(report, gone, bytes(data), (row["recovery"] or "").startswith(("recoverable", "inline")),
                                   path, row["recovery"], state)
        if kind == "file" and gone["size"] and not right and state == "intact":
            report.deleted[f"{report.tool}: not found though its blocks are intact"] += 1
    for row in rows:
        if id(row) not in claimed:
            report.deleted[f"{report.tool}: rows of no recorded file"] += 1
            if row["sha256"] and row["recovery"].startswith("recoverable") and row["size"]:
                report.add(f"NOTE {report.tool}: a row of no recorded file", row["likely_name"], (row["inode"], row["created"]))


def slack_names(session, report, result):
    """The deleted names `ls` adds to a live folder's entries (cli.slack_entries): a size or time shown as the name's own
    must be of a file that had that name, and the inode's last holder may be another."""
    from cdexp import cli, extdeleted

    if (fs_type := session.volume.fs_type) not in cli.SLACK_FS:
        return
    layout = extdeleted.Layout(session.volume.fs) if fs_type == "ext" else None
    clamped = fs_type == "xfs" and "bigtime=1" not in result["mkfs"][0]
    by_inode = collections.defaultdict(list)
    for gone in result["deleted"]:
        by_inode[gone["ino"]].append(gone)
    for folder in session.index.db.execute("SELECT * FROM entries WHERE kind = 'dir' AND deleted = 0").fetchall():
        for row in cli.slack_entries(session.volume, dict(folder))[0]:
            extra = json.loads(row["ntfs"])
            number, fields = extra["inode"], extra.get("inode_fields")
            own = [row[c] for c in ("size", "btime", "mtime", "ctime", "atime")] != [None] * 5
            report.deleted["ls: deleted names"] += 1
            if not own and not fields:
                report.deleted["ls: names with nothing of an inode's"] += 1
                continue
            if layout:
                now = layout.read_inode(number)["generation"]
                holder = [g for g in by_inode[number] if g.get("generation") == now]
            else:
                changed = row["ctime"] if row["ctime"] is not None else ns_of(fields["changed"])
                holder = [g for g in by_inode[number] if g.get("generation") is not None and abs(changed - (min(
                    g["when"], ((1 << 31) - 1) * SECOND) if clamped else g["when"])) < 2 * SECOND]
            if not holder:
                report.deleted["ls: names on an inode whose last file is not in the record"] += 1
                continue
            right = any(spelled(row["path"]) in g["paths"] for g in holder)
            report.deleted[f"ls: the inode's last file {'had' if right else 'did not have'} the name, its size or times "
                           f"given as {'the name' if own else 'the inode'}'s"] += 1
            if own and not right:
                report.add("SILENT ls: another file's size or times as a deleted name's own", row["path"],
                           f"inode {number}, last {printable_path(holder[-1]['path'])}")


def judge_content(report, gone, data, unflagged, path, said, state) -> bool:
    """`data`: the bytes cdexp gives for the file (or where it says they are)."""
    if hashlib.sha256(data).hexdigest() == gone["sha256"]:
        report.deleted[f"{report.tool}: content right" if unflagged else f"{report.tool}: content right, though flagged"] += 1
        return True
    if not unflagged:
        report.deleted[f"{report.tool}: content wrong, flagged"] += 1
        return False
    # Every block one the file had at that place, in its last state or an earlier one: an older state, or a mix
    states = [gone["blocks4k"], *(b for _, _, b in gone["history"])]
    mine = [zlib.crc32(data[at:at + 4096]) for at in range(0, min(len(data), 4 << 20), 4096)]
    last = len(mine) - 1
    whole = [any(i < len(b) and b[i] == crc for b in states) or not any(data[i * 4096:i * 4096 + 4096])
             for i, crc in enumerate(mine)]
    if any(hashlib.sha256(data).hexdigest() == s for s, _, _ in gone["history"]) or all(whole[:last]) and last > 0:
        report.deleted[f"{report.tool}: content of an earlier state, no warning"] += 1
        report.add(f"SILENT {report.tool}: content of an earlier state", path, f"{len(data)} bytes, was {gone['size']}; {said}")
    else:
        report.deleted[f"{report.tool}: content wrong, no warning"] += 1
        report.add(f"SILENT {report.tool}: content", path,
                   f"blocks {state}, {len(data)} bytes, was {gone['size']}, {whole.count(False)} of {len(whole)} blocks "
                   f"another's: {said}")
    return False


def _xfs_extents(text):
    out = []
    for part in (text or "").split("; "):
        if found := re.fullmatch(r"(\d+)\+(\d+)@(\d+)( unwritten)?", part):
            out.append((int(found[1]), int(found[2]), int(found[3]), bool(found[4])))
    return out


def _xfs_bytes(fh, block, extents, size):
    data = bytearray(size)
    for at, count, place, unwritten in _xfs_extents(extents):
        want = min(count * block, size - at * block)
        if want > 0 and not unwritten:
            fh.seek(place)
            got = fh.read(want)
            data[at * block:at * block + len(got)] = got
    return bytes(data)


def xfs_deleted(session, report, result):
    """xfs-deleted's rows, and xfs-log's last copy of each inode, against the record."""
    prepared(result)
    volume, fh, block = Volume(session), session.volume.fh, session.volume.fs.block_size
    rows, _ = analysis("xfs-deleted", session)
    logged, _ = analysis("xfs-log", session)
    copies = collections.defaultdict(list)
    for r in logged:
        if r["item"] == "inode" and r["mode"] != "0" and r["inode_now"] != "in use, the same file":
            copies[r["inode"]].append(r)
    v5 = session.volume.fs.version == 5
    last = {g["ino"]: g for g in result["deleted"]}
    for gone in result["deleted"]:
        path = printable_path(gone["path"])
        kind = kind_of(gone["mode"])
        report.deleted[f"{kind}s deleted"] += 1
        state = state_of(volume, gone) if kind == "file" else None
        if kind == "file" and gone["size"]:
            report.deleted["files with data"] += 1
            report.deleted[f"files with data: blocks {state}"] += 1
        right = False
        report.tool = "xfs-deleted"
        for row in [r for r in rows if r["inode"] == gone["ino"] and r["extents"]]:
            if gone.get("generation") is not None:
                if row["generation"] != gone["generation"]:
                    continue
            elif v5 and ns_of(row["created"]) != gone["btime"] or not v5 and last[gone["ino"]] is not gone:
                continue
            for said in (row["names"] or "").split(" | "):
                if said:
                    judge_name(report, gone, said.split(" (a freed entry")[0], " (a freed entry" in said, path)
            for name, key in (("modified", "mtime"), ("accessed", "atime")):
                judge_time(report, path, name, row[name], gone.get(key))
            # without bigtime Linux keeps the last second there is, once the clock is past 2038
            when = gone["when"] if "bigtime=1" in result["mkfs"][0] else min(gone["when"], ((1 << 31) - 1) * SECOND)
            if not gone["held"] and abs(ns_of(row["deleted"]) - when) > 2 * SECOND:
                report.add("SILENT xfs-deleted: deletion time", path, f"{row['deleted']}, was {gone['when']}")
            if kind != "file":
                continue
            size = gone["size"]
            if row["size_up_to"] < size and state != "holes only" and row["blocks_state"].startswith("free now (") \
                    and not row["note"]:
                report.add("SILENT xfs-deleted: extents end before the size", path, f"{row['size_up_to']} of {size}")
            if size:
                right |= judge_content(report, gone, _xfs_bytes(fh, block, row["extents"], size),
                                       row["blocks_state"].startswith("free now (") and not row["note"],
                                       path, "xfs-deleted: " + row["blocks_state"] + " " + row["extents"], state)
        report.tool = "xfs-log"
        known = gone.get("generation") is not None      # else (not a file or folder) by what was there last by then
        mine = [r for r in copies[gone["ino"]] if (r["generation"] == gone["generation"] if known else
                                                   (not v5 or ns_of(r["created"]) == gone["btime"]) and
                                                   r["kind"] not in ("file", "dir") and
                                                   ("bigtime=1" in result["mkfs"][0] or gone["when"] < ((1 << 31) - 1) * SECOND) and  # else alike
                                                   ns_of(r["changed"]) <= gone["when"] + SECOND)]
        if mine and (known or v5 or last[gone["ino"]] is gone):
            row = mine[-1]
            for said in (row["names"] or "").split(" | "):
                if said:
                    judge_name(report, gone, said.split(" (a freed entry")[0], " (a freed entry" in said, path)
            if kind == "file" and row["extents"] and row["size"] and "not committed" not in row["state"]:
                data = _xfs_bytes(fh, block, row["extents"], row["size"])
                if row["sha256"] and hashlib.sha256(data).hexdigest() != row["sha256"]:
                    report.add("SILENT xfs-log: SHA-256 is not that of the extents", path)
                right |= judge_content(report, gone, data, (row["blocks_state"] or "").startswith("free now (") and
                                       "; modified again after this copy" not in row["blocks_state"],
                                       path, f"xfs-log {row['lsn']}: size {row['size']} {row['extents']} {row['blocks_state']}", state)
        if kind == "file" and gone["size"] and not right and state == "intact":
            report.deleted["not found though its blocks are intact"] += 1


def btrfs_deleted(session, report, result):
    """Btrfs: cdexp lists only deleted subvolumes not yet cleaned up; every other deleted file is a gap."""
    volume = Volume(session)
    for gone in result["deleted"]:
        kind = kind_of(gone["mode"])
        report.deleted[f"{kind}s deleted"] += 1
        if kind == "file" and gone["size"]:
            state = state_of(volume, gone)
            report.deleted["files with data"] += 1
            report.deleted[f"files with data: blocks {state}"] += 1
            report.deleted["not found though its blocks are intact"] += state == "intact"
    indexed_deleted(session, report, result)


def indexed_deleted(session, report, result):
    """Deleted entries of the index (a reader that lists its deleted files itself), by path."""
    shas = collections.defaultdict(set)
    for gone in result["deleted"] + [e for s in result["gone_subvolumes"] for e in s["entries"]]:
        if "sha256" in gone:
            shas[gone["ino"]].add(gone["sha256"])
    known = {s for these in shas.values() for s in these} | {
        s for g in result["deleted"] for s, _, _ in g["history"]} | {
        e["sha256"] for e in [*result.get("view", ()), *result.get("top_view", ())] if "sha256" in e}
    for row in session.index.db.execute("SELECT * FROM entries WHERE deleted = 1 AND kind = 'file'").fetchall():
        report.deleted["rows"] += 1
        sha, _, error = content(session, row)
        if error:
            report.deleted["content refused"] += 1
        elif sha in known or not row["size"]:
            report.deleted["content right"] += 1
        else:
            report.deleted["content wrong, no warning"] += 1
            report.add("SILENT deleted: content", row["path"], f"no deleted file held these {row['size']} bytes")


def log_deleted(session, report, result):
    import deleted_more

    deleted_more.compare(session, report, result)


DELETED = {"ext-deleted": ext_deleted, "xfs-deleted": xfs_deleted, "btrfs": btrfs_deleted, "f2fs-deleted": log_deleted,
           "reiserfs-deleted": log_deleted, "jffs2": log_deleted}


def compare(result, image) -> dict:
    import filesystems

    report = Report()
    fs = filesystems.FILESYSTEMS[result["fs"]]
    if "view" not in result:
        report.add("NOTE Linux could not mount it", "/", result.get("kernel_said") or result.get("view_error"))
        return {"differences": report.differences, "live": dict(report.live), "deleted": dict(report.deleted)}
    session = None
    try:
        try:
            session, logged = open_session(image)
        except (Exception, SystemExit) as exc:      # noqa: BLE001
            report.add("LOUD not opened", "/", f"{type(exc).__name__}: {exc}")
            return {"differences": report.differences, "live": dict(report.live), "deleted": dict(report.deleted)}
        view = result["view"]
        if result["fs"] == "btrfs":
            compare_btrfs(session, report, result)
        else:
            compare_live(session, report, view, strict=result["ending"] != "cut")
            if fs.hidden:
                report.differences[:] = [d for d in report.differences if d[0] != "SILENT listed, not in Linux" or
                                         not any(d[1] == h or d[1].startswith(h + "/") for h in fs.hidden)]
        said = [line for line in logged if "warning" in line or "note:" in line]
        if result["ending"] == "cut" and "replayed" in result and _views_differ(view, result["replayed"]):
            report.live["cut off, and the log holds newer files"] += 1
            if not any("journal" in line or "log" in line for line in said):
                report.add("NOTE a log to replay changes what Linux shows, and indexing does not say so", "/")
        if result["ending"] == "cut" and result["fs"].startswith(("ext", "xfs")):
            compare_replayed(session, report, result, image)
        if result["fs"].endswith("-journal"):         # made on the host: no file was deleted by the guest
            return {"differences": report.differences, "live": dict(report.live), "deleted": dict(report.deleted)}
        DELETED.get(fs.analysis or fs.name, indexed_deleted)(session, report, result)
        slack_names(session, report, result)
    finally:
        if session is not None:
            session.close()
    return {"differences": report.differences, "live": dict(report.live), "deleted": dict(report.deleted)}


def compare_replayed(session, report, result, image) -> None:
    """0@replayed (cdexp/replayed.py) against Linux after its replay; and none where Linux refuses to replay."""
    from cdexp import replayed

    try:
        view, why = replayed.view_of(session.volume), None
    except replayed.NoReplay as exc:
        view, why = None, exc
    if "replayed" not in result:
        report.live["no replay by Linux"] += 1
        if view is not None and "error" not in str(result.get("replayed_error")):
            report.add("NOTE Linux gave no view after the replay, cdexp does", "/", result.get("replayed_error"))
        return
    if view is None:
        report.live["no replayed view"] += 1
        if not why.nothing:
            report.add("NOTE no replayed view, though Linux mounts it", "/", why)
        return
    if view.replay.left_out:
        report.live["replayed views with something left out"] += 1
        return
    other, _ = open_session(image, "0@replayed")
    found, dated = Report(), {}
    if session.volume.fs_type == "ext" and "cut" in result:     # the replay of a fast commit gives the time of the mount
        whole = session.volume.fs.sb.s_inode_size == 128        # such an inode has whole seconds
        cut = result["cut"] // SECOND * SECOND if whole else result["cut"]
        for entry in result["replayed"]:
            for name in ("mtime", "ctime"):
                if (entry.get(name) or 0) >= cut:
                    dated[printable_path(entry["path"])] = entry["ino"]
                    entry[name] = None
        fewest = view.replay.fast_undated               # a file on the orphan list that Linux cuts gets that time too
        if not whole and not fewest <= len(set(dated.values())) <= fewest + len(view.replay.orphans):
            report.add("SILENT replayed: how many files have the time of the mount", "/",
                       f"{view.replay.fast_undated}, in Linux {len(set(dated.values()))}: {sorted(dated)}")
    compare_live(other, found, result["replayed"], strict=False)
    other.close()
    report.live["replayed views compared"] += 1
    report.live["replayed views with fast commits"] += bool(getattr(view.replay, "fast_commits", 0))
    for what, path, detail in found.differences:
        if path in dated and what in ("NOTE mtime only in cdexp", "NOTE ctime only in cdexp"):
            continue
        report.add(what.replace(" ", " replayed: ", 1), path, detail)


def _views_differ(a, b) -> bool:
    def facts(view):
        return {(e["path"], e.get("size") if not stat.S_ISDIR(e.get("mode", 0)) else 0, e.get("sha256"), e.get("mtime"))
                for e in view}
    return facts(a) != facts(b)


def compare_btrfs(session, report, result):
    """The default subvolume at /; what it does not lead to is under /(subvolume N), the top level (5) among it."""
    default = result["view"]
    extra = [r["path"] for r in session.index.db.execute(
        "SELECT path FROM entries WHERE parent_path = '/' AND name LIKE '(%subvolume %' AND kind = 'dir'")]
    paths = getattr(session.volume.fs, "subvolume_paths", {})
    aside = {p for oid, p in paths.items() if p in extra and re.fullmatch(r"/\((deleted )?subvolume \d+\)( #\d+)?", p)}
    rows = session.index
    top = paths.get(5)
    if result.get("top_view") and top and top != "/":
        # the top level is listed aside; the default is one of its folders, which cdexp lists once, at /
        report.live["another default subvolume"] += 1
        inside = {e["path"] for e in default}
        at_default = _default_path(result, session)
        rest = [e for e in result["top_view"] if at_default is None or not (
            e["path"].startswith(at_default + "2f"))]
        _compare_part(session, report, default, "", aside)
        _compare_part(session, report, rest, top, set())
        del inside
    else:
        _compare_part(session, report, default, "", aside)
    del rows


def _default_path(result, session):
    """The default subvolume's path from the top level, as hex: the folder whose root has the default view's own
    times and inode (256), found by its birth time and change time."""
    root = result["view"][0]
    found = [e["path"] for e in result["top_view"] if e.get("ino") == 256 and e["path"] and
             all(e.get(k) == root.get(k) for k in ("btime", "ctime", "mtime", "mode"))]
    if len(found) > 1:              # snapshots of one moment: the one cdexp says it is, if it is among them
        fs = session.volume.fs
        said = true_path(fs.subvolume_path(fs.fs.default_subvolume.objectid).encode("utf-8", "surrogateescape").hex())
        return next((p for p in found if true_path(p) == "/" + said.lstrip("/")), found[0])
    return found[0] if found else None


def _compare_part(session, report, entries, top, aside):
    before = len(report.differences)
    compare_live(session, report, entries, top)
    if aside:       # the subvolumes listed aside are not in this view, which is right
        kept = [d for d in report.differences[before:] if not (
            d[0] == "SILENT listed, not in Linux" and any(d[1] == a or d[1].startswith(a + "/") for a in aside))]
        report.differences[before:] = kept
