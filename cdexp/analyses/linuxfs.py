"""Linux file-system recovery analyses, moved from ops.py with no change of behaviour (the owner's lifecycle choice of 2026-12-19: ops.py split into a module per analysis, a group at a time): ext-deleted, ext-journal, xfs-deleted, xfs-log, reiserfs-deleted and f2fs-deleted. ops re-exports their names."""

from __future__ import annotations

from .. import bulkhash
from .. import ops as _ops

from .. import cli
from .. import rawread
from ..account import NOT_READ, named
from ..onlyzeros import ONLY_ZEROS, Zeros
from ..replayed import refuse_deleted
from ..unread import failed_because, needed, unanswered
from collections import Counter
import bisect
import collections
import fnmatch
import itertools
import json
import struct
import uuid
from ..ops import (COMPAT_HAS_JOURNAL, EXT_DELETED_COLUMNS, EXT_JOURNAL_COLUMNS, F2FS_DELETED_COLUMNS, JOURNAL_DEV, MAX_BITMAP_CHECKS, MAX_DIR_READ, MAX_HOLDER_LOOKUPS, MAX_NOW_NAME_BYTES, MAX_PARENT_DIRS, MAX_PARENT_RUNS, REISERFS_DELETED_COLUMNS, Result, XFS_ATTRIBUTE_BYTES, XFS_DELETED_COLUMNS, XFS_FTYPE_MODES, XFS_FTYPE_NAMES, XFS_HASH_MAX, XFS_LOG_COLUMNS, _counting_unread, _csv_line, _ext_layout, _jsonl, _ns_text, _run_columns, _simple_result, unread_in_runs, xfs_file_bytes)


# What ext-deleted, xfs-deleted and xfs-log say of the blocks of a deleted file that are free now. The first two are
# given with a SHA-256, which is of what the blocks hold now; blocks another file had since, or has now, get none.
WHILE_FREE = "(they may still have been overwritten while free)"
CHANGED_AFTER = "and the file may have been changed after this copy"        # in the transaction of its deletion
FREE_NOW = f"free now {WHILE_FREE[:-1]}, {CHANGED_AFTER})"
HASH_MEANS = ("a SHA-256 here is of what the blocks hold now: one that is a known file's shows that they hold that file's "
              "contents; one that matches nothing does not show that the deleted file was unknown, as it may be of "
              "another file's data or of an earlier state")
XFS_FREED_ENTRY = "perhaps an earlier file with this number"        # a name whose file is not known (xfs-log, xfs-deleted)
EXT_SLACK_BASIS = "by the inode number only: a name can be an earlier file's with this number"     # ext-deleted's names_now
NOT_COMPARED = "not known: too many blocks to compare with those of the others"     # reiserfs-deleted's reused_by: no hash
NOT_ITS_BLOCKS = "not known to be the file's blocks"             # what is there now may be another deleted file's: no hash
FREE_USED_AGAIN = "free now, but used again later in the "         # log or journal (as metadata: ...)


def run_xfs_deleted(session, opts, log) -> Result:
    """XFS: deleted files from free inodes that still hold their extent records (xfsdeleted.py), named from the
    entries left in directory blocks; each with its times, old extents, whether those blocks are still free, and for
    free ones the data's type and SHA-256. No file is extracted."""
    import hashlib

    from .. import filetype, xfsdeleted as X

    volume = session.volume
    if volume.fs_type != "xfs":
        raise SystemExit("xfs-deleted works on XFS volumes only")
    refuse_deleted(volume, "xfs-deleted")
    fs = volume.fs
    geo = X.Geometry(fs.sb)
    hashing = not getattr(opts, "no_hash", False)
    notes: list = []
    log("reading the inode B+trees")
    found = {}
    for number, info in X.scan(fs, geo, notes, log):
        found[number] = info
        if len(found) >= X.MAX_DELETED:
            notes.append(f"more than {X.MAX_DELETED} deleted inodes: the rest not read")
            break
    # freeing an inode adds one to its generation
    unscanned = ", or was not read (the notes say of which allocation groups)" if any(
        "its inode B+tree not read" in note for note in notes) else ""
    log(f"{len(found)} deleted inode(s) with extents; checking them against the log")
    with needed():              # the log says which list of extents was a file's last, and what is not in it is told too
        logged = _xfs_last_logged(session, {(n, (i["generation"] - 1) & 0xFFFFFFFF) for n, i in found.items()}, notes,
                                  log) if found else None
    logged, logged_names, later = logged or (None, {}, set())
    log("reading the free space and directories")
    free = X.free_map(fs, geo, notes)
    names: dict = {}            # inode -> [(name, path, directory, its generation)]; low 32 bits -> the same where the high bits were overwritten
    low_names: dict = {}
    loose: list = []
    not_given: list[str] = []
    damaged: list[str] = []
    for row in session.index.db.execute("SELECT path, ref FROM entries WHERE kind = 'dir' AND deleted = 0 AND "
                                        "ref IS NOT NULL"):
        try:
            node = fs.get_inode(row["ref"])
            folder = row["ref"], node.inode.di_gen
            if node.inode.di_format not in (2, 3):          # short-form directories keep no freed names
                continue
            stream = node.open()
            data = stream.read(X.MAX_DIR_BYTES)
        except Exception as exc:
            (not_given if unanswered(exc) else damaged).append(cli._printable(row["path"]))
            continue
        for at in range(0, len(data), geo.dir_block):
            if len(loose) >= X.MAX_NAMES:
                break
            for entry in X.freed_names(data[at:at + geo.dir_block], geo):
                if len(loose) >= X.MAX_NAMES:
                    break
                path = (row["path"].rstrip("/") + "/" + cli._printable(
                    entry["name"].decode("utf-8", "surrogateescape")))
                if entry["inode"] is not None:
                    names.setdefault(entry["inode"], []).append((entry["name"], path, *folder))
                else:
                    low_names.setdefault(entry["inode_low32"], []).append((entry["name"], path, *folder))
                loose.append((entry, path, folder))
        if len(loose) >= X.MAX_NAMES:
            notes.append(f"more than {X.MAX_NAMES} freed names: the rest of the directories not read")
            break
    for folders, reason in ((not_given, NOT_READ), (damaged, "not readable")):
        if folders:
            notes.append(f"{len(folders)} folder(s) {reason}, so the deleted names left in them are missing here: "
                         f"{named(folders)}")

    def text_of(extents):
        return "; ".join(f"{fb}+{c}@{geo.fsb_to_byte(fsb)}{' unwritten' if u else ''}" for fb, fsb, c, u in extents)

    def whose(number, generation):
        """(the names of the file that was this generation of the inode, those left in folders that the log has only for
        another): a name the log has for it, by the folder's entry or else by the log's path; and one the log has for no
        file, flagged. The inode number alone does not say which file's a name was."""
        known = logged_names.get(number, {})
        own = known.get(generation, [])
        others = [pair for g, pairs in known.items() if g != generation for pair in pairs]
        left = names.get(number, []) + low_names.get(number & 0xFFFFFFFF, [])

        def among(entries):     # the same name in another folder is another name, unless the log does not know its folder
            exact = {(name, d, g) for name, _, d, g in entries} | {(name, d) for name, _, d, g in entries if g is None}
            anywhere = {name for name, _, d, _ in entries if d is None}
            return lambda e: (e[0], *e[2:]) in exact or (e[0], e[2]) in exact or e[0] in anywhere
        is_own, is_others = among(own), among(others)
        called = {e[0] for e in left}
        out = [e[1] for e in own if e[2] is not None or e[0] not in called]     # the log's path: the folder's then
        placed = {e[0] for e in own if e[2] is not None}
        out += [e[1] for e in left if is_own(e) and e[0] not in placed]
        out += [f"{e[1]} (a freed entry: {XFS_FREED_ENTRY})" for e in left if not is_own(e) and not is_others(e)]
        return list(dict.fromkeys(out)), {e for e in left if not is_own(e) and is_others(e)}

    def data_reader(extents):
        return lambda offset, length: xfs_file_bytes(fs.fh, geo, extents, offset, length)

    def rows(result):
        counts: Counter = Counter()
        matched = set()
        found_low: dict = {}
        for n in found:
            found_low.setdefault(n & 0xFFFFFFFF, []).append(n)
        hashed = {"any": False}
        lists = {}                  # a deleted inode: (its blocks as its row gives them, whether the log's list was read)
        claims = _XfsLogClaims(geo)
        for number, info in found.items():
            last, readable = (logged or {}).get((number, (info["generation"] - 1) & 0xFFFFFFFF)), True
            extents = info["extents"]
            if last is not None and last["extents"] and last["extents"] != text_of(extents):
                try:
                    extents = X.parse_extents(last["extents"], geo)
                except ValueError:
                    readable = False
            lists[number] = extents, readable
            # one with no time can have been the last: it counts as later than each of the others
            claims.add(info["changed"] if info["changed"] is not None else 1 << 127, number, extents)
        claims.done()
        shown: set = set()          # (inode, name) of the entries the log has for another file than the deleted one
        for number, info in sorted(found.items()):
            # Freeing an inode leaves its list of extents as it was last written in place, which may be before the
            # file's last changes, or an earlier file's of the same number: the log has the last list, where it
            # still holds the file.
            said, reused = [], None
            generation = (info["generation"] - 1) & 0xFFFFFFFF
            last = (logged or {}).get((number, generation))
            if last is not None and last["extents"]:
                reused = last["reused"]
                if not lists[number][1]:
                    last = None
                elif last["extents"] != text_of(info["extents"]):
                    info = {**info, "extents": lists[number][0]}
                    said.append("the extents are the log's last list for it: the one left in the inode is older, "
                                "or an earlier file's")
            if last is None or not last["extents"]:
                said.append("the log does not hold its list of extents: this one is as last written in the inode, "
                            "which may be older than the file's end, or an earlier file's with this inode number")
            blocks = sum(c for _, _, c, _ in info["extents"])
            span = max((fb + c for fb, _, c, _ in info["extents"]), default=0)    # to its last block, holes in it
            if last is not None and (last["size"] or 0) > span * geo.block_size:
                said.append(f"the log's last copy of the file gives {last['size']} bytes, more than these extents reach: "
                            f"the rest was a hole, or in extents not found")
            if last is not None and last["modified"] and info["modified"] and \
                    last["modified"].rstrip("Z") < _ns_text(info["modified"]).rstrip("Z"):      # 7 digits or 9
                said.append(f"modified again after the log's last copy of it ({last['modified']})")
            state = X.block_state(info["extents"], geo, free)
            counts["not read" if state == NOT_READ else state if not reused or state != "free" else "used again"] += 1
            if state == NOT_READ:
                pass
            elif state != "free":
                said.append("some or all of its blocks were reused: what is there now may be another file's")
            elif reused:
                state = reused
                said.append("its blocks are free now, but the log shows another use of them after this file: what is there "
                            "may be of that")
            else:
                # another deleted file that names them, deleted at the same time or later, can have had them last
                state, gone = FREE_NOW, info["changed"]
                other = claims.reused(info["extents"], gone - 1 if gone is not None else -(1 << 127), number)
                if other is not None:
                    state = (f"{NOT_ITS_BLOCKS}: they are free now, and inode {other}, a file deleted "
                             f"{_ns_text(found[other]['changed']) or 'at a time not known'}, names some of them too")
                    counts["free"] -= 1
                    counts["named by another too"] += 1
                elif claims.exhausted:
                    state = f"{NOT_ITS_BLOCKS}: they are free now, and were not compared with those that other deleted files name (too many)"
                    counts["free"] -= 1
                    counts["not compared"] += 1
            if number in later:
                said.append("the log, not replayed yet, has a later file with this inode number: this is one before it")
            these, others = whose(number, generation)
            shown.update((number, *pair) for pair in others)
            matched.add(number)
            file_type = digest = None
            if state.startswith("free now"):
                read = data_reader(info["extents"])
                try:
                    if short := X.not_held(fs.fh, geo, info["extents"], span * geo.block_size):
                        said.append(short)
                    found_type = filetype.identify(read, span * geo.block_size)
                    file_type = found_type["type"] if found_type else None
                    if hashing and span * geo.block_size <= XFS_HASH_MAX:
                        data = read(0, span * geo.block_size)
                        if whose_now := X.named_by_itself(fs.fh, geo, info["extents"], len(data), data):
                            state = X.claimed(state, whose_now)
                        digest = hashlib.sha256(data).hexdigest()
                        if _xfs_only_zeros(data, info["extents"]):
                            said.append(ONLY_ZEROS)
                except Exception as exc:
                    notes.append(f"inode {number}: its blocks not read ({failed_because(exc)})")
            counts["named"] += bool(these)
            hashed["any"] |= digest is not None
            yield {"inode": number, "names": " | ".join(these) or None, "deleted": _ns_text(info["changed"]),
                   "modified": _ns_text(info["modified"]), "accessed": _ns_text(info["accessed"]),
                   "created": _ns_text(info["created"]), "blocks": blocks, "size_up_to": span * geo.block_size,
                   "extents": text_of(info["extents"]),
                   "blocks_state": state, "file_type": file_type, "blocks_sha256": digest,
                   "note": "; ".join(said) or None, "generation": generation}
        for entry, path, folder in loose:
            number = entry["inode"]
            holders = [number] if number in matched else found_low.get(entry["inode_low32"], []) if number is None else []
            if holders:
                if all((n, entry["name"], path, *folder) in shown for n in holders):
                    counts["names_only"] += 1
                    yield {**{c: None for c in XFS_DELETED_COLUMNS}, "inode": holders[0], "names": path,
                           "note": "a deleted name of another file that had this inode number: the log has it for that"}
                continue
            counts["names_only"] += 1
            which = number if number is not None else f"low 32 bits {entry['inode_low32']}"
            yield {**{c: None for c in XFS_DELETED_COLUMNS}, "inode": number, "names": path,
                   "note": f"a deleted name whose inode ({which}) is in use again or holds no extents{unscanned}"}
        result.summary.update(deleted_inodes=len(found), **counts)
        if hashed["any"]:
            result.notes.append(HASH_MEANS)
        result.notes.append(
            "times are UTC; deleted is the inode's change time (XFS records no deletion time: this is the last change it recorded, "
            "near the removal of its last name or the inode's free; which of them is not checked here); the size is gone "
            "(size_up_to is its blocks'); extents are FILE_BLOCK+COUNT@VOLUME_BYTE: read a free one with "
            "export_range or `cdexp read`; blocks_state is the free space B+tree's, and says where the "
            "log shows a later use; blocks_sha256 is of what those blocks hold now, which may not be the file's (it is only "
            "if nothing else was written there while they were free, less likely where they were used again as "
            "metadata), up to its last block (size_up_to), blocks at their own offsets and holes and unwritten "
            "extents as zeros, as the file read (the size, and so the file's own hash, is gone); names come from the log, where it has the file's, and from "
            "the entries left in block, leaf and node directories (a short-form directory keeps none): such an entry has "
            "the inode number only, so one the log has for no file can be of an earlier file that had the number, which "
            "is said beside it (its path is the folder's now; a name from the log has the folder's then); generation tells the files of one inode number apart, as in xfs-log")
        result.notes.extend(notes)

    return _simple_result("xfs-deleted", XFS_DELETED_COLUMNS, rows)


def _xfs_only_zeros(data: bytes, extents) -> bool:
    """Whether a deleted file's bytes are only zeros and some came from blocks that were written (not only holes)."""
    return any(not unwritten for _fb, _fsb, _count, unwritten in extents) and bool(data) and data.count(0) == len(data)


def _xfs_last_logged(session, wanted, notes, log) -> tuple[dict, dict, set] | None:
    """What the log says of the deleted files `wanted` ((inode, generation)): {(inode, generation): {"extents": the
    list in its last committed copy that has one, as xfs-log writes it, or None; "reused": who used those blocks
    later, or None, "size": the size in its last committed copy with a name}}, and the names the log has for each
    generation of those inodes: {inode: {generation: [(name, path, directory, its generation)]}}, and the inodes the log, not replayed yet, has a
    later file on. None when the log could not be read."""
    from types import SimpleNamespace

    try:
        names: dict = {number: {} for number, _ in wanted}
        generations = dict(wanted)
        result = _ops.run_xfs_log(session, SimpleNamespace(no_hash=True, log_volume=None, names_of=names), log)
        out: dict = {}
        later: set = set()
        for row in result.rows:
            who = (row["inode"], row["generation"])
            if row["item"] == "inode" and row["mode"] != "0" and "in the active log" in row["state"] and \
                    row["state"].startswith("committed") and generations.get(row["inode"], who[1]) != who[1]:
                later.add(row["inode"])
            if row["item"] != "inode" or who not in wanted or row["mode"] == "0" or \
                    not row["state"].startswith("committed") or not row["links"]:   # none left: its blocks are being freed
                continue
            seen = out.setdefault(who, {"extents": None, "reused": None, "size": None})
            seen["size"], seen["modified"] = row["size"], row["modified"]
            if row["extents"]:
                seen["extents"] = row["extents"]
                state = row["blocks_state"] or ""
                seen["reused"] = state if "used again later in the log" in state else None
        return out, names, later
    except (SystemExit, Exception) as exc:      # noqa: BLE001 - an external or damaged log: said, not fatal
        notes.append(f"the log was not read, so the extents were not checked against it ({failed_because(exc)})")
        return None


def run_xfs_log(session, opts, log) -> Result:
    """XFS: the log's inode copies, directory entries and freed extents, oldest first (xfslog.py), each inode copy
    compared with the inode now; for a copy of a file no longer there, whether its blocks are free and, if they are,
    its data's SHA-256 (the size is in the copy). Every record of the ring is read, those before the tail too."""
    import hashlib

    from .. import neverread, xfsdeleted as X, xfslog as L

    volume = session.volume
    if volume.fs_type != "xfs":
        raise SystemExit("xfs-log works on XFS volumes only")
    refuse_deleted(volume, "xfs-log")
    fs = volume.fs
    sb = fs.sb
    geo = X.Geometry(sb)
    hashing = not getattr(opts, "no_hash", False)
    notes: list = []
    log_fh, log_at, log_on, label = fs.fh, None, volume, getattr(opts, "log_volume", None)
    if sb.sb_logstart:
        if label:
            raise SystemExit("--log-volume: this XFS volume's log is inside it, not on another device")
        log_at = geo.fsb_to_byte(sb.sb_logstart)
    elif not label:
        raise SystemExit("this XFS volume's log is on another device (an external log, mounted with -o logdev=): "
                         "name the volume of this disk that holds it with --log-volume LABEL (API log_volume)")
    else:
        # the log device has no superblock: the log is its first sb_logblocks blocks, and each record says which
        # file system it is of (h_fs_uuid), checked against this one's for every record
        from ..disk import get_volume

        try:
            other = get_volume(session.disk, label, getattr(session, "keys", None) or {})
        except Exception as exc:
            raise SystemExit(f"--log-volume {label}: {cli._printable(str(exc))[:200]}")
        # the same volume: the same label, or the same place on the disk. Not equal offsets alone: an LVM, MD or LDM
        # volume and a shadow copy have offset None, so any two of them read as one (the engineering review's D-715)
        if other.label == volume.label or (other.offset is not None and other.offset == volume.offset):
            raise SystemExit(f"--log-volume {label}: that is this volume")
        if other.size < sb.sb_logblocks * sb.sb_blocksize:
            raise SystemExit(f"--log-volume {label}: {other.size} bytes, smaller than the log this file system has "
                             f"({sb.sb_logblocks * sb.sb_blocksize} bytes)")
        log_fh, log_at, log_on = other.fh, 0, other

    def read(offset, length):
        log_fh.seek(log_at + offset)
        return log_fh.read(length)

    xlog = L.Log(read, sb.sb_logblocks * sb.sb_blocksize, bytes(sb.sb_uuid), notes)
    log("finding the log's records")
    look = neverread.Aside(log_on)
    recs = look.during(lambda: list(xlog.records()))        # (every block of the log is read for them)
    if look.gap:
        notes.insert(0, neverread.journal_said(look.gap, "the log"))
    if label:
        if not recs:
            raise SystemExit(f"--log-volume {label}: no log record of this file system there (its UUID "
                             f"{uuid.UUID(bytes=bytes(sb.sb_uuid))})")
        notes.append(f"the log read from volume {cli._printable(label)}, an external log device; each record names "
                     f"this file system's UUID")
    newest = max(recs, key=lambda r: r.lsn, default=None)
    clean = newest is not None and L.unmounted(xlog, newest)
    active_from = newest.tail if newest is not None and not clean else None
    log(f"{len(recs)} record(s); reading their transactions")

    outcome: list = []          # per transaction (by ordinal): (committed, its records' states), from the first pass

    def items_of(first=False):
        """(transaction, kind, parsed) of each item of interest, in log order: the same items in the same order each
        time, so the facts of the first pass index those of the second."""
        for event in L.events(xlog, recs, notes if first else []):
            trans = event[1]
            if event[0] == "start":
                if first:
                    counts["transactions"] += 1
                    outcome.append(None)
                continue
            if event[0] == "end":
                if first:
                    counts["committed" if trans.committed else "not_committed"] += 1
                    counts["start_overwritten"] += trans.header is None
                    outcome[trans.ordinal] = (trans.committed, frozenset(trans.states))
                continue
            regions = event[2]
            order = L.byte_order(trans)
            kind = L.item_type(regions, order)
            if first:
                counts[L.ITEM_NAMES.get(kind, f"item {kind:#x}")] += 1
                if kind in (L.LI_DQUOT, L.LI_QUOTAOFF):
                    unread[L.ITEM_NAMES[kind] + " item"] += 1
            try:
                if kind == L.LI_INODE:
                    found = L.inode_item(regions, order, geo)
                    if found and "mode" in found:
                        yield trans, "inode", found
                elif kind == L.LI_BUF:
                    found = L.buffer_item(regions, order)
                    if first and found and found["type"] in L.NOT_READ_BUFFERS:
                        unread[L.BLFT_NAMES[found["type"]] + " block"] += 1
                    if first and found and not found["cancelled"]:
                        blocks.add(found, trans.ordinal)
                        start = found["daddr"] * L.BB // geo.block_size
                        metadata[start, start + -(-found["length"] // geo.block_size)] = trans.ordinal, found["type"]
                    if found and found["type"] in L.DIR_TYPES and not found["cancelled"]:
                        found["owner"], found["entries"] = L.directory_entries(found["chunks"], geo)
                        del found["chunks"]
                        yield trans, "directory block", found
                elif kind == L.LI_EFI:
                    yield trans, "extents freed", L.efi_extents(regions, order)
            except (struct.error, IndexError, ValueError) as exc:
                if first:
                    notes.append(f"transaction {trans.tid:#x}: an item not read ({failed_because(exc)})")

    # The first pass keeps only facts: the copies of each inode (to tell which file a name was, an inode number
    # being used again), the blocks the used ones hold, and the directory entries.
    import array
    import bisect

    counts: Counter = Counter(transactions=0, committed=0, not_committed=0, start_overwritten=0)
    unread: Counter = Counter()     # quota and realtime items, logged but not decoded (limit xfslog-quota-realtime)
    blocks = _XfsLogBlocks(fs, geo, notes)
    metadata: dict = {}         # (first block, end) of a logged metadata block -> (the last transaction, its type)
    resolved: dict = {}

    def forks(found, ordinal):
        """The B+tree's extents and the attributes of an inode copy, from the blocks as of its transaction."""
        ino = found["inode"]
        key = (ino, found["generation"], ordinal, found.get("btree_root") and tuple(found["btree_root"][1]),
               found.get("attribute_btree_root") and tuple(found["attribute_btree_root"][1]))
        if key in resolved:
            return resolved[key]
        out: dict = {}
        sources: set = set()

        def block(fsb):
            raw, where = blocks.block(fsb, ordinal, ino)
            if raw is not None:
                sources.add(where)
            return raw, where
        if "btree_root" in found:
            extents, problems = L.btree_extents(found["btree_root"], block, ino, geo, geo.v5)
            out["extents"], out["problems"] = extents, problems
            out["from"] = _xfs_blocks_from("its B+tree", sources)
        elif found.get("btree_fork"):
            out["problems"] = ["its B+tree root not read"]
        attributes = found.get("attributes")
        if "attribute_btree_root" in found:
            sources = set()
            attribute_extents, problems = L.btree_extents(found["attribute_btree_root"], block, ino, geo, geo.v5)
            found = {**found, "attribute_extents": attribute_extents}
            out.setdefault("problems", []).extend(f"its attribute fork's B+tree: {p}" for p in problems)
        if "attribute_extents" in found:
            sources = set() if "attribute_btree_root" not in found else sources
            fork_blocks: dict = {}
            for fb, fsb, count, _u in found["attribute_extents"]:
                for k in range(min(count, L.MAX_ATTRS - len(fork_blocks))):      # MAX_ATTRS blocks in all
                    fork_blocks[fb + k] = fsb + k
            attributes = []
            for fb in sorted(fork_blocks)[:L.MAX_ATTRS]:
                raw, _where = block(fork_blocks[fb])
                leaf = L.attribute_leaf(raw, ino, geo.v5) if raw is not None else None
                for attribute in leaf or ():
                    if "remote" in attribute:
                        valueblk, valuelen = attribute.pop("remote")
                        attribute["value"] = L.remote_value(
                            lambda b: block(fork_blocks[b])[0] if b in fork_blocks else None,
                            valueblk, valuelen, ino, geo.v5, geo.block_size)
                        attribute["size"] = valuelen
                    attributes.append(attribute)
            out["attributes_from"] = _xfs_blocks_from(
                "its attribute blocks" + (" and B+tree" if "attribute_btree_root" in found else ""), sources)
        elif found.get("attribute_btree"):
            out["attributes_from"] = "an attribute fork in B+tree form whose root was not read"
        out["attributes"] = attributes
        resolved[key] = out
        return out

    deferred: list = []         # (item index, ordinal, copy) of copies whose forks need the logged blocks
    # inode -> arrays of (item index, transaction ordinal, generation, type) of its copies: a used copy's own
    # generation and type; a freed copy's generation less one (XFS adds one when it frees an inode, and keeps the
    # number when it gives the inode to a new file) and type 0, so each is the generation of the file it was
    copies: dict = {}
    created: dict = {}          # inode -> when the file of its first copy was made (v5: a freed copy keeps it)
    changed: dict = {}          # (transaction ordinal, folder's inode) -> when the folder was changed, as of then
    low_inodes: dict = {}       # low 32 bits -> inode numbers over 32 bits seen (a freed entry keeps the low ones)
    owners: dict = {}           # daddr -> directory inode, from any copy whose header was logged
    entry_facts: list = []      # (item index, transaction ordinal, owner, daddr, inode, name, state, file type)
    claims = _XfsLogClaims(geo)
    n_items = 0
    moment: dict = {}           # transaction ordinal -> its place in the log's order, by its first item
    short_copies: dict = {}     # folder's inode -> the moments of its copies in short form, which list all its entries
    links_seen: dict = {}       # inode -> (its generation, links) in its last copy, folders left out
    links_lost: dict = {}       # (inode, generation) -> the moments of its copies with fewer links than the one before
    freeings: dict = {}         # (inode, generation) -> the moment that file's inode was freed
    freed_times: dict = {}      # (inode, generation) -> the time modified in its freed copy
    for i, (trans, kind, found) in enumerate(items_of(first=True)):
        n_items, t_index = i + 1, trans.ordinal
        now_at = moment.setdefault(t_index, len(moment))
        if kind == "inode":
            seen = copies.get(found["inode"])
            if seen is None:
                created[found["inode"]] = found["created"]
                seen = copies[found["inode"]] = (array.array("q"), array.array("q"), array.array("Q"),
                                                 array.array("I"))
            seen[0].append(i), seen[1].append(t_index)
            seen[2].append(found["generation"] if found["mode"] else (found["generation"] - 1) & 0xFFFFFFFF)
            seen[3].append(found["mode"] & 0o170000)
            if not found["mode"]:
                freeings.setdefault((found["inode"], seen[2][-1]), now_at)
                freed_times[found["inode"], seen[2][-1]] = found["modified"]
            elif found["mode"] & 0o170000 != 0o040000:
                this = found["inode"], found["generation"]
                before = links_seen.get(found["inode"], (None, 0))
                if before[0] == found["generation"] and found["links"] < before[1]:
                    links_lost.setdefault(this, array.array("q")).append(now_at)
                links_seen[found["inode"]] = found["generation"], found["links"]
            if "entries" in found:
                short_copies.setdefault(found["inode"], array.array("q")).append(now_at)
            if found["mode"]:
                if found["mode"] & 0o170000 == 0o040000:
                    changed[t_index, found["inode"]] = found["changed"]
                if found["inode"] > 0xFFFFFFFF:
                    low_inodes.setdefault(found["inode"] & 0xFFFFFFFF, set()).add(found["inode"])
                if "btree_root" in found:
                    deferred.append((i, t_index, found))     # its blocks may be logged later in the transaction
                else:
                    claims.add(i, (found["inode"], found["generation"]), found.get("extents") or ())
            for e in found.get("entries", ())[1:]:
                entry_facts.append((i, t_index, found["inode"], None, e["inode"], e["name"], "live", None))
        elif kind == "directory block":
            if found["owner"] is not None:
                owners[found["daddr"]] = found["owner"]
            for e in found["entries"]:
                if e["name"] not in (b".", b".."):
                    entry_facts.append((i, t_index, found["owner"], found["daddr"], e["inode"], e["name"],
                                        "freed, whole" if e.get("whole") else e["state"], e.get("ftype")))
    for i, t_index, found in deferred:
        claims.add(i, (found["inode"], found["generation"]), forks(found, t_index).get("extents") or ())
    del deferred
    claims.done()
    as_metadata = _XfsLogClaims(geo)
    as_metadata.claims = [(start, end, *last) for (start, end), last in metadata.items()]
    as_metadata.done()

    def copy_at(ino, i, t_index):
        """Which of the inode's copies is the one in the same transaction, else the last before item i, else the
        first after."""
        seen = copies.get(ino)
        if not seen:
            return None
        k = bisect.bisect_right(seen[0], i)
        if k < len(seen[0]) and seen[1][k] == t_index:
            return k
        return k - 1 if k else 0

    def generation_at(ino, i, t_index):
        k = copy_at(ino, i, t_index)
        return None if k is None else copies[ino][2][k]

    # (inode, generation) -> (directory inode, its generation, name, moment), or a dict of moments by the first three
    # when more than one: the last moment the log has the entry live. A folder is a generation too: an inode number
    # freed and used again for another folder must not lend it its path.
    names: dict = {}
    freed_names: dict = {}      # the same for freed entries the log never has live, with the type where another, and the
    block_owner: dict = {}      # first moment the log has it so
    places: dict = {}           # (folder's inode, generation) -> [(moment, ordinal, (directory, its generation, name))]
    freed_first: dict = {}      # (directory, low 32 bits of the inode, name) -> when it was first freed since it was live

    def add(table, key, pair, at, latest=True):
        have = table.get(key)
        if have is None:
            table[key] = (*pair, at)
            return
        if not isinstance(have, dict):
            if have[:-1] == pair:
                table[key] = (*pair, at if latest else have[-1])
                return
            have = table[key] = {have[:-1]: have[-1]}
        if latest or pair not in have:
            have[pair] = at

    # (inode, name) of each live entry: a freed entry with both is that file's, which its live entry named already
    live = {(ino, name) for *_, ino, name, state, _ in entry_facts if state == "live"}
    for i, t_index, owner, daddr, ino, name, state, ftype in entry_facts:
        if owner is None:
            if daddr not in block_owner:
                block_owner[daddr] = owners.get(daddr) or _xfs_block_owner(fs, daddr)
            owner = block_owner[daddr]
        owner_generation = generation_at(owner, i, t_index) if owner is not None else None
        now_at = moment[t_index]
        if state == "live":
            freed_first.pop((owner, ino & 0xFFFFFFFF, name), None)
        else:
            freed_first.setdefault((owner, ino & 0xFFFFFFFF, name), now_at)
        targets = (ino, *low_inodes.get(ino, ())) if state == "freed" else (ino,)
        for target in targets:
            k = copy_at(target, i, t_index)
            # A freed entry is of a file deleted (or renamed) by then, and the inode number may have been given to
            # another since: the copy at that time is not its file's. Its generation is known where the log has the
            # entry live, too. Else its name is shown, flagged, and builds no folder's path; the file type it keeps
            # (v5) can say more: it is on the volume and can be edited, so it only words the flag.
            if state != "live":
                if (target, name) not in live and k is not None:
                    other = ftype if ftype in XFS_FTYPE_MODES and copies[target][3][k] and \
                        XFS_FTYPE_MODES[ftype] != copies[target][3][k] else None
                    add(freed_names, (target, copies[target][2][k]), (owner, owner_generation, name, other), now_at, False)
                continue
            # A live entry from before the inode's first copy in the log: it is that copy's file's if the file was
            # made by the time the folder was last changed then (v5). Else the number can have been another file's.
            if k is not None and copies[target][0][k] > i and copies[target][1][k] != t_index and not (
                    created.get(target) is not None and created[target] <= changed.get((t_index, owner), -1 << 70)):
                add(freed_names, (target, copies[target][2][k]), (owner, owner_generation, name, None), now_at,
                    False)
                continue
            key, pair = (target, None if k is None else copies[target][2][k]), (owner, owner_generation, name)
            add(names, key, pair, now_at)
            if (copies[target][3][k] in (0, 0o040000) if k is not None else ftype in (None, 2)) and \
                    (outcome[t_index] or (False,))[0]:
                seen = places.setdefault(key, [])
                if not seen or seen[-1][2] != pair:
                    seen.append((now_at, t_index, pair))
    del entry_facts

    def pairs_of(table, key):
        have = table.get(key)
        return {} if have is None else have if isinstance(have, dict) else {have[:-1]: have[-1]}
    log(f"{n_items} item(s) of interest; comparing with the volume")

    paths: dict = {}
    folders_now: dict = {}
    settled: dict = {}          # (folder's inode, generation) -> its place before the log first has it; False: not known
    named: dict = {}            # (inode, generation) -> the names text of its rows

    def folder_now(ino):
        """(path, name, the folder above) of a live folder in the volume's index; None when it has none."""
        if ino not in folders_now:
            row = session.index.db.execute("SELECT path FROM entries WHERE ref = ? AND kind = 'dir' AND deleted = 0",
                                           (ino,)).fetchone()
            above = None
            if row and row["path"] != "/":
                above = session.index.db.execute(
                    "SELECT ref FROM entries WHERE path = ? AND kind = 'dir' AND deleted = 0",
                    (row["path"].rsplit("/", 1)[0] or "/",)).fetchone()
            folders_now[ino] = row and (row["path"], row["path"].rsplit("/", 1)[1], above and above["ref"])
        return folders_now[ino]

    def place_of(ino, generation, at):
        """Where the log has the folder at that moment: (directory, its generation, name), None when it never has it,
        False when it does not tell. A rename logs the folder's new entry and the folder's own inode in one
        transaction. So the last entry up to then is its place; where the log first has it later, it was there already
        unless that transaction changed the folder's inode too."""
        seen = places.get((ino, generation))
        if not seen:
            return None
        k = bisect.bisect_right(seen, at, key=lambda p: p[0])
        if k:
            return seen[k - 1][2]
        if (ino, generation) not in settled:
            _, ordinal, pair = seen[0]
            after, sure = changed.get((ordinal, ino)), True
            if after is not None:
                mine = copies[ino]
                first = next(n for n, t in enumerate(mine[1]) if t == ordinal)
                sure = first > 0 and mine[2][first - 1] == generation and \
                    changed.get((mine[1][first - 1], ino)) == after
            settled[ino, generation] = pair if sure else False
        return settled[ino, generation]

    def path_of(ino, generation, at, depth=0):
        """A folder's path at a moment of the log, each folder above it as it was then too: from the log's entries, and
        where it has none, from the volume's index, as no rename since then was logged. In parentheses what is not
        known."""
        if ino is None:
            return "(directory not known)"
        key = (ino, generation, at)
        if key in paths:
            return paths[key]
        here = folder_now(ino)
        current = inode_now(ino) if here and generation is not None else None
        same = here and (generation is None or isinstance(current, tuple) and current[1] == generation)
        place = place_of(ino, generation, at)
        if same and here[0] == "/":
            text = "/"
        elif depth >= 64:
            text = f"(directory inode {ino})"
        elif place:
            text = path_of(*place[:2], at, depth + 1).rstrip("/") + "/" + cli._printable(
                place[2].decode("utf-8", "surrogateescape"))
        elif place is False:
            text = f"(directory inode {ino}{f', now {here[0]}' if same else ''}: where it was then is not known)"
        elif same:
            above = inode_now(here[2]) if here[2] is not None else None
            text = path_of(here[2], above[1] if isinstance(above, tuple) and here[2] in copies else None, at,
                           depth + 1).rstrip("/") + "/" + here[1]
        elif here and current in (None, NOT_READ):
            text = (f"(directory inode {ino}, generation {generation}: whether it is {here[0]} now is not known, its "
                    f"inode {current or 'not read'})")
        elif here:
            text = f"(directory inode {ino}, generation {generation}: another folder has its number now)"
        else:
            text = f"(directory inode {ino})"
        if len(paths) >= 1 << 17:
            paths.clear()
        paths[key] = text
        return text

    def until(ino, generation, pair, pairs):
        """The last moment the file surely still had this name: up to where the log first shows it freed, the folder in
        short form without it, a link lost, the file deleted or, for a name before its last, when it was last seen."""
        at = pairs[pair]
        if any(other > at for other in pairs.values()):
            return at
        ends = [freed_first.get((pair[0], (ino or 0) & 0xFFFFFFFF, pair[2])), freeings.get((ino, generation))]
        for moments in (short_copies.get(pair[0], ()), links_lost.get((ino, generation), ())):
            k = bisect.bisect_right(moments, at)
            ends.append(moments[k] if k < len(moments) else None)
        return max(at, min((e for e in ends if e is not None and e > at), default=len(moment) + 1) - 1)

    def paths_named(ino, generation):
        """[(name, path, directory, its generation)] of the file that was this generation of the inode."""
        pairs = pairs_of(names, (ino, generation))
        return [(name, path_of(d, g, until(ino, generation, (d, g, name), pairs)).rstrip("/") + "/"
                 + cli._printable(name.decode("utf-8", "surrogateescape")), d, g) for d, g, name in pairs]

    def names_text(ino, generation):
        if (ino, generation) not in named:
            if len(named) >= 1 << 17:
                named.clear()
            named[ino, generation] = " | ".join(sorted({p[1] for p in paths_named(ino, generation)}) + flagged(
                pairs_of(freed_names, (ino, generation)))) or None
        return named[ino, generation]

    def flagged(pairs):
        """Names from freed entries whose file is not known, each with its type where the copy's is another."""
        out = set()
        for (d, g, name, ftype), at in pairs.items():
            out.add(path_of(d, g, at).rstrip("/") + "/" + cli._printable(name.decode("utf-8", "surrogateescape"))
                    + f" (a freed entry{f' of a {XFS_FTYPE_NAMES[ftype]}' if ftype else ''}: {XFS_FREED_ENTRY})")
        return sorted(out)

    now: dict = {}

    def inode_now(ino):
        if ino not in now:
            agno, agino = ino >> (geo.agblklog + geo.inopblog), ino & ((1 << (geo.agblklog + geo.inopblog)) - 1)
            try:
                fs.fh.seek(geo.inode_byte(agno, agino))
                raw = fs.fh.read(geo.inode_size)
                now[ino] = (struct.unpack_from(">H", raw, 2)[0], struct.unpack_from(">I", raw, 92)[0]) \
                    if raw[:2] == b"IN" else "none" if len(raw) == geo.inode_size else None
            except Exception as exc:
                now[ino] = NOT_READ if unanswered(exc) else None
        return now[ino]

    holders: dict = {}

    def live_holder(ino):
        """The live file that holds the inode number now, from the volume's index: ": PATH" (the evaluation round of
        2026-12-05: the analysis said only "another file")."""
        if ino not in holders:
            hit = session.index.db.execute("SELECT path FROM entries WHERE ref = ? AND deleted = 0 LIMIT 1",
                                           (ino,)).fetchone()
            holders[ino] = f": {hit[0]}" if hit else ": not in the index"
        return holders[ino]

    free = False                        # read when first asked for
    hashed: dict = {}
    anothers: dict = {}                 # by the same keys: whose the blocks say they are now
    missing: dict = {}                  # by the same keys: what lies past the volume's end
    blank: set = set()                  # the keys of `hashed` whose bytes were only zeros

    def rows(result):
        nonlocal free
        seen_only_log = set()
        for index, (trans, kind, found) in enumerate(items_of()):
            if kind == "directory block" and found["owner"] is None:
                found["owner"] = block_owner.get(found["daddr"]) or owners.get(found["daddr"])
            committed, states = outcome[trans.ordinal] or (False, frozenset())
            state = ("committed" if committed else "not committed") + "".join(
                f"; {s}" for s in sorted(states - {"checksum good", "no checksum"}))
            if active_from is not None and trans.lsn >= active_from:
                state += "; in the active log: " + ("replayed on the next mount" if committed else
                                                   "not replayed, as its commit is not there")
            row = {**{c: None for c in XFS_LOG_COLUMNS}, "lsn": L.lsn_text(trans.lsn >> 32, trans.lsn & 0xFFFFFFFF),
                   "state": state, "transaction": f"{trans.tid:#010x}", "item": kind}
            if kind == "inode":
                ino = found["inode"]
                fork = forks(found, trans.ordinal) if found["mode"] and (
                    found.get("btree_fork") or "attribute_extents" in found or found.get("attribute_btree")) else {}
                if "extents" in fork:
                    found["extents"] = fork["extents"]
                extents = found.get("extents")
                # freed: XFS added one to the generation, and the names are the file's before
                generation = found["generation"] if found["mode"] else (found["generation"] - 1) & 0xFFFFFFFF
                row.update(inode=ino, kind=L.kind_of(found["mode"]), mode=f"{found['mode']:o}", size=found["size"],
                           links=found["links"], generation=found["generation"],
                           modified=_ns_text(found["modified"]), accessed=_ns_text(found["accessed"]),
                           changed=_ns_text(found["changed"]), created=_ns_text(found["created"]),
                           names=names_text(ino, generation))
                if extents:
                    row["extents"] = "; ".join(f"{fb}+{c}@{geo.fsb_to_byte(fsb)}{' unwritten' if u else ''}"
                                               for fb, fsb, c, u in extents)
                if found.get("btree_fork"):
                    row["extents_from"] = fork.get("from")
                    if not extents:
                        row["extents"] = "(a B+tree of extents: not read)"
                for problem in fork.get("problems", ())[:4]:
                    notes.append(f"inode {ino} at {row['lsn']}: " + (problem if problem.startswith("its ") else
                                                                       f"its B+tree of extents: {problem}"))
                attributes = fork.get("attributes", found.get("attributes"))
                if attributes is not None:
                    row["attributes"] = " | ".join(f"{cli._printable(a['name'])}={_xfs_value_text(a['value'])}"
                                                   for a in attributes[:64]) or None
                    listed, room = [], XFS_ATTRIBUTE_BYTES       # all of them, values whole, to 1 MiB a row
                    for a in attributes:
                        value = a["value"]
                        shown = None if value is None or len(value) > room else _xfs_value_text(value, len(value))
                        room -= len(value) if shown is not None else 0
                        listed.append({"name": cli._printable(a["name"]), "size": a.get("size", len(value or b"")),
                                       "value": shown})
                    row["attributes_json"] = json.dumps(listed, ensure_ascii=False)
                row["attributes_from"] = fork.get("attributes_from") or (
                    "the inode (short form)" if found.get("attributes") is not None else None)
                if "link" in found:
                    row["link"] = cli._printable(found["link"].decode("utf-8", "surrogateescape"))
                if "entries" in found:
                    row["directory"] = path_of(ino, generation, moment[trans.ordinal])
                    entries = [{"name": cli._printable(e["name"].decode("utf-8", "surrogateescape")),
                                "inode": e["inode"], "state": e["state"]} for e in found["entries"]]
                    row["entries"] = " | ".join(f"{e['name']} -> {e['inode']}" for e in entries)
                    row["entries_json"] = json.dumps(entries, ensure_ascii=False)
                current = inode_now(ino)
                if current in (None, NOT_READ):
                    row["inode_now"] = current or "not read"
                elif current == "none":
                    row["inode_now"] = "no inode there on the volume (its chunk not written in place)"
                elif current[0] == 0:
                    row["inode_now"] = "free"
                elif current[1] == found["generation"]:
                    row["inode_now"] = "in use, the same file"
                else:
                    row["inode_now"] = f"in use by another file (generation {current[1]}{live_holder(ino)})"
                if row["inode_now"] != "in use, the same file" and found["mode"] and extents:
                    if current not in (None, NOT_READ):
                        seen_only_log.add((ino, found["generation"]))
                    if free is False:
                        free = X.free_map(fs, geo, notes)
                    row["blocks_state"] = X.block_state(extents, geo, free)
                    later = claims.reused(extents, index, (ino, found["generation"]))
                    if later:
                        row["blocks_state"] = f"used again later in the log (inode {later[0]}, generation {later[1]})"
                    elif row["blocks_state"] == "free":
                        # a file's data is never logged as metadata, as a folder's own blocks are
                        later = as_metadata.reused(extents, trans.ordinal, None) if row["kind"] == "file" else None
                        row["blocks_state"] = FREE_NOW if later is None else \
                            f"{FREE_USED_AGAIN}log (as metadata: {L.BLFT_NAMES.get(later, 'its kind not logged')})"
                    key = (tuple(extents), found["size"])
                    if hashing and row["blocks_state"].startswith("free now") and 0 <= found["size"] <= XFS_HASH_MAX:
                        if key not in hashed:
                            try:
                                data = L.read_extents(fs.fh, geo, extents, found["size"])
                                anothers[key] = X.named_by_itself(fs.fh, geo, extents, found["size"], data)
                                hashed[key] = hashlib.sha256(data).hexdigest()
                                missing[key] = X.not_held(fs.fh, geo, extents, found["size"])
                                if _xfs_only_zeros(data, extents):
                                    blank.add(key)
                            except Exception as exc:
                                hashed[key] = None
                                notes.append(f"inode {ino}: its blocks not read ({failed_because(exc)})")
                        row["sha256"] = hashed[key]
                        if whose_now := anothers.get(key):
                            row["blocks_state"] = X.claimed(row["blocks_state"], whose_now)
                        if freed_times.get((ino, found["generation"]), found["modified"]) > found["modified"]:
                            row["blocks_state"] += ("; modified again after this copy: "
                                                    f"{_ns_text(freed_times[ino, found['generation']])} in the freed inode")
                        if key in blank:
                            row["blocks_state"] += f"; {ONLY_ZEROS}"
                        if missing.get(key):
                            row["blocks_state"] += f"; {missing[key]}"
            elif kind == "directory block":
                row.update(block=found["daddr"] * L.BB,
                           directory=path_of(found["owner"], generation_at(found["owner"], index, trans.ordinal)
                                             if found["owner"] is not None else None, moment[trans.ordinal]),
                           inode=found["owner"])
                entries = [{"name": cli._printable(e["name"].decode("utf-8", "surrogateescape")),
                            "inode": e["inode"], "state": e["state"]} for e in found["entries"]]
                row["entries"] = " | ".join(
                    f"{e['name']} -> {e['inode']}"
                    + ("" if e["state"] != "freed" else " (freed)" if f.get("whole") else " (freed: low 32 bits)")
                    for e, f in zip(entries, found["entries"])) or None
                row["entries_json"] = json.dumps(entries, ensure_ascii=False)
            else:
                row["extents"] = "; ".join(f"0+{c}@{geo.fsb_to_byte(fsb)}" for fsb, c in found) or None
            yield row
        if claims.exhausted or as_metadata.exhausted:
            notes.append("too many long extents in the log to compare them all: a blocks_state of free now may be "
                         "blocks a later copy in the log used again")
        result.summary.update(records=len(recs), clean=clean, inodes_only_in_log=len(seen_only_log),
                              **{k.replace(" ", "_"): v for k, v in sorted(counts.items())})
        bad = Counter(r.state for r in recs if r.state not in ("checksum good", "no checksum", None))
        if bad:
            result.summary.update({k.replace(" ", "_"): v for k, v in bad.items()})
        result.notes.append(
            "lsn is CYCLE:BLOCK, the log's own order; times are UTC; extents are FILE_BLOCK+COUNT@VOLUME_BYTE; "
            "inode_now compares the copy with the inode on the volume by generation; blocks_state (free space "
            "B+tree) and sha256 (of SIZE bytes, holes as zeros) are given for a copy of a file no longer there: of "
            "what those blocks hold now, which may not be the file's: it is only if nothing else was written there "
            "while they were free, less likely where they were used again as metadata (blocks_state), and the log does not show every such use (a file made and deleted between two commits leaves "
            "nothing); a copy is the file as it was then: changes made just before its deletion may not be logged; "
            "names come from the directory entries in the log, each with its folder's path as it was when the file last "
            "had that name (as far as the log shows), not the folder's path now; a folder the log does not place then is "
            "in parentheses, by its inode number; a freed "
            "entry (most keep only the low 32 bits of the inode number) can be of an earlier file that had the number, "
            "said where the log does not show whose it was; every record is read, those the volume no longer needs too, so a file made and deleted "
            "between two writes of its inode in place can be here and nowhere else")
        if any(hashed.values()):
            result.notes.append(HASH_MEANS)
        if clean:
            result.notes.append("the log ends with an unmount record: the volume was unmounted cleanly")
        elif newest is not None:
            result.notes.append("the log does not end with an unmount record: the transactions from the tail on "
                                "were not all written in place, so the volume may be older than them"
                                + ("" if label else f" (`-v {session.volume.label}@replayed`, where `info` lists it, "
                                                       "is the volume with them)"))
        if unread:
            result.notes.append("quota and realtime items in the log are not read: "
                                + ", ".join(f"{n} {name}(s)" for name, n in sorted(unread.items())))
        result.notes.extend(notes)

    asked = getattr(opts, "names_of", None)         # xfs-deleted's: {inode: {}}, filled with generation -> paths_named's
    if asked is not None:
        for ino, generation in names:
            if ino in asked and generation is not None:
                asked[ino][generation] = sorted(paths_named(ino, generation), key=lambda p: p[1])
    return _simple_result("xfs-log", XFS_LOG_COLUMNS, rows)


def _xfs_value_text(value: bytes | None, limit: int = 256) -> str:
    """An attribute value as text when it is printable UTF-8, else 0x and its hex; past limit bytes, cut and its
    size given."""
    if value is None:
        return "(not read: its blocks are not this file's any more)"
    cut = value[:limit]
    try:
        text = cut.decode("utf-8")
        shown = text if text.isprintable() else "0x" + cut.hex()
    except UnicodeDecodeError:
        shown = "0x" + cut.hex()
    return shown + (f"... ({len(value)} bytes)" if len(value) > limit else "")


def _xfs_blocks_from(what: str, sources: set) -> str | None:
    if not sources:
        return None
    if sources == {"log"}:
        return f"{what} as logged"
    if sources == {"volume"}:
        return f"{what} on the volume (not in the log: as last written in place)"
    return f"{what} as logged, and on the volume where the log has no copy"


class _XfsLogBlocks:
    """The log's copies of the B+tree, attribute leaf and remote value blocks, by disk address, to read a copy's
    B+tree and attribute blocks as they were by its transaction. Kept to MAX_BYTES in all."""

    MAX_BYTES = 256 << 20
    BUDGET = 1 << 26                    # chunks laid over each other in all, across every block read

    def __init__(self, fs, geo, notes):
        self.fs, self.geo, self.notes = fs, geo, notes
        self.copies: dict = {}          # daddr -> [(ordinal, {offset: 128 bytes})], in log order
        self.held = 0
        self.full = False
        self.left = self.BUDGET

    @staticmethod
    def wanted(head: bytes) -> bool:
        from .. import xfslog as L

        return head[:4] in L.BMAP_MAGICS or head[:4] == b"XARM" or (
            len(head) >= 10 and struct.unpack_from(">H", head, 8)[0] in L.ATTR_LEAF_MAGICS)

    def add(self, item: dict, ordinal: int) -> None:
        chunks = item["chunks"]
        if not chunks or not (item["daddr"] in self.copies or self.wanted(chunks.get(0, b""))):
            return
        if item["length"] != self.geo.block_size:
            return
        chunks = {k: v for k, v in chunks.items() if 0 <= k < self.geo.block_size}    # none past the block
        size = len(chunks) * 128
        if self.held + size > self.MAX_BYTES:
            if not self.full:
                self.full = True
                self.notes.append(f"more than {self.MAX_BYTES} bytes of logged B+tree and attribute blocks: the rest "
                                  "read from the volume")
            return
        self.held += size
        self.copies.setdefault(item["daddr"], []).append((ordinal, chunks))

    def block(self, fsb: int, ordinal: int, ino: int):
        """(bytes, "log" | "volume" | "both") of a file system block as of transaction `ordinal`: its logged copies
        up to then, laid over each other; what they leave out from the volume when the volume's copy is this
        inode's; (None, why) when there is neither."""
        size = self.geo.block_size
        byte = self.geo.fsb_to_byte(fsb)
        out, covered = bytearray(size), set()
        for when, chunks in self.copies.get(byte // 512, ()):
            if when > ordinal:
                break
            self.left -= len(chunks)
            if self.left < 0:
                if self.left + len(chunks) >= 0:
                    self.notes.append("too many logged copies of B+tree and attribute blocks to lay over each other: "
                                      "the rest of the copies' blocks not read")
                return None, "not read (too many logged copies of blocks)"
            for offset, data in chunks.items():
                out[offset:offset + len(data)] = data
                covered.add(offset)
        if len(covered) * 128 >= size:
            return bytes(out), "log"
        try:
            self.fs.fh.seek(byte)
            disk = self.fs.fh.read(size)
        except Exception:
            disk = b""
        if len(disk) == size and _xfs_owned(disk, ino, self.geo.v5):
            for offset in range(0, size, 128):
                if offset not in covered:
                    out[offset:offset + 128] = disk[offset:offset + 128]
            return bytes(out), "both" if covered else "volume"
        if covered:
            return bytes(out), "log"
        return None, "not in the log, and on the volume not this file's block (another file's, or never written there)"


def _xfs_owned(raw: bytes, ino: int, v5: bool) -> bool:
    """Whether a block is a B+tree, attribute leaf or remote value block of this inode (on v4, by its magic only)."""
    from .. import xfslog as L

    if raw[:4] in L.BMAP_MAGICS:
        return not v5 or struct.unpack_from(">Q", raw, 56)[0] == ino
    if raw[:4] == b"XARM":                        # xfs_attr3_rmt_hdr: the owner after the CRC and the UUID
        return struct.unpack_from(">Q", raw, 32)[0] == ino
    if struct.unpack_from(">H", raw, 8)[0] in L.ATTR_LEAF_MAGICS:
        return not v5 or struct.unpack_from(">Q", raw, 48)[0] == ino
    return False


class _XfsLogClaims:
    """The blocks each used inode copy of the log gives its file, to tell which a later copy used again. Lookups
    share a budget of tree nodes visited, so a log of many extents cannot make them quadratic."""

    BUDGET = 1 << 25

    def __init__(self, geo):
        self.geo = geo
        self.claims: list = []
        self.starts: list = []
        self.size = 1
        self.ends: list = [0, 0]
        self.left = self.BUDGET

    def add(self, index: int, who, extents) -> None:
        """Item `index`'s copy of file `who` (inode, generation) holds these extents."""
        for _fb, fsb, count, _u in extents:
            start = self.block(fsb)
            self.claims.append((start, start + count, index, who))

    def done(self) -> None:
        self.claims.sort()
        self.starts = [c[0] for c in self.claims]
        # a segment tree of the claims' ends, in start order: a lookup passes over every subtree whose claims all
        # end before the range, so one long extent does not make each lookup read past every short one (with a
        # window of the longest claim it did: 11,991 one-block extents of one file spent the whole budget)
        size = 1
        while size < len(self.claims):
            size *= 2
        self.size = size
        self.ends = [0] * (2 * size)
        for k, claim in enumerate(self.claims):
            self.ends[size + k] = claim[1]
        for k in range(size - 1, 0, -1):
            self.ends[k] = max(self.ends[2 * k], self.ends[2 * k + 1])

    def block(self, fsb: int) -> int:
        return (fsb >> self.geo.agblklog) * self.geo.agblocks + (fsb & ((1 << self.geo.agblklog) - 1))

    def reused(self, extents, index: int, owner) -> tuple | None:
        """The first other file (inode, generation) a copy after item `index` gives any of these blocks to; None
        if there is none, or the budget is spent (then exhausted is true)."""
        import bisect

        if not self.claims:
            return None
        for _fb, fsb, count, _u in extents:
            lo = self.block(fsb)
            hi = lo + count
            last = bisect.bisect_left(self.starts, hi)      # claims [0, last) start before the range ends
            stack = [(1, 0, self.size)]
            while stack:
                node, a, b = stack.pop()
                self.left -= 1
                if self.left < 0:
                    return None
                if a >= last or self.ends[node] <= lo:
                    continue
                if b - a == 1:
                    _start, _end, i, who = self.claims[a]
                    if i > index and who != owner:
                        return who
                    continue
                mid = (a + b) // 2
                stack.append((2 * node + 1, mid, b))
                stack.append((2 * node, a, mid))
        return None

    @property
    def exhausted(self) -> bool:
        return self.left < 0


class _BlockClaims(_XfsLogClaims):
    """The same lookup with plain block numbers: who is given which blocks, and since when."""

    def __init__(self):
        super().__init__(None)

    def block(self, number: int) -> int:
        return number


def _reiserfs_reused(fs, found: list[dict]) -> tuple[list, bool]:
    """([(what is known to have had some of a deleted object's blocks after it, or None; whether that is another file or
    the tree as it is now, not only a node some copy in the journal shows, which may never have been written in place)
    for each], whether the lookups were all done). The deleted objects are compared with each other and with the tree's nodes, live and as copied:
    a block one item names and a later copy gives to another was written again (or may have been)."""
    claims, nodes = _BlockClaims(), _BlockClaims()
    for item in found:
        for first, count, trans in item["blocks"]:
            claims.add(trans, item["object"], [(0, first, count, 0)])
    now = 1 << 33                       # after every transaction: their numbers are 32 bits
    for trans, number in fs.node_copies:
        nodes.add(trans, "node", [(0, number, 1, 0)])
    for number in fs.tree_nodes:
        nodes.add(now, "node", [(0, number, 1, 0)])
    claims.done()
    nodes.done()
    names = {item["object"]: item["name"] for item in found}
    out = []
    for item in found:
        said, taken = None, False
        for lookup in (claims, nodes):
            for first, count, trans in item["blocks"] if not taken else ():
                # a copy of the same time counts too: it cannot be told which of the two is right
                by = lookup.reused([(0, first, count, 0)], trans - 1, item["object"])
                if by is None:
                    continue
                taken = by != "node" or nodes.reused([(0, first, count, 0)], now - 1, item["object"]) is not None
                if said is None:
                    said = ("the file system's own tree" if by == "node" else
                            f"object {by[0]}/{by[1]}" + (f" ({names[by]})" if names[by] else "") + ", deleted too")
                    if trans < 0:
                        said += " (before or after: free space does not say)"
                if taken:
                    break
        if not taken and item["blocks"] and (claims.exhausted or nodes.exhausted):      # also where a node that was only logged had some
            said, taken = NOT_COMPARED + (f"; known: {said}" if said else ""), True
        out.append((said, taken))
    return out, not (claims.exhausted or nodes.exhausted)


def _reiserfs_names(fs, found: list[dict]) -> list[tuple[bool, str | None]]:
    """(whether its folder is the live one with that key, or may be; what is not certain of its name and folder, or
    None) for each deleted object. ReiserFS gives a deleted object's key to the next one made in the folder, so a name
    in one copied leaf and stat data in another may be two files', and a live folder may have a deleted one's key.

    In the journal the newest of each go together: every change logs both leaves. Leaves in free space have no order, so
    there a name is the file's only where one leaf holds both. A folder is the live one where its stat data, as copied
    when the name was, has the live one's generation (a count of deletions, kept in 3.6's stat data)."""
    from ..names import escape_component
    from ..reiserfs import ROOT, TYPE_DIRECTORY, TYPE_STAT, ReiserError

    named = {item["object"]: item for item in found if item["name"]}
    above = {item["parent"] for item in named.values() if item["parent_path"] is not None} - {ROOT}

    def look(raw, number):
        """({folder: generation or None}, {object: its name is here}) of a leaf."""
        kept, held = {}, set()
        if len(raw) < 4 or struct.unpack_from("<H", raw, 0)[0] != 1:
            return kept, held
        for (dir_id, objectid, _, kind), v2, count, body, _ in fs._leaf_items(raw, number, None):
            key = dir_id, objectid
            if kind == TYPE_STAT and key in above:
                kept[key] = struct.unpack_from("<I", body, 40)[0] if v2 and len(body) >= 44 else None
            elif kind == TYPE_DIRECTORY:
                for name, child, _ in fs._entries_of(body, count):
                    item = named.get(child)
                    if item is not None and item["parent"] == key and \
                            escape_component(name.decode("utf-8", "backslashreplace")) == item["name"]:
                        held.add(child)
        return kept, held

    copied: dict = {}                   # folder -> {transaction: its generation then}
    last: dict = {}                     # object -> the newest transaction that has its name
    for trans, real, _, raw in fs.journal_copies():
        kept, held = look(raw, real)
        for key, generation in kept.items():
            copied.setdefault(key, {})[trans] = generation
        for child in held:
            last[child] = max(trans, last.get(child, trans))
    now: dict = {}
    for number in fs.tree_nodes if above else ():
        try:
            now.update(look(fs.block(number), number)[0])
        except ReiserError:
            continue
    out = []
    for item in found:
        child, parent = item["object"], item["parent"]
        if not item["name"]:
            out.append((True, None))
            continue
        then, tied = None, child in last and item["transaction"] is not None
        if child in last:
            earlier = [t for t in copied.get(parent, ()) if t <= last[child]]
            then = copied[parent][max(earlier)] if earlier else None
        elif item["transaction"] is None:
            try:
                kept, held = look(fs.block(item["leaf"]), item["leaf"])
            except ReiserError:
                kept, held = {}, set()
            tied = child in held
            then = kept.get(parent) if tied else None
        said, same = [], True
        if not tied:
            said.append("the name may be an earlier or later file's with this key: it is from another leaf than the file")
        if parent in above and (then is None or now.get(parent) is None):
            said.append("the folder may be a later one with the key of the file's own")
        elif parent in above and then != now[parent]:
            same = False
            said.append("its folder is deleted: the live folder with that key is a later one")
        out.append((same, "; ".join(said) or None))
    return out


def _xfs_block_owner(fs, daddr: int) -> int | None:
    """The owner of the v5 directory block now at `daddr` (512-byte units) of the volume, if it is one."""
    try:
        fs.fh.seek(daddr * 512)
        head = fs.fh.read(48)
    except Exception:
        return None
    if head[:4] in (b"XDB3", b"XDD3"):
        return struct.unpack_from(">Q", head, 40)[0]
    return None


def _pieces_reader(fs, pieces, size: int):
    """read(offset, length) over F2FS pieces (holes as zeros), for filetype.describe."""
    def read(offset: int, length: int) -> bytes:
        end = min(offset + length, size)
        if offset >= end:
            return b""
        out = bytearray(end - offset)
        for start, run, at, inline in pieces:
            lo, hi = max(offset, start), min(end, start + run)
            if lo >= hi:
                continue
            if inline is not None:
                out[lo - offset:hi - offset] = inline[lo - start:hi - start].ljust(hi - lo, b"\0")
            elif at is not None:
                fs.fh.seek(at + lo - start)
                out[lo - offset:hi - offset] = fs.fh.read(hi - lo).ljust(hi - lo, b"\0")
        return bytes(out)
    return read


def _hash_deleted(chunks, data: str, in_blocks: bool) -> tuple[str, str]:
    """(SHA-256 of a deleted file's bytes, `data` with ONLY_ZEROS before it where blocks were read and all is zeros)."""
    sha, zeros = bulkhash.sha256(), Zeros()
    for chunk in chunks:
        sha.update(chunk)
        zeros.take(chunk)
    return sha.hexdigest(), f"{ONLY_ZEROS}; {data}" if in_blocks and zeros.only else data


def _live_overlap(entries):
    """overlaps(offset, length): whether a live file's data runs hold any of those volume bytes now."""
    import bisect

    spans = sorted((at, at + n) for e in entries for at, n in (e.runs or []) if at is not None)
    starts = [a for a, _ in spans]
    widest = max((b - a for a, b in spans), default=0)

    def overlaps(at: int, n: int) -> bool:
        i = bisect.bisect_left(starts, at - widest)
        while i < len(spans) and spans[i][0] < at + n:
            if spans[i][1] > at:
                return True
            i += 1
        return False
    return overlaps


def _read_pieces(fh, pieces, size: int, chunk: int = 1 << 20):
    """The bytes of (file offset, length, volume offset or None, inline bytes or None) pieces, holes as zeros."""
    def zeros(n: int):                  # a hole, in chunks: never one allocation of its whole length
        for here in range(0, n, chunk):
            yield bytes(min(chunk, n - here))

    position = 0
    for start, length, at, inline in pieces:
        if start >= size:
            break
        if start > position:
            yield from zeros(start - position)
        length = min(length, size - start)
        if inline is not None:
            yield inline[:length].ljust(length, b"\0")
        else:
            for here in range(0, length, chunk):
                n = min(chunk, length - here)
                if at is None:
                    yield bytes(n)
                else:
                    fh.seek(at + here)
                    yield fh.read(n).ljust(n, b"\0")
        position = start + length
    if position < size:
        yield from zeros(size - position)


def run_reiserfs_deleted(session, opts, log) -> Result:
    """ReiserFS: files and folders the journal's copies of leaves still hold and the live tree does not (cdexp/
    reiserfs.py history): their stat data, the name a logged directory entry gave them, and the data their logged
    items name."""
    import stat as statmod

    from .. import filetype
    from ..reiserfs import ReiserFS

    if session.volume.fs_type != "reiserfs" or not isinstance(session.volume.fs, ReiserFS):
        raise SystemExit("reiserfs-deleted works on ReiserFS volumes only")
    fs = session.volume.fs
    found = fs.history(log)
    hashing = not getattr(opts, "no_hash", False)
    overlaps = _live_overlap(fs.entries())
    reused, compared = _reiserfs_reused(fs, found)
    names = _reiserfs_names(fs, found)
    not_read = fs.not_read
    result = Result("reiserfs-deleted", [(c, c.replace("_", " ")) for c in REISERFS_DELETED_COLUMNS], [], {})
    budget = {"bytes": _ops.MAX_TOTAL_HASHED}

    def rows():
        for item, (reused_by, taken), (same_folder, name_note) in zip(found, reused, names):
            info = item["stat"]
            mode = info.get("mode")
            kind = ("dir" if statmod.S_ISDIR(mode) else "file" if statmod.S_ISREG(mode) else "symlink"
                    if statmod.S_ISLNK(mode) else "other") if mode is not None else "other"
            size = info.get("size", 0) if kind in ("file", "symlink") else 0
            pieces = fs._pieces(item["object"], size, item["items"]) if size else []
            runs, data_map, complete = _run_columns(pieces, size)
            held = sum(n for _, n, at, inline in pieces if at is not None or inline is not None)
            holes = sum(n for _, n, at, inline in pieces if at is None and inline is None)
            rest = [f"{holes} bytes in holes"] if holes else []
            if held + holes < size:
                rest.append("the rest: no logged item names it")
            data = None if kind not in ("file", "symlink") else "empty" if not size else (
                f"{held} of {size} bytes named by the logged items" + (f" ({'; '.join(rest)})" if rest else ""))
            overlap = any(overlaps(a, n) for a, n in runs) if runs else None
            kinds, digest = {"file_type": None, "type_mismatch": None}, None
            name = item["name"] or f"(object {item['object'][0]}/{item['object'][1]})"
            if kind == "file" and size and held:
                kinds = filetype.describe(name, _pieces_reader(fs, pieces, size), size)
                # none where the bytes there are another file's, or part of the file is not known: as in ext-deleted
                if hashing and not (overlap or taken or held + holes < size) and size <= budget["bytes"]:
                    budget["bytes"] -= size
                    digest, data = _hash_deleted(_read_pieces(fs.fh, pieces, size), data, bool(runs))
            parent = item["parent_path"] if same_folder else None
            path = (f"{parent.rstrip('/')}/{name}" if parent is not None else
                    f"(folder {item['parent'][0]}/{item['parent'][1]})/{name}" if item["parent"] else f"?/{name}")
            yield {"path": path, "name": item["name"], "kind": kind, "size": size if kind != "dir" else None,
                   "object": f"{item['object'][0]}/{item['object'][1]}",
                   "parent_object": f"{item['parent'][0]}/{item['parent'][1]}" if item["parent"] else None,
                   "name_note": name_note, "transaction": item["transaction"], "journal_block": item["journal_block"],
                   "leaf_block": item["leaf"],
                   "modified": cli._time_full(_ns_or_none(info.get("mtime"))),
                   "changed": cli._time_full(_ns_or_none(info.get("ctime"))),
                   "accessed": cli._time_full(_ns_or_none(info.get("atime"))), "data": data,
                   "data_runs": ";".join(f"{a}+{n}" for a, n in runs) or None,
                   "unread_bytes": unread_in_runs(session, runs) if runs else None,
                   "data_map": data_map, "runs_complete": complete,
                   "live_overlap": overlap, "reused_by": reused_by, **kinds, "sha256": digest, "found_in": item["found_in"]}
        result.summary.update(found=len(found), free_space=sum(i["found_in"] == "free space" for i in found))
        result.notes.append(f"{len(found)} file(s) and folder(s) the journal's copies of leaves, or leaves left in "
                            f"free space, hold and the live tree does not (deleted, or made and removed between "
                            f"commits). ReiserFS logs whole leaves; the journal is a ring, so only its latest "
                            f"transactions are there, and each file is given as its newest copy left has it, which need not "
                            f"be its last state; a leaf the tree let go when it shrank stays in free space until "
                            f"written over (found_in says which; a free-space find has no transaction, and the "
                            f"journal's copy wins where both hold one; \"journal, not replayed yet: not deleted\": a "
                            f"file Linux puts in the tree when it next mounts the volume). A direct "
                            f"item's bytes are read from that copy; an indirect item's blocks may have "
                            f"been reused since (live_overlap: a live file holds some now; reused_by: the tree or another "
                            f"deleted object had some later, so the bytes there are not this file's. A file of "
                            f"which no copy is left cannot be seen to have had them). data_runs are volume "
                            f"byte OFFSET+LENGTH ranges, read with {rawread.how_to_read()}; data_map gives each "
                            f"run's place in the file (FILEOFF@VOLOFF+LEN), and runs_complete is false when part of "
                            f"the file has no run")
        result.notes.extend(not_read[:20] + ([f"{len(not_read) - 20} more such note(s)"] if len(not_read) > 20 else []))
        if not compared:
            result.notes.append("too many blocks to compare every deleted object's with the others': reused_by says "
                                "which were not, and those have no sha256")

    def as_csv(rows, _summary):
        yield _csv_line(REISERFS_DELETED_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in REISERFS_DELETED_COLUMNS])

    result.rows = _counting_unread(session, result, rows())
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


def _ns_or_none(seconds):
    return seconds * 1_000_000_000 if seconds else None


def run_f2fs_deleted(session, opts, log) -> Result:
    """F2FS: files whose inodes' older copies are left in the log's node segments (cdexp/f2fs.py history): deleted
    files, with their own name, folder, times and data where it is still named; --earlier adds earlier versions of
    live files. Reads the segment summary area and every node segment."""
    import stat as statmod

    from .. import filetype
    from ..f2fs import BLOCK, F2fsError, F2fsFS, _Cluster

    if session.volume.fs_type != "f2fs" or not isinstance(session.volume.fs, F2fsFS):
        raise SystemExit("f2fs-deleted works on F2FS volumes only")
    fs = session.volume.fs
    found = fs.history(log, earlier=bool(getattr(opts, "earlier", False)))
    hashing = not getattr(opts, "no_hash", False)
    overlaps = _live_overlap(fs.entries())
    again = fs.later_with_its_number(found)
    named = {e.ref: e.path for e in fs.entries()}
    for item in found:
        named.setdefault(item["nid"], item["name"] + ", deleted too")

    def reused_by(item) -> str | None:
        others = item["others"]
        if others == "node":
            return "the file system's own nodes"
        if others is not None and others[0] == item["nid"]:
            return "another part of this file"
        if others is not None:
            return f"node {others[0]}" + (f" ({named[others[0]]})" if others[0] in named else "")
        later = again.get((item["nid"], item["inode"]["generation"]))
        return f"node {item['nid']} ({later['name']}, a later file of the same number)" if later else None
    result = Result("f2fs-deleted", [(c, c.replace("_", " ")) for c in F2FS_DELETED_COLUMNS], [], {})
    budget = {"bytes": _ops.MAX_TOTAL_HASHED}

    def rows():
        unknown = 0
        for item in found:
            ino = item["inode"]
            mode = ino["mode"]
            kind = ("dir" if statmod.S_ISDIR(mode) else "file" if statmod.S_ISREG(mode) else "symlink"
                    if statmod.S_ISLNK(mode) else "other")
            pieces, notes = fs.history_pieces(item)
            size = ino["size"] if kind in ("file", "symlink") else 0
            runs, data_map, complete = _run_columns(pieces, size)
            clusters = [p for p in pieces if isinstance(p[3], _Cluster)]
            if kind not in ("file", "symlink"):
                data = None
            elif pieces and isinstance(pieces[0][3], bytes):
                data = "inline: held in the inode copy"
            elif not size:
                data = "empty"
            else:
                packed = sum(max(0, min(n, size - start)) for start, n, _, _ in clusters)
                held = sum(n for _, n in runs) + packed
                data = (f"{held} of {size} bytes named by the inode copy and the nodes still its own"
                        + (f" ({packed} in compressed clusters, whose blocks data_runs leave out)" if packed else "")
                        + (f" ({len(notes)} node(s) freed or reused: their part is unknown)" if notes else ""))
                unknown += bool(notes)
            held_in = runs + [(b * BLOCK, BLOCK) for p in clusters for b in p[3].blocks]
            overlap = any(overlaps(a, n) for a, n in held_in) if held_in else None
            again_by = reused_by(item) if held_in else None
            kinds = {"file_type": None, "type_mismatch": None}
            digest = None
            if kind == "file" and size and pieces:
                # none where the bytes there are something else's, or part of the file is not known: as in ext-deleted.
                # A live file's earlier version shares the blocks not written since: those are its own
                other = again_by or overlap and item["state"].startswith("deleted")
                try:
                    kinds = filetype.describe(item["name"], _pieces_reader(fs, pieces, size), size)
                    if hashing and not (other or notes) and size <= budget["bytes"]:
                        budget["bytes"] -= size
                        digest, data = _hash_deleted(fs.read_pieces(pieces, size), data, bool(runs))
                except F2fsError as exc:            # a compressed cluster whose blocks hold something else now, or zeros
                    data += f"; not read: {exc}"
            parent = item["parent_path"]
            path = (f"{parent.rstrip('/')}/{item['name']}" if parent is not None
                    else f"(folder inode {ino['parent']})/{item['name']}")
            yield {"path": path, "name": item["name"], "kind": kind, "size": size if kind != "dir" else None,
                   "state": item["state"], "node_id": item["nid"], "parent_inode": ino["parent"],
                   "copies": item["copies"], "inode_block": item["block"],
                   "modified": cli._time_full(ino["mtime"]), "changed": cli._time_full(ino["ctime"]),
                   "accessed": cli._time_full(ino["atime"]), "created": cli._time_full(ino["btime"]),
                   "data": data, "data_runs": ";".join(f"{a}+{n}" for a, n in runs) or None,
                   "unread_bytes": unread_in_runs(session, runs) if runs else None,
                   "data_map": data_map, "runs_complete": complete,
                   "live_overlap": overlap, "reused_by": again_by, **kinds, "sha256": digest}
        deleted = sum(1 for f in found if f["state"].startswith("deleted"))
        result.summary.update(found=len(found), deleted=deleted)
        result.notes.append(f"{len(found)} file(s) found in older inode copies ({deleted} deleted). F2FS writes "
                            f"every change of a node to a new block, so a deleted file's inode stays in a node "
                            f"segment, with its own name and folder, until the segment is cleaned. Its data is "
                            f"what that copy names: inline bytes, the inode's own addresses, and nodes still its "
                            f"own; live_overlap says a live file holds some of those blocks now (its data was "
                            f"written over); reused_by says what the volume's segment summaries give a block of "
                            f"them to now, also when that was deleted since: the bytes there are not this file's; "
                            f"data_runs are volume byte OFFSET+LENGTH ranges, read with "
                            f"{rawread.how_to_read()}; data_map gives each run's place in the file "
                            f"(FILEOFF@VOLOFF+LEN), and runs_complete is false when part of the file has no run")
        if unknown:
            result.notes.append(f"{unknown} file(s) have part of their data in nodes since freed or reused")

    def as_csv(rows, _summary):
        yield _csv_line(F2FS_DELETED_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in F2FS_DELETED_COLUMNS])

    result.rows = _counting_unread(session, result, rows())
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


def _ext_time(ns) -> str | None:
    return cli._time_full(ns, nine=True) if ns is not None else None


def _ext_dtime(seconds) -> str | None:
    return _ext_time(seconds * 1_000_000_000) if seconds else None


def _external_journal(session, opts, fs, notes):
    """The jbd2 journal's bytes on another volume of the same disk, named with --journal-volume (an external journal:
    mke2fs -O journal_dev, its own ext superblock, the jbd2 superblock in the block after it), checked to be the one
    this file system names (s_journal_uuid); or None. With no volume named, an external journal gets a note saying where
    it is (the round 14 item: external journals)."""
    import uuid as _uuid

    from ..disk import SubFile, get_volume

    sb = fs.sb
    wanted = bytes(sb.s_journal_uuid)
    external = bool(sb.s_feature_compat & COMPAT_HAS_JOURNAL) and not sb.s_journal_inum
    label = getattr(opts, "journal_volume", None)
    if not label:
        if external:
            notes.append(f"the journal is on another device (an external journal, UUID {_uuid.UUID(bytes=wanted)}), "
                         f"not read: name its volume with --journal-volume LABEL (API journal_volume)")
        return None
    if not external:
        raise SystemExit("--journal-volume: this volume's journal is inside it, not on another device")
    try:
        other = get_volume(session.disk, label, getattr(session, "keys", None) or {})
    except Exception as exc:
        raise SystemExit(f"--journal-volume {label}: {cli._printable(str(exc))[:200]}")
    other.fh.seek(1024)
    head = other.fh.read(1024)
    if len(head) < 1024 or struct.unpack_from("<H", head, 0x38)[0] != 0xEF53 or \
            not struct.unpack_from("<I", head, 0x60)[0] & JOURNAL_DEV:
        raise SystemExit(f"--journal-volume {label}: not an ext external journal device (no journal_dev superblock)")
    if head[0x68:0x78] != wanted:
        raise SystemExit(f"--journal-volume {label}: its UUID {_uuid.UUID(bytes=head[0x68:0x78])} is not the one "
                         f"this file system's journal has ({_uuid.UUID(bytes=wanted)})")
    block = 1024 << min(struct.unpack_from("<I", head, 0x18)[0], 6)
    # the jbd2 superblock is in the block after the ext superblock's; the journal's block numbers (s_first, s_maxlen)
    # count from the device's start, as the kernel's do (ext4_get_dev_journal)
    start = (1024 // block + 1) * block
    notes.append(f"the journal read from volume {cli._printable(label)}, an external journal device (UUID "
                 f"{_uuid.UUID(bytes=wanted)})")
    return SubFile(other.fh, 0, other.size), start, other


def _ext_journal(volume, notes, log, external=None):
    """_ext_journal_read, with a note first where the journal lies on sectors nobody read: its walk reads every block."""
    from .. import neverread

    look = neverread.Aside(external[2] if external else volume)
    found = look.during(lambda: _ext_journal_read(volume.fs, notes, log, external))
    if look.gap:
        notes.insert(0, neverread.journal_said(look.gap, "the journal"))
    return found


def _ext_journal_read(fs, notes, log, external=None):
    """(journal, its transactions oldest first), or (None, []) with a note. `external`: the journal's bytes on another
    device (_external_journal)."""
    from .. import jbd2

    if external is not None:
        try:
            journal = jbd2.Journal(external[0], notes, superblock_at=external[1])
        except (ValueError, OSError, EOFError) as exc:
            notes.append(f"no journal read: {exc}")
            journal = None
    elif fs.sb.s_feature_compat & COMPAT_HAS_JOURNAL and not fs.sb.s_journal_inum:
        return None, []                             # an external journal not named: _external_journal noted it
    else:
        journal = jbd2.Journal.open(fs, notes)
    if journal is None:
        return None, []
    log("reading the journal")
    txs = journal.transactions(log)
    notes.append(f"journal: {journal.last - journal.first} blocks of {journal.block_size} bytes, {len(txs)} "
                 f"transactions ({sum(t.intact for t in txs)} intact), sequence {journal.sequence} at the log start; "
                 + ("the log is not empty (the volume was not unmounted cleanly): the transactions from there on "
                    "are replayed on the next mount, and their blocks may not all be on the volume yet"
                    if journal.start
                    else "the log is empty (unmounted cleanly)"))
    return journal, txs


def _journal_places(fs, journal):
    """A function giving a journal block's byte offset on the volume; None for a journal on another device, or a block
    its inode maps nowhere."""
    if not fs.sb.s_journal_inum:
        return lambda block: None
    try:
        runs = fs.get_inode(fs.sb.s_journal_inum).dataruns()
    except Exception:       # noqa: BLE001 - where a copy is, is an aside: its data stands without it
        return lambda block: None

    def place(block):
        for start, count in runs:
            if block < count:
                return None if start is None else (start + block) * journal.block_size
            block -= count
        return None
    return place


def _tx_text(tx) -> str:
    return f"sequence {tx.sequence}, committed {_ext_time(tx.commit_ns) or '(no commit block)'}"


def _earlier_name(heard, created: int):
    """(name, when, basis) of an inode's earlier file, the one before the file made at `created`: the name live in
    the last journal copy committed before then (live-before-reuse), or with none live, the deleted entry first seen
    latest before then, a deleted entry appearing as its file is unlinked (latest-deleted-entry-before-reuse; a tie
    names no one file). `heard`: (transaction, block, entry) of the names the journal's directory copies hold."""
    name, when = None, None
    for tx, _, entry in heard:
        if entry["state"] == "live" and tx.commit_ns is not None and tx.commit_ns < created and \
                (when is None or tx.commit_ns >= when):
            name, when = entry["name"], tx.commit_ns
    if name is not None:
        return name, when, "live-before-reuse"
    first_seen: dict = {}
    for tx, _, entry in heard:
        if tx.commit_ns is not None and tx.commit_ns < created:
            first_seen[entry["name"]] = min(tx.commit_ns, first_seen.get(entry["name"], tx.commit_ns))
    if not first_seen:
        return None, None, None
    latest = max(first_seen.values())
    if list(first_seen.values()).count(latest) != 1:
        return None, None, None
    return next(n for n, t in first_seen.items() if t == latest), latest, "latest-deleted-entry-before-reuse"


MAX_DELETED_AGAIN = 200         # paths deleted more than once, in the summary, and the files listed for each
MAX_DELETED_AGAIN_FILES = 20


def _deleted_again(given, result, no_earlier: bool):
    """The rows as they are, with the paths more than one of them had in the summary (deleted_again): a file deleted, or
    replaced by a new one renamed over it, time after time (the MCP server's round r1224: the generations of one name
    were scattered among 15,835 rows; on that web server the six are /etc/passwd, group and gshadow, root's .viminfo,
    a DHCP file and a lock). Only by a whole path: one name in two folders is two files, and "(deleted directory, inode N)" may be two folders."""
    held: dict = {}         # path -> [files, owners (20 at most), the newest files' (created, deleted, inode, data)]
    past = size = 0
    for r in given:
        if (r["parent_dir"] or "").startswith("/") and r["likely_name"] not in (None, ".", ".."):
            path = r["parent_dir"].rstrip("/") + "/" + r["likely_name"]
            got = held.get(path)
            if got is None and (len(held) >= _ops.MAX_DELETED_PATHS or size + len(path) > _ops.MAX_DELETED_PATH_CHARS):
                past += 1
            else:
                if got is None:
                    got = held[path] = [0, set(), []]
                    size += len(path)
                got[0] += 1
                if r["uid"] is not None and len(got[1]) < 20:
                    got[1].add(r["uid"])
                got[2].append((r["created"] or "", r["deleted"] or "", r["inode"], bool(r["data_runs"])))
                if len(got[2]) > 2 * MAX_DELETED_AGAIN_FILES:       # cut now and then: one path may have them all
                    got[2] = sorted(got[2])[-MAX_DELETED_AGAIN_FILES:]
        yield r
    again = sorted(((path, *got) for path, got in held.items() if got[0] > 1), key=lambda item: (-item[1], item[0]))
    result.summary["deleted_again_paths"] = len(again)
    result.summary["deleted_again"] = [
        {"path": path, "files": count, "uids": sorted(uids),
         "listed": [{"inode": inode, "created": created or None, "deleted": deleted or None, "data": data}
                    for created, deleted, inode, data in sorted(newest)[-MAX_DELETED_AGAIN_FILES:]]}
        for path, count, uids, newest in again[:MAX_DELETED_AGAIN]]
    if again:
        result.notes.append(
            f"{len(again)} path(s) had more than one deleted file (summary.deleted_again"
            + (f", the first {MAX_DELETED_AGAIN}" if len(again) > MAX_DELETED_AGAIN else "") + "): "
            + "; ".join(f"{cli._printable(path)} ({count})" for path, count, _, _ in again[:6])
            + (" and more" if len(again) > 6 else "")
            + ". A program that saves by writing a new file and renaming it over the old one (an editor, useradd, "
              "passwd) deletes the old one each time, so these are as a rule replacements, each dated by its deletion. "
              "By likely_name and parent_dir, so a file whose name the journal no longer has is not counted"
            + ("; earlier files were left out, so there may be more" if no_earlier else ""))
    if past:
        result.notes.append(f"{past} row(s) past the first {len(held)} paths not looked at for deleted_again")


def _ext_listed_places(layout, found, when_gone, direct, reused) -> tuple[list, int]:
    """([(first block, end block, inode, deleted, True)] of what deleted inodes name through a list of blocks (an indirect
    block, or an extent tree's), those lists' own blocks among them, how many inodes' lists were not followed to the end).
    A list's block can have been another file's since, its numbers anyone's: one is followed only where it is free now, no
    inode deleted later names it (`direct`: what the inodes name themselves), the journal shows no later use of it (`reused`)
    and it names blocks of the volume only."""
    import heapq

    from .. import extdeleted

    if not any(_ext_list_pointers(inode) for inode in found.values()):
        return [], 0
    # When the last to name each block was deleted, as (first block, seconds or None) in order: one pass, however many name
    # the same. One whose time is not known may be the last.
    spans = sorted((start, end, gone or float("inf")) for start, end, _, gone, _ in direct)
    open_, at, last = [], 0, []
    for block in sorted({edge for span in spans for edge in span[:2]}):
        while at < len(spans) and spans[at][0] <= block:
            _, end, gone = spans[at]
            heapq.heappush(open_, (-gone, end))
            at += 1
        while open_ and open_[0][1] <= block:
            heapq.heappop(open_)
        last.append((block, -open_[0][0] if open_ else None))
    last_starts = [first for first, _ in last]
    out, short, left = [], 0, [_ops.MAX_LIST_BYTES]
    for number, inode in found.items():
        if not _ext_list_pointers(inode):
            continue
        gone, notes, own = when_gone(inode), [], set()
        still_open = not gone and layout.inode_in_use(number) is True

        def read(block, number=number, gone=gone, still_open=still_open, notes=notes, inode=inode, own=own):
            own.add(block)
            if 0 < block < layout.block_count and len(direct) + len(out) < _ops.MAX_BLOCK_CLAIMS:
                out.append((block, block + 1, number, gone or None, True))
            segment = bisect.bisect_right(last_starts, block) - 1       # (a list that a list names is looked up too)
            rival = last[segment][1] if segment >= 0 else None
            left[0] -= 64               # of its bytes: a list that is not followed costs its look-ups too
            if left[0] <= 0 or layout.block_in_use(block) is not False and not still_open or \
                    rival and rival >= gone or reused(block, number, inode, own):
                notes.append("not followed")        # (said here: the reader of an extent tree says nothing of it)
                return b""
            left[0] -= layout.block_size
            data = layout.read_block(block) or b""
            node = extdeleted.extent_header(data)
            if inode["flags"] & extdeleted.EXTENTS_FL:
                bad = node is None
            else:                       # (its first number can look like a node's mark: a node has its own size too)
                bad = node is not None and struct.unpack_from("<H", data, 4)[0] == (len(data) - 12) // 12 or any(
                    n >= layout.block_count for (n,) in struct.iter_unpack("<I", data[:len(data) - len(data) % 4]))
            if bad:
                notes.append("no list")
                return b""
            return data
        read.__self__ = layout          # where _block_map finds the block size
        named = {(start, count) for _, start, count, _ in extdeleted.extents(inode)}
        for _, start, count, uninit in extdeleted.extents(inode, read, notes):
            if start + count > layout.block_count:
                notes.append("outside the volume")
                continue
            if uninit or not start or (start, count) in named:
                continue
            if len(direct) + len(out) >= _ops.MAX_BLOCK_CLAIMS:
                break
            out.append((start, start + count, number, gone or None, True))
        short += bool(notes)
    return out, short


def _ext_list_pointers(inode) -> list[int]:
    """The blocks of an inode's list of blocks that the inode itself names."""
    from .. import extdeleted

    if inode["kind"] not in ("file", "directory", "symlink") or extdeleted.inline_data(inode) is not None:
        return []
    if not inode["flags"] & extdeleted.EXTENTS_FL:
        if inode["kind"] == "symlink" and inode["size"] < 60:
            return []                   # its target is there
        return [p for p in struct.unpack_from("<15I", inode["i_block"], 0)[12:] if p]
    header = extdeleted.extent_header(inode["i_block"])
    if header is None or not header[1]:
        return []
    return [hi << 32 | lo for lo, hi in (struct.unpack_from("<IH", inode["i_block"], 12 + 12 * i + 4)
                                         for i in range(min(header[0], 4)))]


def run_ext_deleted(session, opts, log) -> Result:
    """ext: deleted inodes from every group's inode table (cdexp/extdeleted.py), with the names and earlier extents
    the journal's copies of inode-table and directory blocks still hold (cdexp/jbd2.py). No file is extracted."""
    import hashlib
    import stat as statmod

    from .. import extdeleted, filetype, jbd2

    fs, layout, notes = _ext_layout(session, "ext-deleted")
    hashing = not getattr(opts, "no_hash", False)
    since, until = cli._when(getattr(opts, "after", None)), cli._when(getattr(opts, "before", None))
    excludes = [g.lower() for g in getattr(opts, "exclude", None) or ()]
    no_earlier = bool(getattr(opts, "no_earlier_files", False))
    excluded, left_out = {"count": 0}, {"count": 0}
    outside = {"count": 0}
    # --uid N: only inodes whose last owner is one of these (the MCP server's round r1217: 17 generations of
    # PostgreSQL's stats files buried the web server user's files)
    uids = {int(u) for u in getattr(opts, "uids", None) or ()}
    other_owner = {"count": 0}
    churn: list = []                # (earlier files, inode, likely path) of inodes with earlier files
    log("reading the inode tables")
    found = dict(extdeleted.scan(layout, log, notes))
    copies: dict = collections.defaultdict(list)
    names: dict = collections.defaultdict(list)
    capped: dict = {"copies": set(), "names": set(), "names_now": set(), "names_listed": set()}   # inodes cut short
    # What the journal says of directories, each a list in its order: blocks and inode numbers are used again, so what
    # a name's folder was is asked for the transaction that logged the name, not of the last one
    generations: dict = collections.defaultdict(list)       # an inode number: (order, generation)
    dir_runs: dict = collections.defaultdict(list)          # a directory inode: (order, its block ranges)
    dir_blocks: dict = collections.defaultdict(list)        # a block: (order, the directory inode that held it)
    dir_up: dict = collections.defaultdict(list)            # a directory inode: (order, its parent, by "..")
    dir_name: dict = collections.defaultdict(list)          # and (order, its name, the block naming it, that one's ".")
    # Which blocks the journal gives to which file, and when: a block free now may have held another file's data since
    # (first block, end block, last order seen, inode or None, generation or the block listing it, first order seen)
    claims: list = []
    held: dict = {}                 # an inode number's last such ranges: [generation, ranges, first order, last order]
    nodes: dict = collections.defaultdict(list)     # a block outside the fixed structures: (order, its tag)
    logged_last: dict = {}          # a block outside the fixed structures: the last transaction that logged it
    bitmaps: dict = collections.defaultdict(list)       # a group: (order, the tag of its block bitmap's copy)
    metadata: dict = collections.defaultdict(list)      # and (order, the bit) of its blocks that are metadata in the journal
    room = {"left": _ops.MAX_PARENT_RANGES, "blocks": 1 << 24}

    def remember(history, order, *what):
        if room["left"] > 0 and (not history or history[-1][1:] != what):
            history.append((order, *what))
            room["left"] -= 1
            return True
        return False

    def claim(runs, order, inode, generation, first):
        for start, count in runs[:max(0, _ops.MAX_BLOCK_CLAIMS - len(claims))]:
            claims.append((start, start + count, order, inode, generation, first))

    def claimed_by_inode(number, inode, order):
        runs = [(b, n) for _, b, n, _ in extdeleted.extents(inode)] if inode["links"] else []
        last = held.get(number)
        if last and last[:2] == [inode["generation"], runs]:
            last[3] = order
            return
        if last:
            claim(last[1], last[3], number, last[0], last[2])
        held[number] = [inode["generation"], runs, order, order]

    def upto(history, order):
        """The last item of `history` from transaction `order` or before, or None."""
        return next((item for item in reversed(history or ()) if item[0] <= order), None)
    txs = []
    if found:
        journal, txs = _ext_journal(session.volume, notes, log, _external_journal(session, opts, fs, notes))
        if journal is not None:
            in_journal = _journal_places(fs, journal)
            for tx, tag, kind, group, decoded in jbd2.logged_blocks(journal, layout, txs, log):
                if tx.intact and kind in jbd2.FILE_BLOCKS:
                    logged_last[tag.fs_block] = tx.order
                    nodes[tag.fs_block].append((tx.order, tag))
                    if kind != jbd2.OTHER:
                        where, bit = layout.place_in_bitmap(tag.fs_block)
                        metadata[where].append((tx.order, bit))
                    if kind != "directory" and kind != "xattr block":
                        claim(extdeleted.listed_blocks(journal.logged(tag), layout), tx.order, None, tag.fs_block,
                              tx.order)
                if kind == "block bitmap" and tx.intact:
                    bitmaps[group].append((tx.order, tag))
                if kind == "inode table":
                    place = in_journal(tag.journal_block)
                    for number, inode in decoded:
                        if inode and tx.intact:
                            claimed_by_inode(number, inode, tx.order)
                            remember(generations[number], tx.order, inode["generation"])
                            if inode["kind"] == "directory" and inode["links"]:
                                runs = tuple((b, b + min(n, MAX_PARENT_RUNS)) for _, b, n, _ in
                                             extdeleted.extents(inode))
                                if remember(dir_runs[number], tx.order, runs):
                                    for start, end in runs:
                                        room["blocks"] -= end - start
                                        for b in range(start, end) if room["blocks"] > 0 else ():
                                            remember(dir_blocks[b], tx.order, number)
                        if number in found and inode and place is not None:     # where this copy is, on the volume
                            inode["at"] = place + layout.inode_offset(number) % layout.block_size
                        if number in found and inode and len(copies[number]) < _ops.MAX_COPIES_PER_INODE:
                            copies[number].append((tx, inode))
                        elif number in found and inode:
                            capped["copies"].add(number)
                elif kind == "directory":
                    for entry in decoded:
                        if entry["name"] in (b".", b".."):      # what a folder calls itself, not its name
                            continue
                        if entry["inode"] in found and len(names[entry["inode"]]) < _ops.MAX_COPIES_PER_INODE:
                            names[entry["inode"]].append((tx, tag.fs_block, entry))
                        elif entry["inode"] in found:
                            capped["names"].add(entry["inode"])
                    own = next((e["inode"] for e in decoded[:2] if e["name"] == b"." and e["state"] == "live"), None)
                    up = next((e["inode"] for e in decoded[:2] if e["name"] == b".." and e["state"] == "live"), None)
                    if own and up:
                        remember(dir_up[own], tx.order, up)
                    for e in decoded:
                        e["folder"] = own
                        if e["type"] == "directory" and e["state"] == "live" and e["name"] not in (b".", b".."):
                            remember(dir_name[e["inode"]], tx.order, e["name"], tag.fs_block, own)
    for number, (generation, runs, first, order) in held.items():
        claim(runs, order, number, generation, first)
    if len(claims) >= _ops.MAX_BLOCK_CLAIMS:
        notes.append(f"more than {_ops.MAX_BLOCK_CLAIMS} block ranges in the journal: blocks used again since are looked "
                     f"for in the first only")
    claims.sort(key=lambda c: c[:3])
    # What deleted inodes themselves still name (ext2 as Linux wrote it before the ext4 driver did: it left the block map).
    in_place, cut = [], False           # (first block, end block, inode, deleted: seconds or None, by a list of blocks)

    def when_gone(inode):
        gone = inode["dtime"] or 0      # (on the orphan list, the next inode's number: no time)
        return gone if inode["links"] or gone > layout.inodes_count else 0
    for number, inode in found.items():
        gone = when_gone(inode)
        for _, start, count, uninit in extdeleted.extents(inode):
            if uninit or not start:
                continue
            if len(in_place) >= _ops.MAX_BLOCK_CLAIMS:
                cut = True
                break
            in_place.append((start, start + count, number, gone or None, False))
    claim_starts = [c[0] for c in claims]
    claim_ends = list(itertools.accumulate((c[1] for c in claims), max))    # the furthest end up to each
    by_order = {tx.order: tx for tx in txs}
    bs = layout.block_size
    # Names on the volume now: deleted entries left in the slack of the live directories' blocks, naming a deleted
    # inode (the cdexp MCP server's round 14). Read through the index's directories, whose blocks indexing read.
    now_names: dict = collections.defaultdict(list)
    index = getattr(session, "index", None)
    if found and index is not None:
        log("reading the live directories' blocks for deleted names")
        read_bytes = 0
        for count, row in enumerate(index.db.execute(
                "SELECT path, ref FROM entries WHERE kind = 'dir' AND deleted = 0 AND ref IS NOT NULL")):
            if count >= MAX_PARENT_DIRS or read_bytes >= MAX_NOW_NAME_BYTES:
                notes.append(f"names in the live directories' slack: read in the first {count} directories only")
                break
            try:
                data = fs.get_inode(row["ref"]).open().read(MAX_DIR_READ)
            except Exception:
                continue
            read_bytes += len(data)
            for at in range(0, len(data) - bs + 1, bs):
                for entry in extdeleted.dir_entries(data[at:at + bs], layout.inodes_count, layout.filetype) or ():
                    if entry["name"] in (b".", b".."):
                        continue
                    if entry["state"] == "slack" and entry["inode"] in found and \
                            len(now_names[entry["inode"]]) < _ops.MAX_NAMES_PER_INODE:
                        now_names[entry["inode"]].append(row["path"].rstrip("/") + "/" + extdeleted.name_text(
                            entry["name"]))
                    elif entry["state"] == "slack" and entry["inode"] in found:
                        capped["names_now"].add(entry["inode"])
    result = Result("ext-deleted", [(c, c.replace("_", " ")) for c in EXT_DELETED_COLUMNS], [], {})
    owners: list | None = None
    owner_starts: list = []
    live_dirs: dict = {}

    def directory_of(tx, block, entry):
        """The directory whose data held file system block `block` when transaction `tx` logged it with `entry`: the
        one the copy itself names (its "." entry), or whose inode held the block by then, else the live directory
        whose extents hold it now; its path from the live index, or rebuilt from the journal's names and ".."
        entries, a part it cannot place given as "(deleted directory, inode N)". None where it is not known."""
        own = entry.get("folder") or (upto(dir_blocks.get(block), tx.order) or (0, None))[1]
        return directory_path(own, tx.order) if own else live_owner(block, tx.order)

    def live_owner(block, order):
        import bisect

        live_owners()
        at = bisect.bisect_right(owner_starts, block) - 1
        if at >= 0 and block < owners[at][1]:
            was = upto(dir_runs.get(owners[at][3]), order)
            if was is None or not was[1] or any(start <= block < end for start, end in was[1]):
                return owners[at][2]
        return None

    def generation_at(inode, order):
        past = generations.get(inode)
        return (upto(past, order) or past[0])[1] if past else None

    def directory_path(inode, order, depth=0):
        live_owners()
        if inode == 2:
            return "/"
        generation = generation_at(inode, order)
        if inode in live_dirs and (generation is None or generation == generations[inode][-1][1]):
            return live_dirs[inode]
        named = [n for n in dir_name.get(inode, ()) if generation_at(inode, n[0]) == generation]
        if depth > 64 or not named:
            return f"(deleted directory, inode {inode})"
        _, name, block, folder = upto(named, order) or named[0]
        parent = folder or (upto(dir_blocks.get(block), order) or upto(dir_up.get(inode), order) or (0, None))[1]
        above = directory_path(parent, order, depth + 1) if parent and parent != inode else \
            (live_owner(block, order) or "(deleted directory)")
        return f"{above.rstrip('/')}/{extdeleted.name_text(name)}"

    def live_owners():
        """The live directories' extents as (first block, end block, path) ranges, sorted: one entry per run, not
        per block, and MAX_PARENT_RANGES in all."""
        nonlocal owners, owner_starts
        if owners is None:
            owners = []
            if getattr(session, "index", None) is None:
                return
            rows_ = session.index.db.execute("SELECT path, ref FROM entries WHERE kind = 'dir' AND deleted = 0 AND "
                                             "ref IS NOT NULL LIMIT ?", (MAX_PARENT_DIRS + 1,)).fetchall()
            if len(rows_) > MAX_PARENT_DIRS:
                notes.append(f"more than {MAX_PARENT_DIRS} directories: parent_dir is looked for in the first only")
            for row_ in rows_[:MAX_PARENT_DIRS]:
                live_dirs[row_["ref"]] = row_["path"]
                try:
                    runs = fs.get_inode(row_["ref"]).dataruns()
                except Exception:
                    continue
                for start, count in runs[:MAX_PARENT_RUNS]:
                    if start is not None and count:
                        owners.append((start, start + count, row_["path"], row_["ref"]))
                if len(owners) >= _ops.MAX_PARENT_RANGES:
                    notes.append(f"more than {_ops.MAX_PARENT_RANGES} directory extents: parent_dir is looked for in "
                                 f"the first only")
                    break
            owners.sort()
            owner_starts = [run[0] for run in owners]

    def held_by(number, tx, generation) -> bool | None:
        """Whether the file of this generation held inode `number` at transaction `tx`, by the last copy of the inode
        logged up to then (a new file's inode is logged with its name); None where the journal has none."""
        last = None
        for at, inode in copies.get(number, ()):
            if at.order <= tx.order and at.intact:
                last = inode
        return None if last is None else last["generation"] == generation

    def names_of(number, generation):
        """(the names heard that this generation of the inode could have had, whether any was left out): one heard
        live only while another generation held the number is an earlier or later file's."""
        own, others = set(), set()
        for tx, _, entry in names.get(number, ()):
            if entry["state"] == "live":
                (others if held_by(number, tx, generation) is False else own).add(entry["name"])
        others -= own
        return ([n for n in names.get(number, ()) if n[2]["name"] not in others and not (
            n[2]["state"] == "live" and held_by(number, n[0], generation) is False)], bool(others))

    def used_since(start, count, order, number, generation, own, purse="checks"):
        """[(first, end, transaction, inode or None)]: the parts of a block range the journal gives to another file
        after transaction `order`. `own`: the blocks of the file's own list of blocks."""
        import bisect

        out, at = [], bisect.bisect_left(claim_starts, start + count) - 1
        while at >= 0 and claim_ends[at] > start and budget[purse] > 0:
            budget[purse] -= 1
            first, end, then, inode, whose, _ = claims[at]
            if end > start and then > order and (inode, whose) != (number, generation) and not (
                    inode is None and whose in own):
                out.append((max(first, start), min(end, start + count), by_order[then], inode))
            at -= 1
        return sorted(out, key=lambda x: x[:2])

    given: dict = {}                    # a group: extdeleted.used_again of its bitmaps in the journal

    def bitmaps_of(group):
        """What extdeleted.used_again takes."""
        seen, rest = metadata.get(group, ()), len(metadata.get(group, ()))
        for order, tag in reversed(bitmaps[group]):
            named = bytearray(layout.block_size)
            while rest and seen[rest - 1][0] >= order:
                rest -= 1
                bit = seen[rest][1]
                if bit // 8 < len(named):       # a damaged superblock can give a group more blocks than its bitmap has
                    named[bit // 8] |= 1 << bit % 8
            yield order, journal.logged(tag), int.from_bytes(named, "little")

    def given_again(block, order, purse="checks"):
        """The transaction by which a block was in use again, as the journal's block bitmaps show, after it was free since
        transaction `order`, and not as metadata that the journal has; None where they show no such thing. The caller sees that `budget` has room."""
        group, bit = layout.place_in_bitmap(block)
        if not bitmaps.get(group):
            return None
        if group not in given:
            budget[purse] -= len(bitmaps[group]) * (1 + layout.block_size // 256)      # a crafted journal can have it made often
            again = extdeleted.used_again(bitmaps_of(group))
            budget[purse] -= len(again) // 16
            while given and sum(map(len, given.values())) + len(again) > _ops.MAX_BLOCKS_GIVEN_AGAIN:
                del given[next(iter(given))]
            given[group] = again
        free, used = given[group].get(bit, (order, None))
        return by_order[used] if free > order else None

    def list_reused(block, order, number, generation, own, purse="checks"):
        """How the journal shows that a block of a file's list of blocks, as the volume has it, can be something else since
        transaction `order`; None where it does not."""
        if order is None:
            return None
        if logged_last.get(block, order) > order:
            return f"block {block} of it was written again {_tx_text(by_order[logged_last[block]])}"
        if budget[purse] <= 0:
            return f"block {block} of it was not compared with the journal (too many)"
        if used_since(block, 1, order, number, generation, own - {block}, purse):
            return f"block {block} of it held another file's data since, as the journal shows"
        if given_again(block, order, purse):
            return f"block {block} of it was given to another file since, as the journal's block bitmaps show"
        return f"block {block} of it was not compared with the journal (too many)" if budget[purse] <= 0 else None

    def order_of(number, inode):
        """The last transaction before a deleted inode's deletion; None where its time is not known."""
        gone = when_gone(inode)
        if gone and gone not in orders:
            orders[gone] = max((t.order for t in txs if t.commit_ns is not None and t.commit_ns <= gone * 1_000_000_000),
                               default=min(by_order, default=0) - 1)
        return orders[gone] if gone else None
    orders: dict = {}

    def journaled(block, order, number, generation, own):
        """The place on the volume of the journal's copy of a file's data block, where that differs from what the
        volume has; None where there is none. With data=journal, and for a file with that flag, data goes through the
        journal, and the data of a file deleted soon after never reaches its blocks. A copy counts only from a
        transaction in which the file held the block: one from before is of what the block was then."""
        import bisect

        logged = upto(nodes.get(block), order)
        if logged is None or logged[1].flags & jbd2.FLAG_ESCAPE:
            return None
        since, at = None, bisect.bisect_left(claim_starts, block + 1) - 1
        while at >= 0 and claim_ends[at] > block and budget["checks"] > 0:
            budget["checks"] -= 1
            _, end, _, inode, whose, first = claims[at]
            if end > block and ((inode, whose) == (number, generation) or inode is None and whose in own):
                since = first if since is None else min(since, first)
            at -= 1
        if since is None or logged[0] < since or journal.logged(logged[1]) == layout.read_block(block):
            return None
        return in_journal(logged[1].journal_block)

    def node_reader(order, tree_notes, own, in_volume=None):
        """Reads a block of a file's list of blocks (an extent tree's or an indirect one) as it was at transaction
        `order`: the journal's copy where it has one (Linux empties the list as it deletes the file), else the volume's."""
        def read(block):
            own.add(block)
            logged = upto(nodes.get(block), order) if order is not None else None
            if logged:
                return journal.logged(logged[1])
            if order is not None and logged_last.get(block, order) > order:
                tree_notes.append(f"block {block} of its list of blocks was written since that copy")
            if in_volume is not None:
                in_volume.append(block)
            return layout.read_block(block)
        read.__self__ = layout      # where _block_map finds the block size
        return read

    found_earlier: dict = {}

    def split(number, now):
        return extdeleted.files_of_number(copies.get(number, ()), now, layout.inodes_count)

    def earlier(number, own_copies):
        """(transaction, inode, a later copy's transaction, that copy): the latest journal copy of the same file
        (`own_copies`, from files_of_number) that still gives its data, and the latest one with a name where that is
        another, whose data is lost: what the first gives is then an older state of the file."""
        if not own_copies:
            return None, None, None, None
        key = number, own_copies[0][0].order, own_copies[-1][0].order
        if key not in found_earlier:
            found_earlier[key] = None, None, None, None
            later = None, None
            for tx, inode in reversed(own_copies):
                if inode["size"] and (extdeleted.inline_data(inode) or extdeleted.extents(
                        inode, node_reader(tx.order, [], set()))):
                    found_earlier[key] = tx, inode, *later
                    break
                if inode["links"] and later[0] is None:
                    later = tx, inode
        return found_earlier[key]

    def older_state(later_tx, later, recovery):
        return (f"an older state of the file: a later copy of its inode ({_tx_text(later_tx)}) gives {later['size']} "
                f"bytes and its data is lost; the older one is {recovery}")

    def own_modified(number, inode):
        """(the file's own modification time, where it is from or None for the inode itself). Linux sets a deleted
        file's mtime and ctime when it frees its blocks (ext4_truncate, and ext2's and ext3's before it), so the
        inode's is then the deletion's: the file's own is in the journal's last copy from before it, if any."""
        at, dtime = inode["mtime"], inode["dtime"]
        if at is None or at != inode["ctime"] or inode["links"] or not dtime or (
                dtime > layout.inodes_count and abs(at // 1_000_000_000 - dtime) > 1
                # past 2038 an inode of 128 bytes gets the last second its signed fields hold, and dtime is unsigned
                and not at // 1_000_000_000 == (1 << 31) - 1 < dtime):
            return at, None
        for tx, copy in reversed(copies.get(number, [])):
            if tx.intact and copy["links"] and copy["mode"] and copy["generation"] == inode["generation"] \
                    and copy.get("crtime") == inode.get("crtime"):
                return copy["mtime"], (f"the journal's last copy of the inode with a name ({_tx_text(tx)}): the "
                                       f"deletion set the inode's own")
        return None, ("not known: the inode's is the deletion's, which Linux sets as it frees the blocks (see "
                      "changed), and the journal holds no copy from before it")

    budget = {"checks": _ops.MAX_TOTAL_BITMAP_CHECKS, "bytes": _ops.MAX_TOTAL_HASHED,
              "rivals": _ops.MAX_TOTAL_BITMAP_CHECKS, "lists": _ops.MAX_TOTAL_BITMAP_CHECKS}
    # ("rivals" and "lists" have their own: many of them do not use up the others)
    other_files = {"rows": 0, "omitted": 0}

    def earlier_files(number, files, own, keys):
        """A row for each other file the journal's copies show held this inode number (files_of_number): its own
        times, size, data and likely name, from its latest intact copy (the cdexp MCP server's round 14). Not hashed
        or typed: read data_runs where wanted."""
        others = [(group[-1], group, keys[i]) for i, group in enumerate(files) if i != own]     # the latest copy
        # the newest by the journal's own order (not by crtime, which is the inode's: an edit could move it), and
        # what the cap leaves out counted and said (the commit security review)
        by_order = sorted(others, key=lambda o: o[0][0].order)
        newest = by_order[max(0, len(by_order) - _ops.MAX_EARLIER_FILES):]      # ([-0:] would keep them all)
        other_files["omitted"] += len(others) - len(newest)
        for i, ((tx, inode), group, (key, key_note)) in enumerate(newest):
            generation, made = inode["generation"], inode.get("crtime")
            other_files["rows"] += 1
            # i_dtime is a link in the orphan list, not a time, when it is no more than the inode count and the inode
            # has no links: as for the last file, so an earlier file's is not taken as a moment in 1970 (its name
            # then lost, no commit falling before it) (the engineering review's D-717)
            orphan = bool(inode["dtime"]) and inode["dtime"] <= layout.inodes_count and not inode["links"]
            dtime = None if orphan else inode["dtime"]
            # its name: live in a copy committed while it held the inode, from its making to its deletion (with a
            # second's grace, as the deletion time is whole seconds), and before the next file of the number was made
            ends = [t for t in (newest[i + 1][0][1].get("crtime") if i + 1 < len(newest) else
                                found[number].get("crtime"),
                                dtime * 1_000_000_000 + 1_000_000_000 if dtime else None)
                    if t is not None]
            until = min(ends) if ends else None
            live = [(t.commit_ns, entry["name"], (t, block, entry)) for t, block, entry in names_of(number, generation)[0]
                    if entry["state"] == "live" and t.commit_ns is not None and (made is None or t.commit_ns >= made)
                    and (until is None or t.commit_ns < until)]
            name, name_at = max(live, key=lambda x: (x[0], x[1]))[1:] if live else (None, None)
            # its data by its last copy that gives it: the latest copy is mostly from after the deletion, which clears
            # an inode's size and list of blocks
            data_tx, data, later_tx, later = earlier(number, group)
            data_tx, data = (data_tx, data) if data else (tx, inode)
            inline = extdeleted.inline_data(data)
            runs, recovery, holder = None, None, None
            if inline:
                recovery = f"inline data: held in the journal's copy of the inode ({_tx_text(data_tx)})"
                runs = inline_runs(data, data.get("at"), inline)
            elif data["size"] and data is not inode or extdeleted.extents(data):
                recovery, runs, _, holder, *_ = recover(data, [], data_tx.order, number)
            if later is not None and recovery:
                recovery = older_state(later_tx, later, recovery)
            modified, modified_from = own_modified(number, inode)
            size = data["size"]
            if size == 0 and not inline and statmod.S_ISREG(inode["mode"]) and not extdeleted.extents(inode):
                # the journal's copy is of the inode after it was cleared: 0 is not "an empty file" here either
                # (the cdexp MCP server's round r1113: 37292.c still read as size 0 in an earlier file's row)
                size = None
                recovery = ("its size is not known: this copy of the inode has 0, cleared with its blocks when "
                            "the file was deleted (a file that was empty reads the same)")
            yield {**{c: None for c in EXT_DELETED_COLUMNS}, "inode": number, "kind": inode["kind"],
                   # the folder whose block named it: an earlier file's row had none, so 37292.c's /tmp was
                   # inferred from the inode's other row (the MCP server's round r1218)
                   "parent_dir": directory_of(*name_at) if name is not None else None,
                   "permissions": inode["permissions"], "uid": inode["uid"], "gid": inode["gid"],
                   "size": size, "links": inode["links"], "deleted": _ext_dtime(dtime) if dtime else None,
                   "orphan_next_inode": inode["dtime"] if orphan else None,
                   "modified": _ext_time(modified), "modified_from": modified_from,
                   "changed": _ext_time(inode["ctime"]),
                   "accessed": _ext_time(inode["atime"]), "created": _ext_time(inode["crtime"]),
                   "likely_name": extdeleted.name_text(name) if name is not None else None,
                   "likely_from": ("live in the last directory copy committed while it held this inode"
                                   if name is not None else None),
                   "likely_basis": "live-while-held" if name is not None else None,
                   "earlier_from": _tx_text(data_tx), "recovery": recovery,
                   "inline_data": (extdeleted.name_text(inline) if inline.isascii() else "hex:" + inline.hex())
                   if inline else None,
                   "data_runs": ";".join(f"{o}+{n}" for o, n in runs) if runs else None,
                   "unread_bytes": unread_in_runs(session, runs) if runs else None, "held_now_by": holder,
                   "generation": generation, "file_key": key, "file_key_note": key_note, "file_copies": len(group),
                   "earlier_file": (f"an earlier file of inode {number} (generation {generation}), from the "
                                    f"journal's copy of its inode; the row before is the inode's last file")}

    def inline_runs(inode, at, data):
        """Volume ranges of data held in an inode at volume byte `at`, checked to be those bytes; None where they are
        not on this volume (a journal on another) (the MCP server's round r1224: a sha256 and no data_runs)."""
        if at is None:
            return None
        runs = [(at + o, n) for o, n in extdeleted.inline_runs(inode, layout.inode_size)]
        held = b""
        for offset, length in runs:
            layout.fh.seek(offset)
            held += layout.fh.read(length)
        return runs if runs and held == data else None

    holders = {"table": None, "looked": 0, "not_covered": None}

    def holder_of(block):
        """(words, path or None): which live file holds `block` now, by owner's extent table (built once, when first needed; the MCP
        server's round r1219: a data run's block in use now, with no word whose), at most MAX_HOLDER_LOOKUPS."""
        from .. import owner

        index = getattr(session, "index", None)
        if index is None:               # no index to name a holder by
            return "", None
        if holders.get("unknown"):      # the source did not answer: not asked again for every block
            return "", None
        if holders["looked"] >= MAX_HOLDER_LOOKUPS:
            holders["cut"] = holders.get("cut", 0) + 1
            return "", None
        holders["looked"] += 1
        try:
            if holders["table"] is None:
                holders["table"] = owner.build(session.volume, index, lambda m: None)
            found = owner.lookup(session.volume, index, holders["table"], block * bs)
        except owner.NotBuilt:
            holders["unknown"] = True
            return "", None
        except Exception:      # noqa: BLE001 - a name is an aside: the counts stand without it
            return "", None
        live = [o for o in found["owners"] if not o["deleted"]]
        if live:
            what = "a live folder" if live[0]["kind"] == "dir" else "a live file"
            return f"; block {block}, its first in use, is {cli._printable(live[0]['path'])}'s now ({what})", live[0]["path"]
        return (f"; block {block}, its first in use, is no live file's the index has (the file system's own "
                f"structures, a directory, or an unindexed file)"), None

    def no_live_file_holds(extents):
        """True only where the whole of a file's extents was looked up, and no live file or folder has any of it: not
        without an index, nor when it cannot be read, lacks a file's location, or the lookups are used up."""
        from .. import owner

        index = getattr(session, "index", None)
        if index is None or holders.get("unknown"):
            return False
        try:
            for _, block, count, _ in extents:
                if holders["looked"] >= MAX_HOLDER_LOOKUPS:
                    holders["cut"] = holders.get("cut", 0) + 1
                    return False
                holders["looked"] += 1
                if holders["table"] is None:
                    holders["table"] = owner.build(session.volume, index, lambda m: None)
                if holders["not_covered"] is None:
                    holders["not_covered"] = owner.not_covered(index, holders["table"])
                if holders["not_covered"] or owner.live_bytes(index, holders["table"], block * bs, (block + count) * bs):
                    return False
        except owner.NotBuilt:
            holders["unknown"] = True
            return False
        except Exception:      # noqa: BLE001 - not looked up, so not shown to be the file's
            return False
        return True

    def named_by_others(start, count, number, deleted):
        """[(first, end, inode, deleted, by a list of blocks)]: the parts of a block range that another deleted inode still names, in order and
        apart from each other: where several name one, the one that was deleted last (one with no time comes after those
        deleted before `deleted`). None where there are too many to compare."""
        import bisect
        import heapq

        found, at = [], bisect.bisect_left(place_starts, start + count) - 1
        while at >= 0 and place_ends[at] > start:
            if budget["rivals"] <= 0:
                return None
            budget["rivals"] -= 1
            first, end, other, gone, listed_ = in_place[at]
            if end > start and other != number:
                found.append((max(first, start), min(end, start + count), other, gone, listed_))
            at -= 1
        found.sort(key=lambda x: x[:3])
        out, open_, i = [], [], 0
        edges = sorted({edge for part in found for edge in part[:2]})
        for low, high in zip(edges, edges[1:]):
            while i < len(found) and found[i][0] <= low:
                _, end, other, gone, listed_ = found[i]
                heapq.heappush(open_, (-(gone or deleted or 0), other, end, listed_))
                i += 1
            while open_ and open_[0][2] <= low:
                heapq.heappop(open_)
            if open_:
                out.append((low, high, open_[0][1], -open_[0][0], open_[0][3]))
        return out

    def recover(inode, tree_notes, order, number, deleted=None, lists=None):
        """`order`: the transaction of the copy `inode` is, or for the volume's own the last before its deletion; None
        where that is not known. (recovery text, data runs [(volume offset, length)] covering the size, or None when not contiguous, the
        extents, the live file holding the first of its blocks in use now, or None, how many blocks are in use now or
        were another file's since, and are not read from the journal, how many of those are free now or named by another
        deleted inode too, and how many blocks are in use now). `deleted`: when
        the file was, in seconds, or None where that is not known. `lists`: for a file that was open when it was deleted,
        whose blocks are its own still, gets the blocks of its list of blocks."""
        own: set = set()
        in_volume: list = []
        extents = extdeleted.extents(inode, node_reader(order, tree_notes, own, in_volume), tree_notes)
        doubted = None                  # why its list of blocks can be another file's
        for b in dict.fromkeys(in_volume):
            if lists is not None:
                lists.append((0, b, 1, False))
            elif layout.block_in_use(b) is not False:
                doubted = f"block {b} of it is in use now"
            doubted = doubted or list_reused(b, order, number, inode["generation"], own)
            if not doubted:
                rival = named_by_others(b, 1, number, deleted)
                if rival is None:
                    doubted = f"block {b} of it was not compared with those other deleted inodes name (too many)"
                elif rival and not (deleted and rival[0][3] and rival[0][3] < deleted):
                    doubted = f"block {b} of it is named by another deleted inode too ({rival[0][2]})"
            if doubted:
                break
        size = inode["size"]
        from_journal = 0
        again, whose = 0, None          # blocks free now that held something else since, and one such use
        as_metadata = True              # whether each such use the journal shows was as metadata
        taken = 0                       # blocks in use now, or another file's since, whose data the journal does not hold
        runs, position, whole = [], 0, True
        in_use = checked = total = 0
        first_used = None               # the first block in use now: whose it is, named below
        later = 0                       # of `taken`: free now, or in use and named by another deleted inode too
        uncompared = 0                  # blocks not compared with what other deleted inodes name
        rivals: dict = {}               # another deleted inode that names blocks of it: how many, where no time tells whose
        for logical, block, count, uninit in extents:
            if logical * bs != position or uninit:
                whole = False
            others = used_since(block, count, order, number, inode["generation"], own) if order is not None else []
            named = named_by_others(block, count, number, deleted)
            if named is None:
                named, uncompared = [], uncompared + count
            places: dict = {}       # blocks of its data that only the journal has
            for b in range(block, block + count):
                if order is not None and b in nodes and inode["kind"] == "file" and checked < MAX_BITMAP_CHECKS:
                    place = journaled(b, order, number, inode["generation"], own)
                    if place is not None:
                        places[b] = place
                if checked >= MAX_BITMAP_CHECKS or budget["checks"] <= 0:
                    break
                checked += 1
                budget["checks"] -= 1
                while others and others[0][1] <= b:
                    others.pop(0)
                while named and named[0][1] <= b:
                    named.pop(0)
                rival, gone, by_list = named[0][2:] if named and named[0][0] <= b else (None, 0, False)
                if layout.block_in_use(b) is not False:
                    in_use += 1
                    taken += b not in places
                    if rival and not (deleted and gone and gone < deleted):
                        later += b not in places
                        rivals[rival] = rivals.get(rival, 0) + 1
                    if first_used is None:
                        first_used = b
                    continue
                if others and others[0][0] <= b:
                    again += 1
                    as_metadata = False
                    taken += b not in places
                    later += b not in places
                    whose = whose or ((f"inode {others[0][3]}'s" if others[0][3] else "another file's"),
                                      f"by {_tx_text(others[0][2])}")
                elif rival and deleted and gone > deleted:
                    again += 1
                    as_metadata = False
                    taken += b not in places
                    later += b not in places
                    whose = whose or (f"inode {rival}'s", f"which was deleted later, {_ext_dtime(gone)}, and still names "
                                                          "them" + (" through a list of blocks" if by_list else ""))
                elif order is not None and (then := given_again(b, order)):
                    again += 1
                    as_metadata = False
                    taken += b not in places
                    later += b not in places
                    whose = whose or ("another file's, as the journal's block bitmaps show", f"by {_tx_text(then)}")
                elif order is not None and logged_last.get(b, order) > order and inode["kind"] != "directory":
                    again += 1
                    whose = whose or ("a folder's or another structure's", f"by {_tx_text(by_order[logged_last[b]])}")
                elif rival and not (deleted and gone and gone < deleted):       # one deleted first had them before this file
                    taken += b not in places
                    later += b not in places
                    rivals[rival] = rivals.get(rival, 0) + 1
            total += count
            length = min(count * bs, max(0, size - logical * bs))
            from_journal += len(places)
            pieces = [(block * bs, length)] if not places else [
                (places.get(b, b * bs), min(bs, length - (b - block) * bs)) for b in range(block, block + count)
                if length > (b - block) * bs]
            for start, size_ in pieces if length else ():
                if runs and runs[-1][0] + runs[-1][1] == start:
                    runs[-1] = (runs[-1][0], runs[-1][1] + size_)
                else:
                    runs.append((start, size_))
            position = (logical + count) * bs
        if position < size:
            whole = False
        missed = max(total - checked, uncompared)       # not looked at: not known to be the file's
        taken, later = taken + missed, later + missed
        if doubted:                                     # nor are any of the blocks that such a list gives
            taken = later = max(1, total)
        if checked < total:
            text = f"{total} blocks: only the first {checked} checked against the block bitmap"
        elif in_use == 0 and again and as_metadata:
            text = (f"{FREE_USED_AGAIN}journal (as metadata: {whose[0]}, {whose[1]}): {again} of {total} "
                    f"blocks")
        elif in_use == 0 and again:
            text = (f"overwritten: {again} of {total} blocks held other data since, though none is in use now "
                    f"({whose[0]}, {whose[1]})")
        elif in_use == 0 and rivals and not doubted:
            text = f"{NOT_ITS_BLOCKS}: the journal gives them and none is in use now {WHILE_FREE[:-1]}, {CHANGED_AFTER})"
        elif in_use == 0:
            text = f"recoverable: the journal gives its blocks and none is in use now {WHILE_FREE[:-1]}, {CHANGED_AFTER})"
        elif in_use < total:
            text = f"partly reallocated: {in_use} of {total} blocks are in use now"
            if again:
                text += f", and {again} more held other data since"
        else:
            text = f"reallocated: all {total} blocks are in use now"
        if doubted:
            text = f"{NOT_ITS_BLOCKS}: its list of blocks can be another file's by now ({doubted}); {text}"
        if uncompared:
            text += f"; {uncompared} of its blocks were not compared with those other deleted inodes name (too many)"
        if rivals:
            other = next(iter(rivals))
            text += (f"; {sum(rivals.values())} of its blocks are named by another deleted inode too ({other}"
                     + (f" and {len(rivals) - 1} more" if len(rivals) > 1 else "")
                     + "), and nothing here tells which file had them last")
        if from_journal:
            text += (f"; {from_journal} of its blocks are read from the journal, which holds its data (data=journal) "
                     f"where the volume's block has something else")
        holder = None
        if first_used is not None:
            words, holder = holder_of(first_used)
            text += words
        if not whole:
            text += "; sparse, uninitialized or cut short, so data_runs do not give the file byte for byte"
        if tree_notes:
            text += "; " + "; ".join(dict.fromkeys(tree_notes))
        return text, runs if whole else None, extents, holder, taken, later, in_use

    by_lists, unread_lists = _ext_listed_places(
        layout, found, when_gone, in_place,
        lambda b, number, inode, own: list_reused(b, order_of(number, inode), number, inode["generation"], own, "lists")
    ) if len(found) > 1 else ([], 0)
    in_place += by_lists
    if unread_lists:
        notes.append(f"{unread_lists} deleted inodes' lists of blocks were not followed to their end when looking for "
                     "blocks that two of them name (a list's block is in use again, was not readable, or there are too many)")
    if cut or len(in_place) >= _ops.MAX_BLOCK_CLAIMS:
        notes.append(f"more than {_ops.MAX_BLOCK_CLAIMS} block ranges in deleted inodes: blocks that two of them name are "
                     "looked for in the first only")
    in_place.sort(key=lambda c: c[:3])
    place_starts = [c[0] for c in in_place]
    place_ends = list(itertools.accumulate((c[1] for c in in_place), max))

    listed = {"rows": 0, "numbers": 0, "hashed": False}

    def rows():
        for number, now in found.items():
            inline = extdeleted.inline_data(now)
            current = extdeleted.extents(now)
            # One inode number can have named several files over time (it is reused): the names in journal order,
            # and the likely one at deletion: live in the last directory copy committed before the inode's dtime.
            dtime = now["dtime"]
            orphan = bool(dtime) and dtime <= layout.inodes_count and not now["links"]   # i_dtime is a link then
            deleted_ns = dtime * 1_000_000_000 if dtime and not orphan else None
            if (since is not None or until is not None) and (
                    deleted_ns is None or (since is not None and deleted_ns < since)
                    or (until is not None and deleted_ns >= until)):
                outside["count"] += 1       # filtered before any of its data is read
                continue
            if uids and now["uid"] not in uids:
                other_owner["count"] += 1   # and so is this
                continue
            heard: dict = {}
            likely, likely_ns, likely_at = None, None, None
            earlier_name, earlier_ns, earlier_basis = None, None, None
            created = now.get("crtime")
            for tx, block, entry in sorted(names.get(number, []), key=lambda n: n[0].order):
                heard.setdefault((entry["name"], block, entry["state"]), []).append(tx)
            mine, another = names_of(number, now["generation"])
            for tx, block, entry in sorted(mine, key=lambda n: n[0].order):
                before = tx.commit_ns is not None and deleted_ns is not None and tx.commit_ns <= deleted_ns + 1_000_000_000
                # and not before this inode's last file was made, where the inode records when (a name live in a copy
                # committed before it is an earlier file's of the same inode number: the OSDFCon webserver's 1177364,
                # 37292.c live until 11:23:45, its file made at 11:24:03; the MCP server's eval round r1104)
                own = not created or tx.commit_ns is None or tx.commit_ns >= created
                if entry["state"] == "live" and before and own and (likely_ns is None or tx.commit_ns >= likely_ns):
                    likely, likely_ns, likely_at = entry["name"], tx.commit_ns, (tx, block, entry)
            likely_from = "live in the last directory copy before its deletion" if likely is not None else None
            likely_basis = "live-before-deletion" if likely is not None else None
            if likely is None and deleted_ns is not None and mine:
                # Made and removed between two commits (dpkg's .dpkg-tmp files, session files), a file is never live
                # in a copy: its name, when it is the only one ever heard for the inode and every copy holding it was
                # committed after the deletion (a deleted entry appears once the file is unlinked; one already
                # deleted before was an earlier file's). An inode reused by files of other names, as gcc's
                # temporaries are, keeps none: they disagree. The journal is a ring: "after" can be years after.
                only = {entry["name"] for _, _, entry in mine}
                seen = [tx.commit_ns for tx, _, _ in mine]
                if len(only) == 1 and seen and None not in seen and min(seen) >= deleted_ns:
                    likely = next(iter(only))
                    likely_at = mine[0]
                    likely_from = ("the only name heard for this inode, in deleted directory entries, all in copies "
                                   "committed after its deletion (an earlier file of the same inode could have had it)")
                    likely_basis = "only-name-after-deletion"
            if likely is None and created and names.get(number):
                # The inode's times are its last file's: a name already in a copy committed before that file was
                # made is an earlier file's of the same inode number (the webserver's ofs-lib.c and ofs-lib.so, whose
                # inodes gcc's temporaries reused a minute later). One name first seen after it was made is its own.
                first: dict = {}
                for tx, block, entry in names[number]:
                    if tx.commit_ns is not None:
                        first[entry["name"]] = min(tx.commit_ns, first.get(entry["name"], tx.commit_ns))
                own = [n for n, seen in first.items() if seen >= created and n in {e["name"] for _, _, e in mine}]
                if len(own) == 1:
                    likely = own[0]
                    likely_at = next(n for n in mine if n[2]["name"] == likely)
                    likely_from = (f"the only name first seen after this inode's file was made ({_ext_time(created)});"
                                   f" the others were in copies committed before: earlier files of the same inode")
                    likely_basis = "only-name-after-creation"
                elif not own and first:
                    likely_from = (f"none: every name heard was in a copy committed before this inode's file was "
                                   f"made ({_ext_time(created)}), so they are earlier files' of the same inode "
                                   f"number (see names); this file's own name is not in the journal")
                    # the earlier file's own name, by the same rule as likely_name, its end being this file's making:
                    # live in the last copy committed before it (the MCP server's round r1204: on the OSDFCon
                    # webserver, inodes 1177372 and 1177379 held gcc's temporaries, made a second after the
                    # exploit's ofs-lib.so, whose name the agents dug out of names by hand)
                    earlier_name, earlier_ns, earlier_basis = _earlier_name(names[number], created)
            if likely is None and likely_from is None and another and not mine:
                likely_from = ("none: every name heard was live while another file (another generation) held this "
                               "inode number (see names); this file's own name is not in the journal")
            if likely is None and likely_from is None and names.get(number):
                # names heard, none chosen: say why, so an empty likely_name beside a list of names is not read as an
                # oversight (the cdexp MCP server's eval runs of 2026-11-04)
                only = {entry["name"] for _, _, entry in names[number]}
                why = ["no name was live in a directory copy committed before its deletion" if deleted_ns is not None
                       else "its deletion time is not recorded (on the orphan list, or zero), so no copy can be "
                            "placed before the deletion"]
                if len(only) > 1:
                    why.append(f"the {len(only)} names heard differ, and nothing tells which was this file's (an "
                               f"inode number is reused by files of other names)")
                elif deleted_ns is not None:
                    why.append("its one name was in a copy committed before its deletion as a deleted entry: an "
                               "earlier file's of the same inode number")
                if not created:
                    why.append("the inode has no creation time (ext3, or 128-byte inodes) to tell this file's names "
                               "from an earlier file's")
                else:
                    after_made = {entry["name"] for tx, _, entry in names[number]
                                  if tx.commit_ns is not None and tx.commit_ns >= created}
                    if len(after_made) > 1:
                        why.append(f"{len(after_made)} names were first seen after this file was made "
                                   f"({_ext_time(created)})")
                likely_from = "none: " + "; ".join(why) + " (see names)"
            # No name heard in the journal at all, and one name for it in a live directory's slack, which ls shows
            # (the MCP server's round r1203: likely_name null where ls showed the name). Such an entry keeps no time,
            # so it could be an earlier file's of the same inode number: given with its own basis, never over a
            # journal name and never where the slack holds several
            slack_name = None
            slack_paths = list(dict.fromkeys(now_names.get(number, ())))
            if likely is None and likely_from is None and not names.get(number) and len(slack_paths) == 1:
                slack_name = slack_paths[0]
                likely_from = ("the only name for this inode, in a deleted entry in a live directory's slack (as ls "
                               "shows it); the journal heard none, and such an entry keeps no time, so an earlier "
                               "file of the same inode number could have had it")
                likely_basis = "only-name-in-slack-now"
            # names past the cap are left out, but never the likely one: likely_name is always among names
            if len(heard) > _ops.MAX_NAMES_PER_INODE:
                capped["names_listed"].add(number)
            heard = {key: txs for i, (key, txs) in enumerate(heard.items())
                     if i < _ops.MAX_NAMES_PER_INODE or (likely is not None and key[0] == likely)}
            # when the likely name was seen: its copies' first and last commits, beside the inode's own times (the MCP
            # server's eval round r1104: agents rebuilt a file's lifetime from the journal's sequences by hand)
            seen = sorted(tx.commit_ns for tx, _, entry in names.get(number, [])
                          if likely is not None and entry["name"] == likely and tx.commit_ns is not None)
            likely_seen = (None if not seen else _ext_time(seen[0]) if seen[0] == seen[-1]
                           else f"{_ext_time(seen[0])} to {_ext_time(seen[-1])}")
            # the folder: the live directory whose data block held the likely name, else the one all its names were in
            folders = {directory_of(*likely_at)} if likely_at is not None else {
                directory_of(*n) for n in names.get(number, ())}
            parent = next(iter(folders)) if len(folders) == 1 else None
            # --exclude GLOB: an inode whose folder, or likely path, matches is left out with its earlier files,
            # before any of its data is read (the MCP server's round r1212: PostgreSQL's pg_stat_tmp churn filled
            # pages, and its agents dropped those inodes by hand)
            if excludes:
                folder_of = parent if parent is not None or not slack_name else slack_name.rsplit("/", 1)[0] or "/"
                path_of = None
                if folder_of is not None and likely is not None:
                    path_of = folder_of.rstrip("/") + "/" + extdeleted.name_text(likely)
                elif slack_name:
                    path_of = slack_name
                if any(fnmatch.fnmatch(x.lower(), g) for g in excludes for x in (folder_of, path_of) if x):
                    excluded["count"] += 1
                    continue
            # (A file made and removed between two commits is never live in a copy: no name is marked for it. Picking
            # the name first seen near the deletion was tried on the OSDFCon webserver and chose wrongly among the
            # gcc temporaries that reused the same inodes.)
            # each name with the copies holding it: their sequences and commit times (round 20: times per earlier name)
            def seen_in(txs):
                times = [t.commit_ns for t in txs if t.commit_ns is not None]
                when = "" if not times else f", committed {_ext_time(min(times))}" + (
                    f" to {_ext_time(max(times))}" if max(times) != min(times) else "")
                return ("sequence " + (f"{txs[0].sequence}" if len(txs) == 1 else
                                       f"{txs[0].sequence} to {txs[-1].sequence} in {len(txs)} copies") + when)
            # The same names as a JSON list of objects: a name can hold " | " and "(...)", which in the joined text
            # could pass for another entry or its detail (the cdexp MCP server's review)
            names_json = json.dumps([{"name": extdeleted.name_text(name), "dir_block": block, "state": how,
                                      "sequences": [t.sequence for t in txs], "likely": name == likely}
                                     for (name, block, how), txs in heard.items()],
                                    separators=(",", ":"), ensure_ascii=False) if heard else None
            heard = [f"{extdeleted.name_text(name)}{' [likely its name when deleted]' if name == likely else ''} "
                     f"(dir block {block}, {how}, {seen_in(txs)})"
                     for (name, block, how), txs in heard.items()]
            files, own = split(number, now)
            keys = extdeleted.file_keys(number, [(group[-1][1] if group else now)["generation"] for group in files],
                                        now.get("crtime") is not None)
            tx, then, later_tx, later = earlier(number, files[own])
            recovery, runs, digest, earlier_extents, holder = None, None, None, None, None
            kind, taken = {"file_type": None, "type_mismatch": None}, 0
            # the name a file type is judged against: the likely one, where there is one (not the first heard)
            name = (likely if likely is not None else names[number][0][2]["name"] if names.get(number) else b""
                    ).decode("utf-8", "surrogateescape")
            data = inline if inline else (extdeleted.inline_data(then) if then else None)
            if data:
                recovery = "inline data: held in the inode" if inline else \
                    f"inline data: held in the journal's copy of the inode ({_tx_text(tx)})"
                runs = inline_runs(now, layout.inode_offset(number), data) if inline else \
                    inline_runs(then, then.get("at"), data)
                kind = filetype.describe(name, lambda o, n: data[o:o + n], len(data))
                digest = hashlib.sha256(data).hexdigest() if hashing else None
            elif current:
                order = order_of(number, now) if deleted_ns is not None else None
                gone = now["dtime"] if deleted_ns is not None else None
                held_notes: list = []
                # on the orphan list, its inode in use too: its blocks and its list of them are its own still
                still_open = (deleted_ns is None and not now["links"] and layout.inode_in_use(number) is True)
                lists: list | None = [] if still_open else None
                recovery, runs, held, holder, _, later_use, used = recover(now, held_notes, order, number, gone, lists)
                # No hash of what can be another file's: blocks free now that one had since, and blocks in use now, but
                # of a file deleted while open (on the orphan list, its inode in use too: they are its own still) where
                # no live file has any of them. Its inode alone proves nothing: the number can be in use again
                # (its list of blocks counts as they do, also where none of the blocks that it gives is in use)
                looked_up = used or any(layout.block_in_use(b) is not False for _, b, _, _ in lists or ())
                own_still = looked_up and still_open and not held_notes and no_live_file_holds([*held, *lists])
                taken = later_use + (0 if own_still else max(used, bool(looked_up)))
                if looked_up and still_open and not own_still and holder is None:
                    recovery += ("; not hashed: the file was deleted while open, and it was not shown that no live file "
                                 "has its blocks (the volume's index tells)")
                recovery = recovery.replace("the journal gives its blocks", "its inode still gives its blocks") \
                    .replace(f", {CHANGED_AFTER}", "")
            elif then is not None:
                recovery, runs, found_extents, holder, taken, *_ = recover(
                    then, [], tx.order, number, now["dtime"] if deleted_ns is not None else None)
                earlier_extents = extdeleted.extents_text(found_extents)
            elif now["kind"] == "symlink":
                recovery = ("no target left: the inode holds none (zeroed) and the journal holds no copy of it"
                            if not copies.get(number) else
                            "no target left: the inode holds none (zeroed), and no intact journal copy gives it")
            elif not statmod.S_ISREG(now["mode"]) and not statmod.S_ISDIR(now["mode"]):
                recovery = "no data (not a file or directory)"
            elif copies.get(number):
                recovery = "not recoverable from the journal: no intact copy of the same file gives its blocks"
            else:
                recovery = "not recoverable: the inode's extents are zeroed and the journal holds no copy of it"
            if later is not None and not inline and not current:
                recovery = older_state(later_tx, later, recovery)
            size = then["size"] if then is not None and not current else now["size"]
            if size == 0 and not data and not current and then is None and statmod.S_ISREG(now["mode"]):
                # ext3 and ext4 clear a deleted inode's size with its block map: 0 here is not "an empty file" (the
                # MCP server's round r1112: 37292.c read as empty). Unknown, and said
                size = None
                recovery += "; its size is not known: the inode's is 0, cleared with its blocks when it was " \
                            "deleted (a file that was empty reads the same)"
            target = extdeleted.name_text(data) if data and now["kind"] == "symlink" else None
            if runs and not data and size > budget["bytes"]:
                recovery += f"; not hashed or typed: the scan's {_ops.MAX_TOTAL_HASHED >> 30} GiB for that is used up"
            elif runs and not data:
                budget["bytes"] -= size
                read, pieces = filetype.runs_reader(layout.fh, runs, size)
                kind = filetype.describe(name, read, size)
                if short := filetype.not_all_held(filetype.runs_held(layout.fh, runs, size), size):
                    recovery += f"; {short}"
                if now["kind"] == "symlink" and 0 < size <= 4096 and recovery.startswith("recoverable"):
                    # a slow symlink: its target is its one block's bytes, where no block is in use again
                    held = read(0, size)
                    # Linux and mke2fs write the target and then zeros to its block's end: with anything else there,
                    # the block was a later file's while it was free (tests/linuxvm: such a file's data given as a target)
                    layout.fh.seek(runs[-1][0] + (size - 1) % layout.block_size + 1)
                    after = layout.fh.read(-size % layout.block_size)
                    if b"\0" in held or any(after):
                        recovery += "; no target left: its block does not hold a path" + \
                            (" and zeros after it, so it has held something else since" if any(after) else "")
                    else:
                        target = extdeleted.name_text(held)
                if hashing and not taken:       # else the bytes there are another file's now, or partly
                    sha = bulkhash.sha256()
                    zeros = True
                    for chunk in pieces():
                        sha.update(chunk)
                        zeros = zeros and chunk.count(0) == len(chunk)
                    digest = sha.hexdigest()
                    listed["hashed"] = True
                    if zeros and size and recovery.startswith("recoverable"):
                        recovery = f"{ONLY_ZEROS}; {recovery}"
            # the inode's earlier files, read first so its row can count them (--no-earlier-files leaves them out: the
            # MCP server's round r1212, up to 16 rows of one inode's history, the 20-second .stat churn among them)
            others = list(earlier_files(number, files, own, keys))
            orphaned = bool(now["dtime"] and now["dtime"] <= layout.inodes_count and not now["links"])
            modified, modified_from = own_modified(number, now)
            main = {"inode": number, "kind": now["kind"], "permissions": now["permissions"], "uid": now["uid"],
                   "gid": now["gid"], "size": None if size is None else now["size"], "links": now["links"],
                   # a file deleted while still open is put on the orphan list, whose links are kept in i_dtime:
                   # then `deleted` is empty and orphan_next_inode has the link, never text in a time column (the
                   # MCP server's round r1217: ext-deleted mixed times and text)
                   "deleted": None if orphaned else _ext_dtime(now["dtime"]),
                   "orphan_next_inode": now["dtime"] if orphaned else None,
                   "modified": _ext_time(modified), "modified_from": modified_from,
                   "changed": _ext_time(now["ctime"]),
                   "accessed": _ext_time(now["atime"]), "created": _ext_time(now["crtime"]),
                   "inode_in_use": layout.inode_in_use(number),
                   "extents_zeroed": not current and inline is None,
                   "inline_data": (extdeleted.name_text(data) if data.isascii() else "hex:" + data.hex())
                   if data else None,
                   # a fast symlink's target (in the inode, or the journal's copy of it), named as one (the cdexp MCP
                   # server's round 31)
                   "link_target": target,
                   "names": " | ".join(heard) or None, "names_json": names_json,
                   "likely_name": extdeleted.name_text(likely) if likely is not None else
                   slack_name.rsplit("/", 1)[-1] if slack_name else None,
                   "likely_from": likely_from, "likely_basis": likely_basis, "likely_seen": likely_seen,
                   "earlier_name": extdeleted.name_text(earlier_name) if earlier_name is not None else None,
                   "earlier_name_seen": _ext_time(earlier_ns) if earlier_ns is not None else None,
                   "earlier_name_basis": earlier_basis,
                   "parent_dir": parent if parent is not None or not slack_name else
                   slack_name.rsplit("/", 1)[0] or "/", "journal_copies": len(copies.get(number, [])),
                   "earlier_size": then["size"] if then is not None else None,
                   "earlier_extents": earlier_extents,
                   "earlier_from": _tx_text(tx) if then is not None else None, "recovery": recovery,
                   "data_runs": ";".join(f"{o}+{n}" for o, n in runs) if runs else None,
                   "unread_bytes": unread_in_runs(session, runs) if runs else None, **kind, "sha256": digest,
                   "earlier_file": None,
                   "names_now": json.dumps(list(dict.fromkeys(now_names[number])), ensure_ascii=False)
                   if now_names.get(number) else None,
                   "names_now_basis": EXT_SLACK_BASIS if now_names.get(number) else None, "earlier_files_count": len(others), "held_now_by": holder,
                   # with the inode number, which file a row is (the MCP server's round r1225)
                   "generation": now["generation"],
                   # which rows are one file: journal_copies counts the copies of the number, whichever file's
                   "file_key": keys[own][0], "file_key_note": keys[own][1], "file_copies": len(files[own])}
            if others:      # the inodes with most earlier files, named in a note, so a churning path can be left out
                churn.append((len(others), number, main.get("likely_name") or main.get("folder")))
            listed["numbers"] += 1
            listed["rows"] += 1
            yield main
            if no_earlier:
                left_out["count"] += len(others)
            else:
                listed["rows"] += len(others)
                yield from others
        recoverable = 0
        for n, now in found.items():
            files, own = split(n, now)
            recoverable += earlier(n, files[own])[1] is not None
        # every row is one file, by construction: the inode numbers are fewer where numbers were used again
        result.summary.update(rows=listed["rows"], files=listed["rows"], inode_numbers=listed["numbers"])
        result.summary.update(deleted=len(found), with_journal_copy=recoverable, transactions=len(txs),
                              earlier_files=other_files["rows"], earlier_files_omitted=other_files["omitted"],
                              named_now=len(now_names))
        if listed["hashed"]:
            result.notes.append(HASH_MEANS)
        if holders.get("cut"):
            result.notes.append(f"{holders['cut']} reallocated row(s) past the first {MAX_HOLDER_LOOKUPS} do not name "
                                f"whose their first block in use is (owner OFFSET does, for any one)")
        if excluded["count"]:
            result.notes.append(f"{excluded['count']} deleted inode(s) left out by --exclude (their folder or likely "
                                f"path matched), with their earlier files")
        result.summary["excluded"] = excluded["count"]
        if uids:
            result.notes.append(f"--uid {', '.join(str(u) for u in sorted(uids))}: {other_owner['count']} deleted "
                                f"inode(s) of other owners left out, with their earlier files (an earlier file of a "
                                f"kept inode is listed whoever owned it)")
            result.summary["other_owner"] = other_owner["count"]
        if left_out["count"]:
            result.notes.append(f"{left_out['count']} earlier file(s) left out by --no-earlier-files: each inode's row "
                                f"counts its own in earlier_files_count")
        if other_files["omitted"]:
            result.notes.append(f"{other_files['omitted']} earlier file(s) not listed: more than {_ops.MAX_EARLIER_FILES} "
                                f"of one inode number; the newest by the journal's order are listed")
        if now_names:
            result.notes.append(f"{len(now_names)} deleted inode(s) are named by deleted entries left in the slack of "
                                f"the live directories' blocks, on the volume now (names_now, a JSON list of paths): "
                                f"such an entry keeps no time, so it may be an earlier file's of the same inode "
                                f"number; it sets likely_name (likely_basis only-name-in-slack-now) only where "
                                f"the journal heard no name for the inode and the slack holds one")
        if other_files["rows"]:
            result.notes.append(f"{other_files['rows']} earlier file(s) of the same inode numbers, from the journal's "
                                f"copies of their inodes (another generation or creation time): listed after the "
                                f"inode's own row, earlier_file saying so; their likely_name is live in a copy "
                                f"committed while they held the inode")
        if churn and not no_earlier:
            # where they come from, and how to see one row per inode (the MCP server's round r1219: 15,835 rows, one
            # inode 16 times, PostgreSQL's stats churn; the options to narrow them were not found)
            top = sorted(churn, reverse=True)[:3]
            result.notes.append(
                "most earlier files: " + "; ".join(f"inode {n} ({k}, likely {cli._printable(str(name))})" if name
                                                    else f"inode {n} ({k})" for k, n, name in top)
                + ". --no-earlier-files (API no_earlier_files) gives one row per inode, the newest, with "
                  "earlier_files_count; --exclude GLOB leaves a path out and --uid N keeps one owner's")
        # why deleted has no fraction where the other times do (the MCP server's round r1221: "deleted holds whole
        # seconds while created has nanoseconds", read as a loss)
        result.notes.append("times are UTC: created, modified, changed and accessed to the nanosecond where ext4 keeps "
                            "them (its extra fields); deleted in whole seconds, as ext keeps a deletion time (i_dtime) "
                            "to the second, with no fraction: --after and --before (API after, before) take the "
                            "deletion time")
        for key, text in (("copies", f"more than {_ops.MAX_COPIES_PER_INODE} journal copies of the inode: the first "
                                     f"{_ops.MAX_COPIES_PER_INODE} in the journal's order were read"),
                          ("names", f"more than {_ops.MAX_COPIES_PER_INODE} logged directory entries naming it: the "
                                    f"first {_ops.MAX_COPIES_PER_INODE} were read"),
                          ("names_now", f"more than {_ops.MAX_NAMES_PER_INODE} names in the live directories' slack: "
                                        f"names_now holds the first {_ops.MAX_NAMES_PER_INODE}"),
                          ("names_listed", f"more than {_ops.MAX_NAMES_PER_INODE} names heard: names lists "
                                           f"{_ops.MAX_NAMES_PER_INODE} of them, and always the likely one")):
            if capped[key]:
                shown = ", ".join(str(n) for n in sorted(capped[key])[:10])
                more = f" and {len(capped[key]) - 10} more" if len(capped[key]) > 10 else ""
                result.notes.append(f"{len(capped[key])} inode(s) cut short ({shown}{more}): {text}")
        result.summary["inodes_cut_short"] = len(set().union(*capped.values()))
        result.notes.extend(dict.fromkeys(layout.notes + notes))
        if since is not None or until is not None:
            result.summary["outside_times"] = outside["count"]
            result.notes.append(f"--after/--before: {outside['count']} deleted inodes deleted outside those times, or "
                                f"with no deletion time (on the orphan list), are left out")
        result.notes.append(f"{len(found)} deleted inodes; the journal holds an earlier copy giving the data of "
                            f"{recoverable}. ext4 zeroes a deleted file's extents, the journal is a ring that keeps "
                            f"only its last transactions, and freed blocks may have been reused. A size and data "
                            f"from the journal are the file's as of the copy earlier_from names: a change after it, "
                            f"written in one transaction with the deletion, leaves no copy and is not seen. "
                            f"parent_dir is the "
                            f"directory whose block held the name, as the journal's copy of that block names it (its "
                            f"\".\" entry) or else the live directory that holds the block now, its path rebuilt "
                            f"from the journal where the directory is gone; data_runs are "
                            f"volume byte OFFSET+LENGTH ranges, read with {rawread.how_to_read()}; likely_from says "
                            f"what gave likely_name: an entry live before the deletion, the inode's only name "
                            f"heard, in deleted entries all seen after it, or the only name first seen after the "
                            f"inode's file was made; or why none was given")

    def as_csv(rows, _summary):
        yield _csv_line(EXT_DELETED_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in EXT_DELETED_COLUMNS])

    wanted = [w.lower() for w in getattr(opts, "names", None) or []]

    def named(given):
        """--name GLOB: only inodes one of whose names matches, any case: likely_name, a name the journal heard
        (names_json) or one in a live directory's slack (names_now) (the MCP server's round r1203: names not
        searchable). The scan is the same; only the rows given change."""
        skipped = 0
        for r in given:
            known = [r["likely_name"]] if r["likely_name"] else []
            try:
                known += [n["name"] for n in json.loads(r["names_json"] or "[]")]
                known += [p.rsplit("/", 1)[-1] for p in json.loads(r["names_now"] or "[]")]
            except (ValueError, TypeError, KeyError):
                pass
            if any(fnmatch.fnmatchcase(k.lower(), w) for k in known for w in wanted):
                yield r
            else:
                skipped += 1
        result.summary["skipped_by_name"] = skipped
        result.notes.append(f"--name: {skipped} row(s) none of whose names (likely_name, names, names_now) matched "
                            f"are left out")

    result.rows = _counting_unread(session, result, _deleted_again(named(rows()) if wanted else rows(), result,
                                                                   no_earlier))
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result


def run_ext_journal(session, opts, log) -> Result:
    """ext: every transaction the jbd2 journal still holds, with the blocks it logged, what each is, and what the
    journal's copy says against the volume now: inode fields and extents that differ, directory entries (with the
    deleted ones in rec_len slack). See cdexp/jbd2.py."""
    from .. import extdeleted, jbd2

    fs, layout, notes = _ext_layout(session, "ext-journal")
    journal, txs = _ext_journal(session.volume, notes, log, _external_journal(session, opts, fs, notes))
    result = Result("ext-journal", [(c, c.replace("_", " ")) for c in EXT_JOURNAL_COLUMNS], [], {})
    counts: Counter = Counter()

    def state(tx):
        text = "intact" if tx.intact else "incomplete or partly overwritten"
        return text + (", in the log: replayed on the next mount" if tx.pending else "")

    def rows():
        if journal is None:
            result.notes.extend(dict.fromkeys(layout.notes + notes))
            return
        listed = set()
        for tx, tag, kind, group, decoded in jbd2.logged_blocks(journal, layout, txs, log):
            listed.add(tx.sequence)
            counts[kind] += 1
            row = {"sequence": tx.sequence, "committed": _ext_time(tx.commit_ns), "state": state(tx),
                   "journal_block": tag.journal_block, "block": tag.fs_block, "block_type": kind, "group": group,
                   "inodes": None, "changes": None, "entries": None, "entries_changed": None, "changes_json": None, "entries_json": None}
            if kind == "inode table" and decoded is not None:
                per = layout.per_block
                first = layout.classify(tag.fs_block)[2]
                row["inodes"] = f"{first}-{first + per - 1}"
                changes, listed_changes = [], []
                for number, then in decoded:
                    if then is None:
                        continue
                    diff = jbd2.inode_diff(then, layout.read_inode(number), _ext_time)
                    if diff:
                        changes.append(f"inode {number}: " + "; ".join(diff))
                        # the generation of the file this copy is of: one number is many files over time
                        listed_changes.append({"inode": number, "generation": then["generation"], "changes": diff})
                row["changes"] = " | ".join(changes) or None
                row["changes_json"] = json.dumps(listed_changes, separators=(",", ":"),
                                                 ensure_ascii=False) if listed_changes else None
            elif kind == "directory":
                now = extdeleted.dir_entries(layout.read_block(tag.fs_block), layout.inodes_count,
                                             layout.filetype) or []
                live_now = {(e["inode"], e["name"]) for e in now if e["state"] == "live"}
                parts, named = [], []
                for e in decoded:
                    if e["state"] == "slack":
                        how = "deleted (in slack)"
                    elif (e["inode"], e["name"]) in live_now:
                        how = "live, still"
                    else:
                        how = "live then, gone now"
                    parts.append(f"{extdeleted.name_text(e['name'])} -> {e['inode']} ({how})")
                    named.append({"name": extdeleted.name_text(e["name"]), "inode": e["inode"], "state": how})
                row["entries"] = " | ".join(parts) or None
                # only those that differ from the volume now: a whole directory block (/etc's) was one cell, and a
                # search for a name in it matched every name holding it (the MCP server's round r1218: "php" in php5)
                row["entries_changed"] = " | ".join(p for p, e in zip(parts, named) if e["state"] != "live, still") \
                    or None
                row["entries_json"] = json.dumps(named, separators=(",", ":"), ensure_ascii=False) if named else None
            if tag.flags & jbd2.FLAG_ESCAPE:
                row["changes"] = "; ".join(filter(None, [row["changes"], "escaped (starts with the jbd2 magic)"]))
            yield row
        for tx in txs:
            for block in tx.revoked:
                counts["revoked"] += 1
                yield {"sequence": tx.sequence, "committed": _ext_time(tx.commit_ns), "state": state(tx),
                       "journal_block": None, "block": block, "block_type": "revoked", "group": None, "inodes": None,
                       "changes": "earlier copies of this block are not replayed", "entries": None, "entries_changed": None,
                       "changes_json": None, "entries_json": None}
            if tx.sequence not in listed and not tx.revoked:
                yield {"sequence": tx.sequence, "committed": _ext_time(tx.commit_ns), "state": state(tx),
                       "journal_block": tx.commit_block, "block": None, "block_type": "(no blocks logged)",
                       "group": None, "inodes": None, "changes": None, "entries": None, "entries_changed": None, "changes_json": None,
                       "entries_json": None}
        result.summary.update(transactions=len(txs), intact=sum(t.intact for t in txs), **{
            k.replace(" ", "_"): v for k, v in counts.items() if k in ("inode table", "directory", "revoked")})
        result.notes.extend(dict.fromkeys(layout.notes + notes))
        result.notes.append("logged blocks: " + (", ".join(f"{n} {k}" for k, n in counts.most_common()) or "none")
                            + ". The journal is a ring: it holds only the last transactions, and a copy shows the "
                              "block as that transaction left it")

    def as_csv(rows, _summary):
        yield _csv_line(EXT_JOURNAL_COLUMNS)
        for r in rows:
            yield _csv_line([r[c] if r[c] is not None else "" for c in EXT_JOURNAL_COLUMNS])

    result.rows = rows()
    result.renderers = {"csv": as_csv, "json": _jsonl}
    return result
