"""diff between Time Machine backups, and between a backup and the Mac's own volume (ops.run_diff).

The layout and what Time Machine changes in its copies are as found on a backup disk macOS 27.0.1 wrote (a virtual
Mac in Parallels, 2026-10-20): each backup is a snapshot of the backup volume holding one folder named for its time,
and every copy carries an ACL and xattrs of Time Machine's own, with a modification time up to 1280 ns off.
"""

import json
import types
from pathlib import Path

import pytest
from workcount import at_most

from cdexp import ops
from cdexp.analyses import casework
from cdexp.index import Index

SEC = 1_000_000_000
ACL = {"com.apple.system.Security": 68}


def _index(path: Path, rows):
    ix = Index(path)
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    return ix


def _session(ix, label, case_insensitive=True):
    return types.SimpleNamespace(index=ix, case_insensitive=case_insensitive,
                                 volume=types.SimpleNamespace(fs_type="apfs", label=label))


def _tree(root: str, files: dict, extra_streams: dict | None = None, ref_base: int = 100):
    """Index rows for files {relative path: (size, mtime, streams)} under root, with their folders."""
    rows, dirs = [("/", None, "", "dir", 0, 2, 0)], set()
    for rel in files:
        parts = (root.rstrip("/") + rel).split("/")
        for i in range(2, len(parts)):
            dirs.add("/".join(parts[:i]))
    for n, d in enumerate(sorted(dirs)):
        parent, name = d.rsplit("/", 1)
        rows.append((d, parent or "/", name, "dir", 0, ref_base + n, 0))
    for n, (rel, (size, mtime, streams)) in enumerate(files.items()):
        path = root.rstrip("/") + rel
        parent, name = path.rsplit("/", 1)
        merged = {**streams, **(extra_streams or {})}
        rows.append((path, parent, name, "file", size, ref_base + 500 + n, 0, None, mtime, None, None, None, None,
                     None, json.dumps(merged) if merged else None))
    return rows


def _diff(a, b, **opts):
    result = ops.run_diff(a, b, types.SimpleNamespace(only=None, **opts))
    return {(r["change"], r["path"], r["detail"]) for r in result.rows}, result


def test_two_backups_are_compared_from_inside_their_own_folders(tmp_path):
    first = {"/Data/Users/Shared/tmtest/a.txt": (6, 10 * SEC, {"com.example.note": 5}),
             "/Data/Users/Shared/tmtest/b.txt": (16, 10 * SEC, {}),
             "/Data/Users/Shared/tmtest/sub/n.txt": (7, 10 * SEC, {})}
    second = {"/Data/Users/Shared/tmtest/a.txt": (7, 20 * SEC, {"com.example.note": 6}),
              "/Data/Users/Shared/tmtest/c.txt": (6, 20 * SEC, {}),
              "/Data/Users/Shared/tmtest/sub/n.txt": (7, 10 * SEC + 1024, {})}
    a = _index(tmp_path / "a.db", _tree("/2026-10-20-165411.backup", first, ACL))
    b = _index(tmp_path / "b.db", _tree("/2026-10-20-165427.backup", second, ACL))   # unchanged: the same records
    rows, result = _diff(_session(a, "1:apfs0@snap2", False), _session(b, "1:apfs0@snap3", False))
    assert result.summary["counts"] == {"added": 1, "removed": 1, "modified": 1, "moved": 0, "deleted": 0, "undetermined": 0}, rows
    changed = {(c, p) for c, p, _ in rows}
    assert changed == {("added", "/2026-10-20-165427.backup/Data/Users/Shared/tmtest/c.txt"),
                       ("removed", "/2026-10-20-165411.backup/Data/Users/Shared/tmtest/b.txt"),
                       ("modified", "/2026-10-20-165427.backup/Data/Users/Shared/tmtest/a.txt")}
    detail = next(d for c, _, d in rows if c == "modified")
    assert "size 6 -> 7" in detail and "streams changed" in detail   # and sub/n.txt, 1024 ns off, is not listed
    assert any("from /2026-10-20-165411.backup with" in note for note in result.notes)


def test_a_backup_against_the_macs_own_volume(tmp_path):
    live = {"/Users/Shared/tmtest/a.txt": (7, 20 * SEC + 1280, {"com.example.note": 6}),
            "/Users/Shared/tmtest/c.txt": (6, 20 * SEC, {}),
            "/private/var/db/state.sqlite-wal": (90672, 50 * SEC, {}),
            "/Library/Caches/excluded.db": (10, 20 * SEC, {})}
    backup = {"/Data/Users/Shared/tmtest/a.txt": (7, 20 * SEC, {"com.example.note": 6}),
              "/Data/Users/Shared/tmtest/c.txt": (6, 20 * SEC, {"com.apple.finder.copy.clone.extents#N": 24}),
              "/Data/private/var/db/state.sqlite-wal": (32768, 30 * SEC, {})}
    mac = _index(tmp_path / "mac.db", _tree("/", live))
    tm = _index(tmp_path / "tm.db", _tree("/2026-10-20-165427.backup", backup, ACL, ref_base=5000))
    rows, result = _diff(_session(mac, "1:apfs4@snap5"), _session(tm, "1:apfs0@snap3", False),
                         root_b="/2026-10-20-165427.backup/Data")
    # Time Machine's ACL and xattr, a time 1280 ns off and other record numbers are not differences; the older
    # database log is, and so is what Time Machine left out
    assert {(c, p) for c, p, _ in rows} == {
        ("modified", "/2026-10-20-165427.backup/Data/private/var/db/state.sqlite-wal"),
        ("removed", "/Library/Caches/excluded.db"), ("removed", "/Library/Caches"), ("removed", "/Library")}, rows
    assert all("record" not in (d or "") for _, _, d in rows)
    assert any("com.apple.system.Security" in note and "record numbers" in note for note in result.notes)


def test_without_a_backup_nothing_is_left_out(tmp_path):
    files = {"/a.txt": (6, 10 * SEC, {})}
    a = _index(tmp_path / "a.db", _tree("/", files))
    b = _index(tmp_path / "b.db", _tree("/", {"/a.txt": (6, 10 * SEC + 1024, ACL)}))
    rows, result = _diff(_session(a, "0"), _session(b, "1"))
    (change, path, detail), = rows
    assert (change, path) == ("modified", "/a.txt") and "streams changed" in detail and "modified" in detail
    assert not any("Time Machine" in note for note in result.notes)


def test_a_root_that_is_not_a_folder_is_refused(tmp_path):
    ix = _index(tmp_path / "a.db", _tree("/", {"/dir/a.txt": (6, SEC, {})}))
    for root in ("/dir/a.txt", "/nothing"):
        with pytest.raises(SystemExit, match="not a folder on 0"):
            _diff(_session(ix, "0"), _session(ix, "0"), root_a=root)
    rows, _ = _diff(_session(ix, "0"), _session(ix, "0"), root_a="dir/", root_b="/dir")
    assert rows == set()


def test_many_removed_and_added_files_are_matched_without_scanning_all_of_them(tmp_path):
    """The engineering review's D-602 (2026-12-15): each removed file scanned every added file for one of its size,
    O(removed x added), and each move was taken out of the changes with list.remove: a diff of many changes all but
    hung (8,000 each way took over ten seconds). Added files are grouped by size, and moves taken out in one pass; the
    one real move here is still found, and every other file is still removed or added."""

    count = 8000
    first = {f"/a/f{n}": (1000 + n, 10 * SEC, {}) for n in range(count)}
    second = {f"/b/f{n}": (1000 + n, 10 * SEC, {}) for n in range(count)}
    a_rows, b_rows = _tree("/", first, ref_base=100), _tree("/", second, ref_base=100000)
    created = 5 * SEC                               # one file, created at a time both sides keep: a move
    a_rows = [r if r[0] != "/a/f7" else r[:7] + (created,) + r[8:] for r in a_rows]
    b_rows = [r if r[0] != "/b/f7" else r[:7] + (created,) + r[8:] for r in b_rows]
    a, b = _index(tmp_path / "a.db", a_rows), _index(tmp_path / "b.db", b_rows)
    with at_most(8_000_000, casework):   # a count, not a time: every added file for every removed one is 64 million
        rows, _result = _diff(_session(a, "0"), _session(b, "0"))
    kinds = [change for change, _path, _detail in rows]
    assert ("moved", "/b/f7", next(d for c, p, d in rows if c == "moved")) in rows and kinds.count("moved") == 1
    assert kinds.count("removed") == count and kinds.count("added") == count   # 7,999 files and their folder
