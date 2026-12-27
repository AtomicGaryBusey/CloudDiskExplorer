"""What the commands that read an XFS file or folder say of its inode and blocks when they fail their checksum
(xfscheck.Own): the index, ls, stat, cat and the GUI."""

import json
import sqlite3
import struct
from argparse import Namespace

import pytest

from cdexp import cli, files, xfscheck
from cdexp.index import Index
from test_gui import env, server  # noqa: F401 (fixtures)
from test_xfscheck import _blocks, _patch, _read, _unpack

WRONG = "its checksum is wrong, so it was damaged or changed after Linux wrote it"


@pytest.fixture(autouse=True)
def _own_cache(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")


def _session(path, volume="auto"):
    return cli.Session(Namespace(disk=str(path), volume=volume))


def _place(session, path):
    """(the inode's number, where it is in the volume)."""
    ino = session.index.lookup(path)["ref"]
    return ino, xfscheck.own(session.volume)._place(ino)


def _a_file(session):
    return session.index.db.execute("SELECT path FROM entries WHERE kind = 'file' AND size > 0 ORDER BY path").fetchone()[0]


@pytest.mark.parametrize("name, volume", [
    ("kernel-xfs-v5.img.xz", "0"), ("kernel-xfs-cut.img.xz", "0"), ("kernel-xfs-cut.img.xz", "0@replayed"),
    ("kernel-xfs-v4.img.xz", "0"), ("xfs-deleted.img.xz", "0"), ("xfs-dirblocks.img.gz", "auto"),
    ("xfs-btree-dirs.img.xz", "auto"), ("xfs-log-extlog.img.xz", "auto"),
])
def test_nothing_is_said_of_what_linux_wrote(tmp_path, name, volume):
    session = _session(_unpack(tmp_path, name), volume)
    index = session.index
    assert index.meta()["partial_dirs"] == index.meta()["unreadable_dirs"] == "0"
    assert not [p for p in index.problems() if "checksum" in p]
    rows = index.db.execute("SELECT * FROM entries ORDER BY id LIMIT 300").fetchall()
    assert rows and not [r["path"] for r in rows if "recovery_note" in (r["ntfs"] or "")]
    assert {files.place_damage_said(session.volume, r) for r in rows} == {""}
    session.close()


def test_a_files_inode(tmp_path, capsys):
    path = _unpack(tmp_path, "xfs-deleted.img.xz")
    session = _session(path)
    name = _a_file(session)
    ino, at = _place(session, name)
    session.close()
    _patch(path, at + 40, bytes(8))                 # its modification time, set by what does not know of the checksum
    said = f"inode {ino} at byte {at} of the volume: {WRONG}"
    session = _session(path)
    note, = [p for p in session.index.problems() if "fail their checksum" in p]
    assert note.startswith("the inodes of 1 entries") and f"(e.g. {name}: {said})" in note
    assert json.loads(session.index.lookup(name)["ntfs"])["recovery_note"] == said
    assert session.index.meta()["partial_dirs"] == "0"
    session.close()
    capsys.readouterr()
    cli.main(["stat", str(path), name])
    assert capsys.readouterr().out.count(said) == 1
    cli.main(["cat", str(path), name])
    assert f"note: {name}: {said}" in capsys.readouterr().err


def test_a_log_that_was_not_given_is_not_said_to_hold_changes(tmp_path):
    """An index whose source did not give the log is made without its state (it was refused whole), and says no more
    than that it could not be read."""
    path = _unpack(tmp_path, "xfs-deleted.img.xz")
    session = _session(path)
    ino, at = _place(session, _a_file(session))
    session.close()
    _patch(path, at + 40, bytes(8))
    session = _session(path)
    said = xfscheck.Own(session.volume, ask_log=False).whole(ino)
    assert WRONG in said and "The volume's log could not be read: changes in it that are not in place could account" in said
    assert "log" not in xfscheck.Own(session.volume).whole(ino)
    session.close()


def test_a_folders_block(tmp_path, capsys):
    """One that is still listed is listed in part; one that is not says the checksum beside the reader's words."""
    path = _unpack(tmp_path, "xfs-deleted.img.xz")
    at = _blocks(path, b"XDB3", b"XDD3")[0]
    whole = _read(path, at, 4096)
    for offset, in_part in ((3000, True), (100, False)):
        _patch(path, at, whole)
        _patch(path, at + offset, bytes([whole[offset] ^ 1]))
        session = _session(path)
        (folder, why), = session.index.unreadable().items()
        assert why.startswith("in part: inode ") == why.startswith("in part: ") == in_part and "ValueError" not in why
        assert f"a block of its entries at byte {at} of the volume: {WRONG}" in why
        ref = session.index.lookup(folder)["ref"]
        assert f"node {ref}: a block of its entries" in why
        session.close()
        capsys.readouterr()
        cli.main(["ls", str(path), folder])
        assert WRONG in capsys.readouterr().err
        cli.main(["stat", str(path), folder])
        assert WRONG in capsys.readouterr().out


def test_a_list_of_extents_and_the_bound(tmp_path, monkeypatch):
    path = _unpack(tmp_path, "xfs-btree-dirs.img.xz")
    at = _blocks(path, b"BMA3")[0]
    ino, = struct.unpack(">Q", _read(path, at + 56, 8))         # the block's owner
    session = _session(path)
    entry = dict(session.index.db.execute("SELECT * FROM entries WHERE ref = ?", (ino,)).fetchone())
    session.close()
    _patch(path, at + 900, bytes([_read(path, at + 900, 1)[0] ^ 1]))
    session = _session(path)
    said = files.place_damage_said(session.volume, entry)
    assert f"inode {ino}: a block of its list of extents at byte" in said and WRONG in said
    assert files.place_damage_said(session.volume, {**entry, "deleted": 1}) == ""
    session.close()
    monkeypatch.setattr(xfscheck, "MAX_OWN_BLOCKS", 1)
    _patch(path, at + 900, bytes([_read(path, at + 900, 1)[0] ^ 1]))
    session = _session(path)
    assert "more than 1 blocks: the rest not checked" in files.place_damage_said(session.volume, entry)
    session.close()


def test_an_inode_that_says_it_has_no_checksum(tmp_path):
    """Version 2, which a version 5 volume does not have: its readers believe it, so it is said."""
    path = _unpack(tmp_path, "xfs-deleted.img.xz")
    session = _session(path)
    places = {name: _place(session, name) for name in (_a_file(session), "/block")}
    session.close()
    for name, (ino, at) in places.items():
        _patch(path, at + 4, b"\x02")
        session = _session(path)
        said = f"inode {ino} at byte {at} of the volume says that it is of version 2, which a version 5 volume does not have"
        entry = session.index.lookup(name)
        assert files.place_damage_said(session.volume, entry) == said
        assert (said[1:] in session.index.unreadable()[name]) if entry["kind"] == "dir" else said in entry["ntfs"]
        session.close()
        _patch(path, at + 4, b"\x03")


def test_an_index_checks_so_many_blocks_and_says_so(tmp_path, monkeypatch):
    """Folders past the bound are not called damaged."""
    path = _unpack(tmp_path, "xfs-btree-dirs.img.xz")
    monkeypatch.setattr(xfscheck, "MAX_BLOCKS", 100)
    session = _session(path)
    assert session.index.meta()["unreadable_dirs"] == "0"
    note, = [p for p in session.index.problems() if "checksums of" in p]
    assert "folders were not all checked, as the folders have too many blocks together" in note
    own = xfscheck.Own(session.volume, 10)
    refs = [r[0] for r in session.index.db.execute("SELECT ref FROM entries WHERE kind = 'dir'")]
    assert [own.whole(ref) for ref in refs] == [""] * len(refs) and own.left <= 0 and own.unchecked
    session.close()


def test_an_index_from_before_is_built_again(tmp_path):
    path = _unpack(tmp_path, "kernel-xfs-v5.img.xz")
    session = _session(path)
    session.index                                               # noqa: B018 - built
    where = session.index_path
    session.close()
    with sqlite3.connect(where) as db:
        db.execute("DELETE FROM meta WHERE key = 'xfs_reader'")
    db.close()
    index = Index(where)
    assert not index.complete
    index.db.close()
