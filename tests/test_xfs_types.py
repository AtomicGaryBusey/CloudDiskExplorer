"""What an XFS entry is comes from its inode, as in Linux, not from the folder that names it (cdexp/xfsfix.py). On volumes that
were cut off, folders were listed as files, without what is in them (tests/linuxvm on Linux ARM64, 2026-12-29)."""

import pytest

from cdexp import index
from cdexp.blob import RemoteError

from test_gui import env  # noqa: F401 (fixture)
from test_replayed import _run, tools  # noqa: F401
from test_xfs_own_checksums import _place, _session
from test_xfscheck import _patch, _read, _unpack

FILE, FOLDER, LINK = 1, 2, 7


@pytest.fixture(autouse=True)
def _own_cache(tmp_path, monkeypatch):
    from cdexp import cli
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")


def _named(path, places, folder, name, kind):
    """Another type in the entry `name` of a folder whose names are in its inode."""
    at = places[folder]
    inode = _read(path, at, 512)
    entry = inode.index(name, 100) + len(name)
    _patch(path, at + entry, bytes([kind]))


@pytest.mark.parametrize("fixture", ["kernel-xfs-v5.img.xz", "kernel-xfs-v4.img.xz"])
def test_the_inode_says_what_an_entry_is(tmp_path, capsys, fixture):
    path = _unpack(tmp_path, fixture)
    session = _session(path)
    before = {r["path"]: (r["kind"], r["link"], r["ref"]) for r in session.index.db.execute("SELECT * FROM entries")}
    places = {p: _place(session, p)[1] for p in ("/", "/links", "/times")}
    session.close()
    assert before["/links/60"][0] == "symlink" and before["/times/-1"][0] == "file"
    for change in (("/", b"times", FILE), ("/", b"links", LINK), ("/links", b"60", FILE), ("/times", b"-1", FOLDER)):
        _named(path, places, *change)
    session = _session(path)
    assert {r["path"]: (r["kind"], r["link"], r["ref"]) for r in session.index.db.execute("SELECT * FROM entries")} == before
    session.close()
    for name, folder, own in (("/times", "file", "folder"), ("/links", "symbolic link", "folder"),
                              ("/links/60", "file", "symbolic link"), ("/times/-1", "folder", "file")):
        said = _run(capsys, "stat", path, name).out
        assert f"its folder names it as a {folder}, and its inode is a {own}'s: one of the two is older" in said
    assert "one of the two is older" not in _run(capsys, "stat", path, "/links/latin1").out
    assert (index.XFS_READER, index.XFS_REPLAY_READER) == ("2", "3")


def test_an_inode_that_the_source_did_not_give(tmp_path, monkeypatch):
    session = _session(_unpack(tmp_path, "kernel-xfs-v5.img.xz"))
    node = next(n for n in session.volume.fs.root.iterdir() if n.filename == "times")

    def gone(self):
        raise RemoteError("no answer")
    with monkeypatch.context() as lost:
        lost.setattr(type(node), "inode", property(gone))
        assert node.filetype == 0o040000
        node._filetype = None
        with pytest.raises(RemoteError):
            node.filetype
    session.close()
