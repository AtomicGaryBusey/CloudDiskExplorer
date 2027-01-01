"""What an ext entry is comes from its inode, as in Linux, not from the folder that names it (cdexp/extfix.py)."""

import struct

import pytest

from cdexp import extdeleted, index
from cdexp.blob import RemoteError

from test_extfast import _raw
from test_gui import env  # noqa: F401 (fixture)
from test_replayed import _run, _volume, tools  # noqa: F401

A, B = 13, 14


def _named(data, name, kind):
    """The image with another type in the entry of the volume's first folder that has this name."""
    volume = _volume(data)
    at = volume.fs.get("/").dataruns()[0][0] * 1024
    block = data[at:at + 1024]
    entry = at + block.index(struct.pack("<BB", len(name), {b"d": 2}.get(name, 1)) + name) - 6
    data[entry + 7] = kind
    return data


def _changed(data):
    """/a: the folder says a link, it is a file. /b: a file, it is a link. /d: a file, it is a folder."""
    at = extdeleted.Layout(_volume(data).fs).inode_offset(B)
    struct.pack_into("<H", data, at, 0o120777)
    struct.pack_into("<I", data, at + 4, 6)
    struct.pack_into("<I", data, at + 0x20, 0)
    data[at + 0x28:at + 0x64] = b"target".ljust(60, b"\0")
    return _named(_named(data, b"a", 7), b"d", 1)


def test_the_inode_says_what_an_entry_is(tools, env, tmp_path, capsys):  # noqa: F811
    path = tmp_path / "v.img"
    path.write_bytes(bytes(_changed(_raw("folder-x"))))
    session, _ = tools.compare.open_session(path)
    rows = {r["path"]: r for r in session.index.db.execute("SELECT * FROM entries")}
    assert [rows[p]["kind"] for p in ("/a", "/b", "/d", "/d/0")] == ["file", "symlink", "dir", "file"]
    assert rows["/b"]["link"] == "target"
    session.close()
    for name, folder, own in (("/a", "symbolic link", "file"), ("/b", "file", "symbolic link"), ("/d", "file", "folder")):
        said = _run(capsys, "stat", path, name).out
        assert f"its folder names it as a {folder}, and its inode is a {own}'s: one of the two is older" in said
    assert "one of the two is older" not in _run(capsys, "stat", path, "/d/0").out
    assert index.EXT_READER == "3"


def test_where_the_inode_says_nothing_the_folder_does():
    data = _raw("folder-x")
    at = extdeleted.Layout(_volume(data).fs).inode_offset(A)
    data[at:at + 256] = bytes(256)
    node = _volume(data).fs.get("/a")
    assert node.filetype == 0o100000 and node.cdexp_named() == ""
    assert _volume(data).fs.get_inode(A).filetype == 0


def test_an_inode_that_the_source_did_not_give(monkeypatch):
    node = _volume(_raw("folder-x")).fs.get("/a")

    def gone(self):
        raise RemoteError("no answer")
    monkeypatch.setattr(type(node), "inode", property(gone))
    assert node.filetype == 0o100000
    node._filetype = None
    with pytest.raises(RemoteError):
        node.filetype
