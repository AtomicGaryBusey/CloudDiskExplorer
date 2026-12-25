"""A folder that is reached twice while a volume is indexed: inside itself (a loop), or by two names, as a move that was
cut off half way leaves it on ext2 (tests/linuxvm: ext2:106 said "1 directory loops skipped", and not of which folder)."""

import dataclasses
import lzma
from pathlib import Path

import pytest

from cdexp import cli, disk, index
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"


class Node:
    filetype = 0o040000

    def __init__(self, inum, name="", children=()):
        self.inum, self.filename, self.children = inum, name, list(children)

    def iterdir(self):
        return iter(self.children)


@pytest.mark.parametrize("batch", (1, 2, 5000))         # the first name's row is in the database, or not yet
def test_two_names_and_loops_are_told_apart(tmp_path, monkeypatch, batch):
    monkeypatch.setattr(index, "BATCH", batch)
    held = [Node(20, "x"), Node(21, "y")]
    moved = Node(10, "old", held)
    # /b/new is /a/old again; /b/new2/.. likewise; /c/self is /c, and /cc is not inside /c for all its name
    root = Node(2, children=[Node(3, "a", [moved]), Node(4, "b", [Node(10, "new", held)]),
                             Node(5, "c", [Node(5, "self"), Node(2, "root")]), Node(5, "cc")])
    said = []
    ix = index.Index(tmp_path / "i.sqlite")
    info = index._walk(root, ix, said.append, kind_of=index._generic_kind)
    assert (info["directory_loops"], info["folders_twice"]) == (2, 2)
    paths = [r[0] for r in ix.db.execute("SELECT path FROM entries")]
    first, second = ("/a/old", "/b/new") if "/a/old/x" in paths else ("/b/new", "/a/old")
    assert {first, second, first + "/x", first + "/y"} <= set(paths) and second + "/x" not in paths
    line, = (s for s in said if "second name" in s)
    assert line.startswith("warning: 2 folder(s) have a second name, as a move that was cut off leaves: ")
    assert f"{second} is also {first}, where its files are" in line and "more" not in line
    assert "/cc is also /c, where" in line or "/c is also /cc, where" in line
    assert sum("2 directory loops skipped (a directory reachable from itself)" in s for s in said) == 1
    ix.db.close()


def test_many_are_counted_and_three_named(tmp_path):
    root = Node(2, children=[Node(9, f"n{i}") for i in range(8)])
    said = []
    ix = index.Index(tmp_path / "i.sqlite")
    info = index._walk(root, ix, said.append, kind_of=index._generic_kind)
    line, = (s for s in said if "second name" in s)
    assert (info["directory_loops"], info["folders_twice"]) == (0, 7) and not any("loops" in s for s in said)
    assert line.count(" is also ") == 3 and line.endswith("; and 4 more)")
    ix.db.close()


def test_exfat(tmp_path, monkeypatch):
    from cdexp.exfat import ExFAT

    path = tmp_path / "exfat.img"
    fixturecopy.unpack(FIXTURES / "exfat-deleted-dirs.img.gz", path)
    real = ExFAT.directory

    def twice(self, entry=None, damage=None):
        out = real(self, entry, damage)
        if entry is None:
            target = next(e for e in out if e.name == "target" and not e.deleted)
            out.append(dataclasses.replace(target, name="target again"))
        elif entry.name.startswith("target"):
            out.append(dataclasses.replace(entry, name="itself"))
        return out
    monkeypatch.setattr(ExFAT, "directory", twice)
    _check(path, tmp_path, "exfat", {("/target", "/target again")})


def _check(path, tmp_path, fs_type, names):
    source = cli.open_any(str(path))
    said = []
    ix = index.build_index(next(v for v in disk.volumes(source) if v.fs_type == fs_type), source, tmp_path / "ix",
                           log=said.append)
    meta = ix.meta()
    assert (int(meta["directory_loops"]), int(meta["folders_twice"])) == (1, 1)
    line, = (s for s in said if "second name" in s)
    assert any(f"{a} is also {b}" in line or f"{b} is also {a}" in line for a, b in names), line
    assert "second name" in meta["problems"]
    ix.db.close()


def test_refs(tmp_path, monkeypatch):
    from cdexp.refs.fs import ROOT, RefsFS

    path = tmp_path / "refs.vhd"
    with lzma.open(FIXTURES / "refs-2025.vhd.xz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    real, first = RefsFS.list, []

    def twice(self, oid=ROOT):
        out = list(real(self, oid))
        if oid == ROOT:
            first[:] = [next(e for e in out if e.is_dir and not e.attributes & 0x400)]
            out.append(dataclasses.replace(first[0], name="second"))
        elif oid == first[0].file_id[0]:
            out.append(dataclasses.replace(first[0], name="itself"))
        return out
    monkeypatch.setattr(RefsFS, "list", twice)
    names = {("/second", "/")}
    _check(path, tmp_path, "refs", names)
