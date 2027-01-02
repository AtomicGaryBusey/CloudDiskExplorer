"""Files that are packed together (a solid .esd or 7z) are read in the order they lie in, whatever the order asked for: each one
before the last read has the block decompressed again from its start."""

from __future__ import annotations

import csv
import json
import tarfile
from pathlib import Path

import pytest

from cdexp import cli, files
from cdexp.archive.sevenzip import SevenZipFS
from cdexp.archive.wim import WimFS
from test_gui import env, server, vol_url  # noqa: F401

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def packed(tmp_path, env, monkeypatch):  # noqa: F811
    """(a solid image, where each file that was opened lies, in the order of the reads)."""
    path = tmp_path / "a.esd"
    with tarfile.open(FIXTURES / "wim-dism.tar.xz") as t:
        path.write_bytes(t.extractfile("solid.esd").read())
    opened, before = [], WimFS._open

    def noted(self, member, *more):
        if at := self.packed_at(member):
            opened.append(at)
        return before(self, member, *more)
    monkeypatch.setattr(WimFS, "_open", noted)
    return path, opened


def _in_order(opened: list, passes: int = 1) -> bool:
    """A copy opens all files twice: what may be fetched ahead, then the copy itself."""
    assert len(set(opened)) >= 4
    return sum(b < a for a, b in zip(opened, opened[1:])) < passes


def _contents(path, names) -> dict:
    session = cli.Session(cli.SimpleNamespace(disk=str(path), volume="0", rebuild=False))
    try:
        return {name: b"".join(files.stream(session.volume, session.disk, session.entry(name))) for name in names}
    finally:
        session.close()


def test_by_path_is_not_the_order_they_lie_in(packed):
    """What the tests below rest on."""
    path, opened = packed
    names = [row["path"] for row in _find(path)]
    opened.clear()
    _contents(path, names)
    assert not _in_order(opened, passes=2)


def _find(path) -> list:
    session = cli.Session(cli.SimpleNamespace(disk=str(path), volume="0", rebuild=False))
    try:
        return [dict(row) for row in session.index.db.execute("SELECT * FROM entries WHERE kind = 'file' ORDER BY path")]
    finally:
        session.close()


def test_a_copy(packed, tmp_path, capsys):
    path, opened = packed
    names = [row["path"] for row in _find(path)]
    opened.clear()
    cli.main(["cp", "-r", str(path), "/", "-o", str(tmp_path / "out")])
    assert _in_order(opened, passes=2)
    with open(tmp_path / "out" / "cdexp-manifest.csv", newline="", encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh))
    assert {row["path"] for row in rows} >= set(names) and not any("NOT EXPORTED" in str(row) for row in rows)


@pytest.mark.parametrize("command", (["grep", "--text", "e"], ["yara", "--rules"]))
def test_a_search(packed, command, tmp_path, capsys):
    path, opened = packed
    if command[0] == "yara":
        pytest.importorskip("yara_x")
        (tmp_path / "r.yar").write_text('rule every_file { condition: filesize > 0 }', encoding="utf-8")
        command = [*command, str(tmp_path / "r.yar")]
    _find(path)
    opened.clear()
    cli.main([command[0], str(path), *command[1:]])
    assert _in_order(opened)
    assert "in the order they lie in the archive's solid blocks" in capsys.readouterr().err


def test_a_search_by_type(packed, capsys, monkeypatch):
    from cdexp import filetype

    path, opened = packed
    names = [row["path"] for row in _find(path) if row["size"]]
    kind = sorted(filetype.wanted_types(["gif"]))[0]
    monkeypatch.setattr(filetype, "identify", lambda read, size: {"type": kind, "extensions": ()})
    opened.clear()
    cli.main(["find", str(path), "*", "--type", "gif"])
    assert _in_order(opened)
    lines = capsys.readouterr().out.splitlines()
    given = [max((name for name in names if name in line), key=len) for line in lines if any(name in line for name in names)]
    assert len(set(given)) >= 4 and given == sorted(given)          # by path all the same


def test_the_guis_search_by_type(packed, monkeypatch):
    """GET .../find takes the matches in the order files.by_type gives them in."""
    from cdexp import filetype

    path, opened = packed
    rows = _find(path)
    kind = sorted(filetype.wanted_types(["gif"]))[0]
    monkeypatch.setattr(filetype, "identify", lambda read, size: {"type": kind, "extensions": ()})
    session = cli.Session(cli.SimpleNamespace(disk=str(path), volume="0", rebuild=False))
    try:
        opened.clear()
        kept, _ = files.by_type(session.volume, rows, frozenset([kind]))
        assert _in_order(opened)
        assert list(kept) == [at for at, row in enumerate(rows) if row["size"]] and len(kept) >= 4
    finally:
        session.close()


def test_which_files_a_limited_search_by_type_reads_goes_by_path(packed):
    path, opened = packed
    session = cli.Session(cli.SimpleNamespace(disk=str(path), volume="0", rebuild=False))
    try:
        rows = _find(path)
        opened.clear()
        _, counts = files.by_type(session.volume, rows, frozenset(), 2)
        assert not _in_order(opened) and counts["not_reached"] == 0
        opened.clear()
        files.by_type(session.volume, rows, frozenset(), len(rows))
        assert _in_order(opened)
    finally:
        session.close()


@pytest.mark.parametrize("command", ("exif", "doc-meta"))
def test_an_analysis_of_many_files(packed, command, monkeypatch, capsys):
    from cdexp import exif
    from cdexp.analyses import content

    path, opened = packed
    files_there = [row for row in _find(path) if row["size"] and (command == "exif" or "." in row["name"])]
    monkeypatch.setattr(exif, "is_image_name", lambda name: True)
    monkeypatch.setattr(content, "DOC_EXTENSIONS", sorted({row["name"].lower().rsplit(".", 1)[-1] for row in files_there}))
    opened.clear()
    cli.main([command, str(path), "--format", "json"])
    said = capsys.readouterr()
    assert _in_order(opened) and "in the order they lie in the archive's solid blocks" in said.err + said.out
    assert {row["path"] for row in files_there} == {json.loads(line)["file"] for line in said.out.splitlines()}


def test_documents_looked_for_by_their_contents(packed, capsys):
    path, opened = packed
    _find(path)
    opened.clear()
    cli.main(["doc-meta", str(path), "/", "--by-content"])
    assert _in_order(opened)


def test_a_search_of_what_is_not_packed_says_nothing_of_it(tmp_path, env, capsys):  # noqa: F811
    path = FIXTURES / "archives" / "nonsolid.7z"
    cli.main(["grep", str(path), "--text", "e"])
    assert "solid blocks" not in capsys.readouterr().err


def test_hashes_are_given_by_path_all_the_same(packed, tmp_path, capsys):
    path, opened = packed
    names = [row["path"] for row in _find(path)]
    (tmp_path / "known.txt").write_text("0" * 32 + "\n", encoding="utf-8")
    opened.clear()
    cli.main(["hashset", str(path), "--known-good", str(tmp_path / "known.txt"), "--show", "all", "--format", "json"])
    assert _in_order(opened)
    said = capsys.readouterr().out
    rows = [json.loads(line) for line in said.splitlines() if line.startswith("{")] if not said.startswith("[") else json.loads(said)
    assert [row["path"] for row in rows] == names
    import hashlib

    held = _contents(path, names)
    assert [row["sha256"] for row in rows] == [hashlib.sha256(held[name]).hexdigest() for name in names]


def test_an_export_of_the_gui(packed, server, tmp_path):  # noqa: F811
    path, opened = packed
    names = [row["path"] for row in _find(path)]
    server.json("POST", "/api/disks", {"name": "t", "url": str(path)}, expect=201)
    opened.clear()
    job = server.json("POST", vol_url("t", "0", "export"), {"paths": names, "output": str(tmp_path / "out")}, expect=202)["job"]
    done = server.wait_job(job["id"])
    assert done["status"] == "done" and f"Exported {len(names)} of {len(names)}" in done["message"]
    assert _in_order(opened, passes=2)


def test_a_solid_7z(env):  # noqa: F811
    session = cli.Session(cli.SimpleNamespace(disk=str(FIXTURES / "archives" / "solid.7z"), volume="0", rebuild=False))
    try:
        assert isinstance(session.volume.fs, SevenZipFS)
        rows = list(session.index.db.execute("SELECT * FROM entries ORDER BY path DESC"))
        got = files.reading_order(session.volume, rows)
        places = [session.volume.fs.packed_at(session.volume.fs.entry(row["ref"])) for row in got if row["ref"] is not None]
        inside = [at for at in places if at]
        assert len(inside) == 5 and inside == sorted(inside) and places[-5:] == inside       # the others come first
        assert sorted(row["path"] for row in got) == sorted(row["path"] for row in rows)
    finally:
        session.close()


def test_an_archive_of_files_by_themselves_is_not_asked(tmp_path, env, monkeypatch):  # noqa: F811
    """A zip's members are looked up one by one, each with a read."""
    session = cli.Session(cli.SimpleNamespace(disk=str(FIXTURES / "archives" / "basic.zip"), volume="0", rebuild=False))
    try:
        rows = list(session.index.db.execute("SELECT * FROM entries"))
        monkeypatch.setattr(type(session.volume.fs), "entry", lambda *a: pytest.fail("looked up"))
        assert files.reading_order(session.volume, rows) is rows
    finally:
        session.close()
