"""A qcow2 image read as it was at an internal snapshot (snapshot:ID#IMAGE), against qemu-img's reading of a copy that
it took back to that snapshot (tests/fixtures/make-qcow-snapshots.sh)."""

from __future__ import annotations

import hashlib
import io
import json
import struct
import tarfile
from pathlib import Path

import pytest

from cdexp import case, cli, qcow
from test_gui import env, server  # noqa: F401

FIXTURES = Path(__file__).parent / "fixtures"
WANT = [line.split() for line in (FIXTURES / "qcow-snapshots.txt").read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    with tarfile.open(FIXTURES / "qcow-snapshots.tar.gz") as t:
        t.extractall(tmp_path, filter="data")
    return tmp_path


def _read(source: str) -> tuple[str, int]:
    disk = cli.open_any(source)
    try:
        return hashlib.sha256(disk.read()).hexdigest(), disk.size
    finally:
        disk.close()


@pytest.mark.parametrize("digest, size, image, which", WANT)
def test_each_snapshot_reads_as_qemu_reads_it(folder, digest, size, image, which):
    path = folder / f"{image}.qcow2"
    assert _read(str(path) if which == "-" else f"snapshot:{which}#{path}") == (digest, int(size))


def test_info_lists_them_and_says_which_is_read(folder):
    path = str(folder / "many.qcow2")
    disk = cli.open_any(path)
    lines = [text for key, text in cli.evidence_lines(disk) if key == "snapshot"]
    assert "3 internal snapshot(s) ('first', 'later', 'later'): the current state is read" in disk.describe()
    disk.close()
    assert [line.split(", ")[:2] for line in lines] == [["1", "'first'"], ["2", "'later'"], ["3", "'later'"]]
    assert all(line.endswith(f"open as snapshot:{n}#SOURCE") for n, line in enumerate(lines, 1))
    assert all(", 20" in line and "Z, " in line for line in lines)          # when it was taken
    disk = cli.open_any(f"snapshot:2#{path}")
    lines = [text for key, text in cli.evidence_lines(disk) if key == "snapshot"]
    assert [line.endswith("read here") for line in lines] == [False, True, False]
    assert "read as it was at its internal snapshot 'later' (ID '2'), not its current state" in disk.describe()
    disk.close()


def test_a_name_will_do_where_only_one_has_it(folder):
    path = folder / "many.qcow2"
    assert _read(f"snapshot:first#{path}") == _read(f"snapshot:1#{path}") == _read(f"snapshot:@1#{path}")
    for which, said in (("later", "2 snapshots of the image named 'later'"), ("9", "no snapshot of the image named '9'")):
        with pytest.raises(SystemExit, match=said):
            cli.open_any(f"snapshot:{which}#{path}")


def _table(entries, size=1 << 20) -> bytes:
    """A version 3 image of one L1 entry's worth, with these (id, name) snapshots, each of its own first cluster."""
    cluster = 512
    count = len(entries)
    body = b""
    data = bytearray(cluster * (4 + 3 * count))
    for n, (ident, name) in enumerate(entries):
        l1, l2, stored = ((4 + 3 * n + k) * cluster for k in range(3))
        data[l1:l1 + 8] = struct.pack(">Q", l2)
        data[l2:l2 + 8] = struct.pack(">Q", stored)
        data[stored:stored + cluster] = bytes([n + 1]) * cluster
        entry = struct.pack(">QIHHIIQII", l1, 1, len(ident), len(name), 1_700_000_000, 0, 0, 0, 16)
        entry += struct.pack(">QQ", 0, size) + ident + name
        body += entry.ljust(-(-len(entry) // 8) * 8, b"\0")
    data[:104] = struct.pack(">4sIQIIQIIQQIIQQQQII", qcow.MAGIC, 3, 0, 0, 9, size, 0, 1, cluster, 0, 0, count,
                             len(data), 0, 0, 0, 4, 104)
    return bytes(data) + body


def test_every_snapshot_can_be_opened_whatever_its_id(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    size = 512 * 64
    path = tmp_path / "odd.qcow2"
    path.write_bytes(_table([(b"7", b"@1"), (b"7", b"b"), (b"", b"c"), (b"a#b", b"d"), (b"\xe2\x80\xae", b"e"), (b"x", b"x"),
                              (b"1;id", b"f"), (b"$(id)", b"g"), (b"-v", b"h"), (b"9" * 61, b"i"), (b"2024-a.b_c", b"j")], size))
    disk = cli.open_any(str(path))
    named = disk.selectors()
    disk.close()
    assert named == ["@1", "@2", "@3", "@4", "@5", "x", "@7", "@8", "@9", "@10", "2024-a.b_c"]
    for n, which in enumerate(named, 1):
        disk = cli.open_any(f"snapshot:{which}#{path}")
        assert disk.read(4) == bytes([n]) * 4
        disk.close()


def test_what_is_kept_of_one_state_is_not_given_for_another(folder):
    """A compressed cluster is kept by its number on the disk: at a snapshot that number is another cluster."""
    with open(folder / "many.qcow2", "rb") as fh:
        disk = qcow.QcowDisk(fh)
        disk._clusters[0] = b"\xff" * disk.cluster
        disk.at_snapshot("1")
        assert disk.read(22) == b"the disk as it was fir"


def test_a_snapshot_whose_table_is_damaged_is_refused_and_a_short_list_is_said():
    good = _table([(b"1", b"a"), (b"2", b"b")], 512 * 64)
    at = struct.unpack_from(">Q", good, 64)[0]
    for wrong in (struct.pack(">Q", 4 * 512 + 8), struct.pack(">Q", 1 << 40)):
        disk = qcow.QcowDisk(io.BytesIO(good[:at] + wrong + good[at + 8:]))
        assert disk.read(1) == b"\0"                    # the current state is read all the same
        with pytest.raises(qcow.QcowError, match="L1 table"):
            disk.at_snapshot("1")
        disk.at_snapshot("2")
        assert disk.read(1) == b"\x02"
    cut = qcow.QcowDisk(io.BytesIO(good[:at + 60]))
    assert "its header counts 2 internal snapshots, of which 1 could be listed" in cut.describe()
    assert "could be listed" not in qcow.QcowDisk(io.BytesIO(good)).describe()


def test_an_index_of_one_state_is_not_used_for_another(folder):
    path = str(folder / "many.qcow2")
    sources = [path, f"snapshot:1#{path}", f"snapshot:2#{path}"]
    assert len({cli._local_identity(s) for s in sources}) == 3

    class Remote(io.BytesIO):
        cache_path = Path("kept")

    places = []
    for which in (None, "1", "2", "3"):
        disk = qcow.QcowDisk(Remote(Path(path).read_bytes()))
        if which:
            disk.at_snapshot(which)
        places.append(disk.cache_path)
    assert len(set(places)) == 4 and all(p.is_relative_to("kept") for p in places)


@pytest.mark.parametrize("source, said", [
    ("snapshot:1", "snapshot:ID#IMAGE"), ("snapshot:#IMAGE", "snapshot:ID#IMAGE"),
    ("snapshot:1#snapshot:2#IMAGE", "already named"), ("snapshot:1#RAW", "not a qcow2 image")])
def test_what_is_no_such_source_is_refused(folder, source, said):
    (folder / "raw.img").write_bytes(bytes(1 << 20))
    with pytest.raises(SystemExit, match=said):
        cli.open_any(source.replace("IMAGE", str(folder / "many.qcow2")).replace("RAW", str(folder / "raw.img")))


def test_a_saved_name_a_folder_of_parents_and_an_image_in_an_archive(folder, monkeypatch, capsys):
    monkeypatch.chdir(folder)
    cli.main(["add", "web01", "snapshot:1#many.qcow2"])
    assert json.loads((folder / "config" / "sources.json").read_text(encoding="utf-8"))["web01"] == f"snapshot:1#{(folder / 'many.qcow2').resolve()}"
    want = {(i, w): (d, int(s)) for d, s, i, w in WANT}
    assert _read(cli.resolve_source("web01")) == want["many", "1"]
    cli.main(["info", "web01"])
    assert "read as it was at its internal snapshot 'first'" in capsys.readouterr().out
    away = folder / "away"
    away.mkdir()
    (folder / "over.qcow2").rename(away / "over.qcow2")
    assert _read(f"snapshot:one#parents:{folder}#{away / 'over.qcow2'}") == want["over", "1"]
    with tarfile.open(folder / "in.tar", "w") as t:
        t.add(folder / "old.qcow2", "old.qcow2")
    assert _read(f"snapshot:1#inner:{folder / 'in.tar'}#/old.qcow2") == want["old", "1"]


def test_the_gui_opens_one(tmp_path, env, server):  # noqa: F811
    with tarfile.open(FIXTURES / "qcow-snapshots.tar.gz") as t:
        t.extractall(tmp_path, filter="data")
    path = tmp_path / "many.qcow2"
    server.json("POST", "/api/disks", {"name": "shot", "url": f"snapshot:2#{path}"}, expect=201)
    answer = server.json("GET", "/api/disks/shot")
    assert "read as it was at its internal snapshot 'later' (ID '2')" in answer["image"]
    assert [line["value"].endswith("read here") for line in answer["evidence"] if line["key"] == "snapshot"] == [False, True, False]
    for url in ("snapshot:", "snapshot:1", f"snapshot:#{path}", "snapshot:1#a\tb"):
        assert server.json("POST", "/api/disks", {"name": "bad", "url": url}, expect=400)["code"] == "bad_url"
    assert "qcow2-snapshots" in server.json("GET", "/api/info")["features"]


def test_a_snapshot_opened_from_a_saved_disk_is_closed_with_it(tmp_path, env, server):  # noqa: F811
    with tarfile.open(FIXTURES / "qcow-snapshots.tar.gz") as t:
        t.extractall(tmp_path, filter="data")
    server.json("POST", "/api/disks", {"name": "web01", "url": str(tmp_path / "many.qcow2")}, expect=201)
    server.json("POST", "/api/disks", {"name": "then", "url": "snapshot:1#web01", "transient": True}, expect=201)
    assert server.json("DELETE", "/api/disks/web01")["closed"] == ["then"]


def test_a_url_opened_for_the_session_is_in_no_message(env, server, monkeypatch):  # noqa: F811
    from cdexp.gui.state import _HELD

    before = dict(_HELD)
    url = "http://127.0.0.1:9/tok-0f3a9c/a.qcow2?key=hunter22"

    def refused(*_args, **_kwargs):
        raise ValueError(f"no reader for {url}")

    monkeypatch.setattr(cli, "open_any", refused)
    answer = server.json("POST", "/api/disks", {"name": "mem", "url": f"snapshot:1#{url}", "transient": True}, expect=502)
    assert "no reader for" in answer["error"] and "tok-0f3a9c" not in json.dumps(answer) and "hunter22" not in json.dumps(answer)
    assert dict(_HELD) == before                    # and released, as it did not open


def test_a_signed_url_in_it_is_not_shown():
    source = "snapshot:1#https://host.example/a/b.qcow2?sig=SECRET"
    assert "SECRET" not in cli._describe(source) and cli._describe(source).startswith("snapshot:1#https://host.example/")
    assert "SECRET" not in case.source_text(source) and case.source_text(source).startswith("snapshot:")
    assert "example" not in cli._describe(source, hide_paths=True)        # a session's disk: neither host nor path


@pytest.mark.parametrize("kind", ["chain", "parts", "zpool"])
def test_a_set_with_a_hash_in_a_members_name_is_known_by_every_member(tmp_path, kind):
    """These pick nothing after a "#": cut there, the files after it were left out of what an index is kept by."""
    first, second = tmp_path / "disk#1.vhd", tmp_path / "base.vhd"
    first.write_bytes(b"a")
    second.write_bytes(b"b")
    before = cli._local_identity(f"{kind}:{first}+{second}")
    second.write_bytes(b"longer")
    assert cli._local_identity(f"{kind}:{first}+{second}") != before
    assert cli._local_identity(f"md:{second}#0") != cli._local_identity(f"md:{second}#1")
