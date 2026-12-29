"""exFAT browsing against a Linux-built image (tests/fixtures/make-exfat.sh; exfat.json holds Linux's hashes)."""

import gzip
import io
import json
import struct
import types
from pathlib import Path

import pytest

from cdexp import exfat, files
from cdexp.blob import LocalDisk
from cdexp.disk import get_volume
from cdexp.index import build_index
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
import fixturecopy

FIX = Path(__file__).parent / "fixtures"
EXPECTED = json.loads((FIX / "exfat.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def volume(tmp_path_factory):
    work = tmp_path_factory.mktemp("exfat")
    image = work / "exfat.img"
    with gzip.open(FIX / "exfat.img.gz") as src, open(image, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    disk = LocalDisk(str(image))
    vol = get_volume(disk, "0")
    index = build_index(vol, disk, work / "index.sqlite", log=lambda *_: None)
    yield vol, disk, index, image
    getattr(index, "db", index).close()
    disk.close()


_OPENED: list = []


def _image(image):
    """The image's file for exfat.ExFAT (which does not close it), closed when the test ends."""
    fh = open(image, "rb")
    _OPENED.append(fh)
    return fh


@pytest.fixture(autouse=True)
def _close_images():
    yield
    while _OPENED:
        _OPENED.pop().close()


def _extract(vol, disk, entry):
    out = io.BytesIO()
    return files.extract(vol, disk, entry, out), out.getvalue()


def test_every_file_matches_linux(volume):
    vol, disk, index, _ = volume
    assert vol.fs_type == "exfat"
    live = {r["path"]: r for r in index.db.execute("SELECT * FROM entries WHERE deleted = 0")}
    for path, expected in EXPECTED["files"].items():
        if expected.get("dir"):
            assert live[path.rstrip("/")]["kind"] == "dir"
            continue
        result, _ = _extract(vol, disk, live[path])
        assert (result["size"], result["sha256"]) == (expected["size"], expected["sha256"]), path
    assert len([r for r in live.values() if r["kind"] == "file"]) == len(
        [e for e in EXPECTED["files"].values() if not e.get("dir")])


def test_deleted_file_is_recovered(volume):
    vol, disk, index, _ = volume
    row = index.db.execute("SELECT * FROM entries WHERE path = '/trash/deleted.bin'").fetchone()
    assert row["deleted"] == 1
    result, _ = _extract(vol, disk, row)
    assert result["sha256"] == EXPECTED["deleted"]["/trash/deleted.bin"]["sha256"]


def test_with_no_allocation_bitmap_a_deleted_file_is_not_read_and_says_why(tmp_path):
    """The MCP server, 2026-11-19: on an exFAT volume with no allocation bitmap, a deleted contiguous file is read
    with no free check, while its contents said "clusters in use again". It is still read (its data may be there),
    and says it was not checked; the volume's metadata gives allocation_bitmap, so a client can tell."""
    from cdexp import volmeta

    image = tmp_path / "exfat.img"
    data = bytearray(gzip.decompress((FIX / "exfat.img.gz").read_bytes()))
    image.write_bytes(data)
    disk = LocalDisk(str(image))
    try:
        vol = get_volume(disk, "0")
        assert volmeta.read(vol)["fields"]["allocation_bitmap"] is True
        root = vol.fs.cluster_offset(vol.fs.root_cluster)
        cluster = bytes(data[root:root + vol.fs.cluster_size])
    finally:
        disk.close()
    at = next(i for i in range(0, len(cluster), 32) if cluster[i] == 0x81)
    data[root + at] = 0x01          # the bitmap's directory entry, marked not in use: the volume has none
    image.write_bytes(data)
    disk = LocalDisk(str(image))
    try:
        vol = get_volume(disk, "0")
        meta = volmeta.read(vol)
        assert meta["fields"]["allocation_bitmap"] is False
        assert any("no allocation bitmap could be read" in n for n in meta["notes"])
        assert not vol.fs.has_bitmap()
        index = build_index(vol, disk, tmp_path / "index.sqlite", log=lambda *_: None)
        row = index.db.execute("SELECT * FROM entries WHERE path = '/trash/deleted.bin'").fetchone()
        assert row["deleted"] == 1
        state = json.loads(row["ntfs"])["exfat_deleted"]
        assert state["contents"].startswith("read with no free check")
        result, _ = _extract(vol, disk, row)
        assert result["sha256"] == EXPECTED["deleted"]["/trash/deleted.bin"]["sha256"]   # nothing reused it here
    finally:
        disk.close()


def test_valid_data_length_reads_as_zeros(volume):
    vol, disk, index, _ = volume
    row = index.db.execute("SELECT * FROM entries WHERE path = '/extended.bin'").fetchone()
    result, data = _extract(vol, disk, row)
    assert data[:5000] == b"W" * 5000 and not any(data[5120:])
    assert "valid data length" not in result["notes"]  # exFAT VDL is handled by the reader itself


def test_path_fallback_when_entry_set_cannot_be_reread(volume, monkeypatch):
    vol, disk, index, _ = volume
    row = index.db.execute("SELECT * FROM entries WHERE path = '/a/b/c/nested.txt'").fetchone()

    def refuse(offset):
        raise exfat.ExfatError("crosses a cluster boundary")

    monkeypatch.setattr(vol.fs, "entry_at", refuse)
    _, data = _extract(vol, disk, row)
    assert data == b"nested\n"


def test_fat_chain_loop_is_an_error(volume, tmp_path):
    _, _, _, image = volume
    fs = exfat.ExFAT(_image(image))
    frag = next(e for e in fs.directory(None) if e.name == "frag-a.bin")
    data = bytearray(image.read_bytes())
    chain = fs._chain(frag.first_cluster)
    # Point the third cluster back to the first: a loop.
    struct.pack_into("<I", data, fs.fat + 4 * chain[2], chain[0])
    broken = exfat.ExFAT(io.BytesIO(bytes(data)))
    with pytest.raises(exfat.ExfatError, match="corrupt FAT chain"):
        broken.runs(next(e for e in broken.directory(None) if e.name == "frag-a.bin"))


def test_not_exfat():
    with pytest.raises(exfat.ExfatError):
        exfat.ExFAT(io.BytesIO(bytes(4096)))


def _set(primary_type, name, count=None):
    """A minimal entry set: File + Stream + one Name entry (in use, or deleted)."""
    live = primary_type == exfat.FILE
    primary = bytearray(32); primary[0] = primary_type; primary[1] = 2 if count is None else count
    stream = bytearray(32); stream[0] = 0xC0 if live else 0x40; stream[3] = len(name)
    named = bytearray(32); named[0] = 0xC1 if live else 0x41
    named[2 : 2 + 2 * len(name)] = name.encode("utf-16-le")
    return bytes(primary + stream + named)


def test_a_bad_secondary_count_does_not_hide_following_entries(volume):
    _, _, _, image = volume
    fs = exfat.ExFAT(_image(image))
    # A deleted set claiming 4 secondaries but owning 2, then a live set: the live set must survive.
    data = _set(exfat.FILE_DELETED, "x", count=4) + _set(exfat.FILE, "LIVE")
    sets, _ = fs._raw_entries(data + bytes(64), 0)
    names = [fs._parse_set(o, p, s).name for o, p, s in sets]
    assert "LIVE" in names


def test_oversized_directory_is_refused(volume):
    _, _, _, image = volume
    fs = exfat.ExFAT(_image(image))
    huge = exfat.Entry("big", 0, exfat.ATTR_DIRECTORY, False, 1 << 40, 1 << 40, 2, True, True, None, None, None)
    with pytest.raises(exfat.ExfatError, match="256 MiB"):
        fs.directory(huge)
    from cdexp import index

    fs.clusters = lambda entry: pytest.fail("an oversized directory's clusters were followed")   # the review of 905e64e
    assert index._exfat_dir_state(fs, huge) == {"cluster": 2, "clusters": 0, "free": None,
                                                "error": f"it claims {1 << 40} bytes (the maximum is 256 MiB)"}


def test_contiguous_runs_are_one_range(volume):
    _, _, _, image = volume
    fs = exfat.ExFAT(_image(image))
    entry = exfat.Entry("f", 0, 0x20, False, 10 * fs.cluster_size + 1, 0, 2, True, True, None, None, None)
    assert fs.runs(entry) == [(fs.cluster_offset(2), 11 * fs.cluster_size)]


def _patch_offsets(image: Path, ref: int, offsets: bytes) -> None:
    """Set the three UtcOffset bytes of the File entry at `ref`, with the entry set's checksum made right again."""
    data = bytearray(image.read_bytes())
    count = data[ref + 1]
    data[ref + 22:ref + 25] = offsets
    primary, secondaries = bytes(data[ref:ref + 32]), [bytes(data[ref + 32 * i:ref + 32 * (i + 1)])
                                                     for i in range(1, count + 1)]
    struct.pack_into("<H", data, ref + 2, exfat.set_checksum(primary, secondaries))
    image.write_bytes(bytes(data))


def test_each_entrys_utc_offsets_are_indexed_shown_and_searchable(tmp_path, monkeypatch, capsys):
    """created at UTC-04:00, modified with no offset recorded, accessed at +04:00 (a Mac at UTC-04:00): the index
    keeps them, `stat` and the GUI show them, and `find --utc-offset` and `--with mixed-utc-offsets` find the entry."""
    from cdexp import cli
    from cdexp.gui.state import entry_json

    image = tmp_path / "exfat.img"
    with gzip.open(FIX / "exfat.img.gz") as src, open(image, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    vol = get_volume(LocalDisk(str(image)), "0")
    ref = vol.fs.entry_at(next(e.offset for e in vol.fs.directory(None) if e.name == "known.txt")).offset
    _patch_offsets(image, ref, bytes([0x80 | 0x70, 0x00, 0x80 | 0x10]))
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")

    def run(*args):
        cli.main([*args])
        return capsys.readouterr().out

    assert run("find", str(image), "*", "--utc-offset=-04:00").strip().endswith("/known.txt")
    assert run("find", str(image), "*", "--utc-offset", "none").strip().endswith("/known.txt")
    assert "/known.txt" in run("find", str(image), "*", "--utc-offset=+04:00")
    assert run("find", str(image), "*", "--with", "mixed-utc-offsets").strip().splitlines()[-1].endswith("/known.txt")
    assert len(run("find", str(image), "*", "--with", "mixed-utc-offsets").strip().splitlines()) == 1
    shown = run("stat", str(image), "/known.txt")
    assert "written at UTC-04:00" in shown and "written at UTC+04:00" in shown and "no UTC offset recorded" in shown
    assert "whole" not in shown                                 # precision notes mean nothing at exFAT's 10 ms
    from cdexp.index import open_index

    index = open_index(next((tmp_path / "cache").rglob("index-0.sqlite")))
    row = index.lookup("/known.txt")
    assert entry_json(row, "exfat")["utc_offsets"] == {"btime": -240, "mtime": None, "atime": 240}
    assert "utc_offsets" not in entry_json(row, "ntfs")
    assert "utc_offsets" not in entry_json(index.lookup("/"), "exfat")   # the root has no directory entry
    with pytest.raises(SystemExit):
        cli.main(["find", str(image), "*", "--utc-offset=+04:10"])

    import threading
    from types import SimpleNamespace

    from cdexp.gui import server as gui_server
    from cdexp.gui.state import SharedIndex

    shared = SharedIndex(next((tmp_path / "cache").rglob("index-0.sqlite")))
    state = SimpleNamespace(index_lock=threading.Lock(), require_index=lambda: shared)
    app = gui_server.App.__new__(gui_server.App)
    app.volume = lambda name, label: state
    found, _ = app.find("d", "0", {"utc_offset": "UTC-4"})
    assert [e["path"] for e in found] == ["/known.txt"] and found[0]["utc_offsets"]["btime"] == -240
    found, _ = app.find("d", "0", {"with": "mixed-utc-offsets"})
    assert [e["path"] for e in found] == ["/known.txt"]
    with pytest.raises(gui_server.ApiError) as bad:
        app.find("d", "0", {"utc_offset": "+04:10"})
    assert bad.value.status == 400 and "utc-offsets" in gui_server.FEATURES


def test_utc_offset_text():
    from cdexp.cli import parse_utc_offset

    assert [parse_utc_offset(t) for t in ("+04:00", "-0430", "+5", "UTC-5", "utc+05:30", "UTC", "none")] == \
        [240, -270, 300, -300, 330, 0, None]
    for bad in ("330", "+04:10", "+16:00", "-16:15", "abc", ""):
        with pytest.raises(ValueError):
            parse_utc_offset(bad)
    assert parse_utc_offset("-16:00") == -960 and parse_utc_offset("+15:45") == 945


def test_a_live_directory_that_lists_nothing_or_whose_clusters_are_free(tmp_path, monkeypatch, capsys):
    """The MCP server's eval round 7: an empty listing says what was read (its clusters and where they are), and a
    live directory the allocation bitmap marks free says so, listing or not. Made from the Linux image: /a/b/c's one
    cluster zeroed (it lists nothing), and /many's first cluster cleared in the bitmap."""
    from cdexp import cli

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    image = tmp_path / "exfat.img"
    image.write_bytes(gzip.decompress((FIX / "exfat.img.gz").read_bytes()))
    disk = LocalDisk(str(image))
    vol = get_volume(disk, "0")
    index = build_index(vol, disk, tmp_path / "first.sqlite", log=lambda *_: None)
    state = {path: json.loads(index.lookup(path)["ntfs"])["exfat_dir"] for path in ("/a/b/c", "/many")}
    assert state["/a/b/c"]["clusters"] == 1 and state["/a/b/c"]["free"] == 0
    fs, place = vol.fs, getattr(vol, "offset", 0) or 0
    bitmap_cluster, _ = fs._bitmap_at
    index.db.close()
    disk.close()
    with open(image, "r+b") as fh:
        fh.seek(place + state["/a/b/c"]["offset"])
        fh.write(bytes(fs.cluster_size))
        bit = state["/many"]["cluster"] - 2
        fh.seek(place + fs.cluster_offset(bitmap_cluster) + bit // 8)
        byte = fh.read(1)[0]
        fh.seek(-1, 1)
        fh.write(bytes([byte & ~(1 << bit % 8)]))
    cli.main(["ls", str(image), "/a/b/c"])
    out, err = capsys.readouterr()
    assert out == "" and f"nothing listed from its 1 cluster (from cluster {state['/a/b/c']['cluster']}, at volume " \
        f"offset {state['/a/b/c']['offset']}): they were read" in err
    assert f"/a/b/c: it is empty: its first entry is the end marker, and the next {fs.cluster_size - 32} bytes are " \
        "zeros; nothing listed" in err                                      # (the MCP server's round r1224)
    cli.main(["ls", str(image), "/many"])
    out, err = capsys.readouterr()
    assert len(out.splitlines()) == 300                                    # still listed: the note does not hide it
    assert f"1 of its {state['/many']['clusters']} clusters (from cluster {state['/many']['cluster']}) is marked " \
        "free in the allocation bitmap, though the directory is live" in err
    cli.main(["ls", str(image), "/a"])
    err = capsys.readouterr().err                                          # nothing to say of a sound directory; of the
    assert [line.split(":")[1] for line in err.splitlines() if "note:" in line] == [" volume 0"]    # volume, that /a/b/c's names are gone


def test_whether_a_folder_that_lists_nothing_is_empty_is_read_from_its_entries(tmp_path):
    """The MCP server's round r1224: from the folder's own bytes, and never "empty" where they are not known."""
    from cdexp import cli

    size, at = 4096, 8192
    entry = {"kind": "dir", "deleted": 0, "ntfs": json.dumps({"exfat_dir": {"cluster": 9, "clusters": 1, "free": 0,
                                                                            "offset": at}})}

    def said(cluster, unread=None, **more):
        fs = types.SimpleNamespace(cluster_size=size, fh=io.BytesIO(bytes(at) + cluster))
        disk = types.SimpleNamespace(sector_size=512, **({"unread_sectors": unread} if unread else {}))
        volume = types.SimpleNamespace(fs=fs, fs_type="exfat", offset=0, is_contiguous=True)
        return cli.exfat_empty_note(types.SimpleNamespace(volume=volume, disk=disk), {**entry, **more})

    assert said(bytes(size)) == "it is empty: its first entry is the end marker, and the next 4064 bytes are zeros"
    assert "though 3 of the next 4064 bytes are not zero" in said(bytes(32) + b"abc" + bytes(size - 35))
    gone = (b"\x05" + bytes(31)) * 3
    assert said(gone + bytes(size - 96)).startswith("it is not empty: its first 4096 bytes hold 3 entries before the end")
    assert said((b"\x05" + bytes(31)) * 128).startswith("it is not empty: its first 4096 bytes hold 128 entries, none")
    assert "past the end of the image" in said(bytes(100))
    unread = said(bytes(size), unread=lambda offset, length: [(at // 512 + 1, 1)])
    assert unread.startswith("whether it is empty is not known") and "acquisition could not read" in unread
    assert said(bytes(size), unread=lambda offset, length: []).startswith("it is empty")
    assert said(bytes(size), deleted=1) is None


def test_the_api_says_an_exfat_folder_is_empty_on_its_first_page_only(tmp_path, server):
    from urllib.parse import unquote

    image = tmp_path / "exfat.img"
    image.write_bytes(gzip.decompress((FIX / "exfat.img.gz").read_bytes()))
    disk = LocalDisk(str(image))
    vol = get_volume(disk, "0")
    index = build_index(vol, disk, tmp_path / "first.sqlite", log=lambda *_: None)
    where = (getattr(vol, "offset", 0) or 0) + json.loads(index.lookup("/a/b/c")["ntfs"])["exfat_dir"]["offset"]
    size = vol.fs.cluster_size
    index.db.close()
    disk.close()
    with open(image, "r+b") as fh:
        fh.seek(where)
        fh.write(bytes(size))
    server.json("POST", "/api/disks", {"name": "stick", "url": str(image)}, expect=201)
    job = server.json("POST", vol_url("stick", "0", "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"

    def note(path, offset):
        response, _ = server.request("GET", vol_url("stick", "0", f"ls?path={path}&offset={offset}"))
        assert response.status == 200
        return unquote(response.getheader("X-Cdexp-Note") or "")
    assert note("/a/b/c", 0).startswith("it is empty: its first entry is the end marker")
    assert note("/a/b/c", 5) == "" and note("/a", 0) == ""
    assert note("/a", 50) == ""                                            # past its end: not a folder that lists nothing
