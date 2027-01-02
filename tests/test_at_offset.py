"""APFS containers and ZFS pools the partition table does not list, opened where they are (at:OFFSET): their volumes are
listed, labelled and unlocked as those of a listed partition are. The images are the fixtures macOS and OpenZFS made
(make-apfs-encrypted.sh, zfs/make-pools.sh), their containers written at unlisted offsets of a larger sparse file."""

import base64
import hashlib
import io
import json
import lzma
import re
import struct
import sys
import tarfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
pytest.importorskip("dissect.apfs")

import fixturecopy  # noqa: E402
from cdexp import cli, disk as diskmod  # noqa: E402
from cdexp.disk import get_volume, volumes, volumes_at  # noqa: E402
from test_gui import env, server, vol_url  # noqa: E402,F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"
APFS_ENC = json.loads((FIXTURES / "apfs-encrypted.json").read_text(encoding="utf-8"))
ZFS_PASSPHRASE = "cdexp-zfs-test"
MIB = 1 << 20


def _write_at(path, pieces) -> None:
    """A file of `pieces` [(offset, file object read from its start)], in order, zeros left as holes."""
    with open(path, "wb") as out:
        for at, source in pieces:
            out.truncate(at)
            out.seek(at)
            source.seek(0)
            fixturecopy.copyfileobj(source, out)


def _untar(name: str, folder) -> None:
    with lzma.open(FIXTURES / name) as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(folder, filter="data")


def _tank2_hashes() -> dict:
    lines = (line.split(None, 1) for line in (FIXTURES / "zfs" / "tank2.sha256").read_text(encoding="utf-8").splitlines())
    return {path[len("./enc"):]: digest for digest, path in lines if path.startswith("./enc/")}


class Places:
    """One disk with no partition table: a ZFS pool, the same pool again, and an APFS container after them."""

    def __init__(self, folder):
        self.path = folder / "places.img"
        _untar("apfs-encrypted.tar.xz", folder)
        tank = fixturecopy.unpack(FIXTURES / "zfs" / "tank2.img.xz", folder / "tank2.img")
        mac, pool = cli.open_any(str(folder / "apfs-encrypted.sparseimage")), cli.open_any(str(tank))
        try:
            container = next(v for v in volumes(mac, detect=False) if v.holds)
            part = next(v for v in volumes(pool, detect=False) if v.holds)
            self.zfs = MIB
            self.zfs2 = self.zfs + part.size + MIB
            self.apfs = self.zfs2 + part.size + MIB
            self.zfs_size, self.apfs_size = part.size, container.size
            _write_at(self.path, [(0, io.BytesIO(bytes(range(256)) * 256)), (self.zfs, part.fh), (self.zfs2, part.fh),
                                  (self.apfs, container.fh)])
        finally:
            mac.close()
            pool.close()


@pytest.fixture(scope="module")
def places(tmp_path_factory):
    folder = tmp_path_factory.mktemp("places")
    yield Places(folder)
    for file in folder.iterdir():
        file.unlink()


def _stdin(monkeypatch, text):
    monkeypatch.setattr("sys.stdin", io.StringIO(text))


def _cat(capsysbinary, label, path) -> str:
    capsysbinary.readouterr()
    cli.main(["cat", "d", "-v", label, path])
    return hashlib.sha256(capsysbinary.readouterr().out).hexdigest()


def test_the_volumes_at_an_offset_are_those_of_a_listed_partition(places):
    """The same volumes, in the same order, with the labels a partition's have after its own (0:apfs1 of the bare
    container is at:OFFSET:apfs1), with or without a size; and the disk's own list does not change."""
    disk = cli.open_any(str(places.path))
    try:
        assert [v.label for v in volumes(disk, detect=False)] == ["0"]
        for at, size in ((places.zfs, places.zfs_size), (places.apfs, places.apfs_size)):
            listed = volumes(diskmod.SubFile(disk, at, size))
            assert len(listed) > 2
            for place in (f"at:{at}", f"at:{at}:{size}"):
                found = volumes_at(disk, place, detect=True)
                assert [v.label for v in found] == [place + v.label[1:] for v in listed]
                assert [(v.tree, v.fs_type) for v in found] == [(v.tree, v.fs_type) for v in listed]
                assert [v.description for v in found[1:]] == [v.description for v in listed[1:]]
                assert found[0].holds == [v.label for v in found[1:]]
    finally:
        disk.close()


def test_the_place_a_label_names():
    for label, place in (("at:5", "at:5"), ("at:5:7", "at:5:7"), ("at:5:zfs68", "at:5"), ("at:5:7:apfs1", "at:5:7"),
                         ("at:5:apfs0+apfs1", "at:5"), ("at:5:apfs1@snap2", "at:5"), ("at:5:zfs68@txg22", "at:5"),
                         ("at:5@vss1", "at:5"), ("at:05", None), ("at:5:07", None), ("at:5:ldm1", None),
                         ("0:apfs1", None), ("at:5:zfs", None), ("at:5:apfs1:apfs1", None), ("0", None)):
        assert diskmod.at_place(label) == place, label


def test_the_cli_unlocks_each_volume_at_an_offset_alone(places, env, monkeypatch, capsysbinary):  # noqa: F811
    """The options and messages of a listed volume; and a key opens the volume it was given for, not the same pool's
    copy at another offset."""
    cli.main(["add", "d", str(places.path)])
    enc, copy = f"at:{places.zfs}:zfs68", f"at:{places.zfs2}:zfs68"
    sealed, plain = f"at:{places.apfs}:apfs1", f"at:{places.apfs}:apfs0"
    for label, kind in ((enc, "zfs"), (copy, "zfs"), (sealed, "apfs")):
        with pytest.raises(SystemExit, match=f"volume {label} is {kind}-encrypted; unlock it first with "
                                             f"`cdexp unlock d -v {label} ...`"):
            cli.main(["ls", "d", "-v", label, "/"])
    for label, message in ((enc, "the passphrase does not open this ZFS dataset"),
                           (sealed, "the password does not unlock this APFS volume")):
        _stdin(monkeypatch, "wrong\n")
        with pytest.raises(SystemExit, match=message):
            cli.main(["unlock", "d", "-v", label, "--password-stdin"])
    with pytest.raises(SystemExit, match="is a ZFS dataset without native encryption"):
        cli.main(["unlock", "d", "-v", f"at:{places.zfs}:zfs54", "--passphrase", "x"])
    with pytest.raises(SystemExit, match="is an APFS volume that is not encrypted"):
        cli.main(["unlock", "d", "-v", plain, "--passphrase", "x"])
    # the container itself is not encrypted: the volumes to name instead
    with pytest.raises(SystemExit, match=f"not BitLocker or LUKS encrypted; it holds .*: {plain}, {sealed}"):
        cli.main(["unlock", "d", "-v", f"at:{places.apfs}", "--passphrase", "x"])
    with pytest.raises(SystemExit, match=f"has no recognized filesystem; it holds .*{sealed}"):
        cli.main(["ls", "d", "-v", f"at:{places.apfs}", "/"])
    missing = f"at:{places.apfs}:apfs7"
    for command in (["ls", "d", "-v", missing, "/"], ["unlock", "d", "-v", missing, "--passphrase", "x"]):
        with pytest.raises(SystemExit, match=f"no volume '{missing}': at:{places.apfs} is .*APFS container"):
            cli.main(command)

    _stdin(monkeypatch, f"wrong\n{ZFS_PASSPHRASE}\n")
    cli.main(["unlock", "d", "-v", enc, "--password-stdin"])
    hashes = _tank2_hashes()
    assert hashes and {path: _cat(capsysbinary, enc, path) for path in hashes} == hashes
    for other in (copy, f"at:{places.zfs}:{places.zfs_size}:zfs68", sealed):       # not opened by it
        with pytest.raises(SystemExit, match="unlock it first with"):
            cli.main(["ls", "d", "-v", other, "/"])
    _stdin(monkeypatch, f"{APFS_ENC['password']}\n")
    cli.main(["unlock", "d", "-v", sealed, "--password-stdin"])
    for path, digest in APFS_ENC["files"].items():
        assert _cat(capsysbinary, sealed, path) == digest == _cat(capsysbinary, plain, path)
    cli.main(["volinfo", "d", "-v", sealed])
    assert b"ENC" in capsysbinary.readouterr().out
    assert cli.load_keys("d").keys() == {enc, sealed}


def test_info_lists_a_place_with_its_volumes(places, env, capsys):  # noqa: F811
    cli.main(["add", "d", str(places.path)])
    capsys.readouterr()
    cli.main(["info", "d"])
    assert "[at:" not in capsys.readouterr().out
    cli.main(["unlock", "d", "-v", f"at:{places.zfs}:zfs68", "--passphrase", ZFS_PASSPHRASE])
    capsys.readouterr()
    cli.main(["info", "d", "-v", f"at:{places.zfs}", "-v", f"at:{places.zfs2}", "-v", f"at:{places.apfs}"])
    lines = {line.split("]")[0].strip(" ["): line for line in capsys.readouterr().out.splitlines() if "[at:" in line}
    assert "ZFS pool 'tank2'" in lines[f"at:{places.zfs}"] and "(APFS container)" in lines[f"at:{places.apfs}"]
    assert "zfs (key saved)" in lines[f"at:{places.zfs}:zfs68"] and "zfs (locked)" in lines[f"at:{places.zfs2}:zfs68"]
    assert "apfs (locked)" in lines[f"at:{places.apfs}:apfs1"] and APFS_ENC["hint"] in lines[f"at:{places.apfs}:apfs1"]
    with pytest.raises(SystemExit, match="does not fit"):
        cli.main(["info", "d", "-v", "at:999999999999999"])
    with pytest.raises(SystemExit):
        cli.main(["info", "d", "-v", "0"])
    assert "adds a place it does not list" in " ".join(capsys.readouterr().err.split())
    cli.main(["volinfo", "d", "-v", f"at:{places.apfs}"])
    out = capsys.readouterr().out
    assert "APFS container" in out and f"at:{places.apfs}:apfs0, at:{places.apfs}:apfs1" in out


def test_the_gui_unlocks_volumes_at_an_offset(places, env, server):  # noqa: F811
    """The API as for a listed volume: 423 while locked, 422 for a wrong password, `passphrase` taken as `password`,
    then the index and an analysis; the same pool's copy at another offset stays locked."""
    server.json("POST", "/api/disks", {"name": "d", "url": str(places.path)}, expect=201)
    rows = {v["label"]: v for at in (places.zfs, places.apfs)
            for v in server.json("GET", vol_url("d", f"at:{at}", "metadata"))["volumes"]}
    enc, copy, sealed = f"at:{places.zfs}:zfs68", f"at:{places.zfs2}:zfs68", f"at:{places.apfs}:apfs1"
    assert (rows[enc]["encryption"], rows[enc]["locked"], rows[enc]["indexed"]) == ("zfs", True, False)
    assert (rows[sealed]["encryption"], rows[sealed]["locked"]) == ("apfs", True)
    for label, secret, encryption in ((enc, ZFS_PASSPHRASE, "zfs"), (sealed, APFS_ENC["password"], "apfs")):
        assert server.json("GET", vol_url("d", label, "ls", path="/"), expect=423)["code"] == "locked"
        assert server.json("GET", f"/api/disks/d/bytes?volume={label}&offset=0&length=4", expect=423)["code"] == "locked"
        wrong = server.json("POST", vol_url("d", label, "unlock"), {"passphrase": "wrong-guess"}, expect=422)
        assert wrong["code"] == "bad_key"
        done = server.json("POST", vol_url("d", label, "unlock"), {"passphrase": secret})
        assert (done["encryption"], done["fs_type"]) == (encryption, encryption)
        job = server.json("POST", vol_url("d", label, "index"), {}, expect=202)["job"]
        assert server.wait_job(job["id"])["status"] == "done"
        assert "hello.txt" in {e["name"] for e in server.json("GET", vol_url("d", label, "ls", path="/"))}
        job = server.json("POST", vol_url("d", label, "analysis/grep"), {"text": ["zzz"]}, expect=202)["job"]
        assert server.wait_job(job["id"])["status"] == "done"
    assert server.json("GET", vol_url("d", copy, "ls", path="/"), expect=423)["code"] == "locked"
    after = {v["label"]: v for v in server.json("GET", vol_url("d", f"at:{places.zfs}", "metadata"))["volumes"]}
    assert not after[enc]["locked"] and after[enc]["indexed"] and after[enc]["key_saved"]
    refused = server.json("POST", vol_url("d", f"at:{places.apfs}", "unlock"), {"passphrase": "x"}, expect=409)
    assert sealed in refused["error"]
    server.json("POST", vol_url("d", f"at:{places.apfs}:apfs0", "unlock"), {"password": "x"}, expect=409)
    missing = server.json("GET", vol_url("d", f"at:{places.apfs}:apfs7", "ls", path="/"), expect=404)
    assert "APFS container" in missing["error"]
    job = server.json("POST", vol_url("d", f"at:{places.apfs}", "index"), {}, expect=202)["job"]
    assert sealed in server.wait_job(job["id"])["message"]
    bodies = b"".join(server.bodies)
    assert ZFS_PASSPHRASE.encode() not in bodies and APFS_ENC["password"].encode() not in bodies


def test_a_raw_key_file_opens_a_dataset_at_an_offset(tmp_path, env, server):  # noqa: F811
    """keyformat=raw (tank9): --keyfile, and keyfile_base64 in the API, which picks the way by the dataset's row."""
    path = tmp_path / "pool9.img"
    tank = cli.open_any(str(fixturecopy.unpack(FIXTURES / "zfs" / "tank9-sdb.img.xz", tmp_path / "tank9.img")))
    _write_at(path, [(MIB, next(v for v in volumes(tank, detect=False) if v.holds).fh)])
    tank.close()
    disk = cli.open_any(str(path))
    label = next(v.label for v in volumes_at(disk, f"at:{MIB}") if "tank9/raw'" in v.description)
    disk.close()
    key = FIXTURES / "zfs" / "tank9-raw.key"
    server.json("POST", "/api/disks", {"name": "d", "url": str(path)}, expect=201)
    body = {"keyfile_base64": base64.b64encode(key.read_bytes()).decode(), "save": False}
    assert server.json("POST", vol_url("d", label, "unlock"), body)["encryption"] == "zfs"
    with pytest.raises(SystemExit, match="unlock it first"):    # held by the server alone
        cli.main(["ls", "d", "-v", label, "/"])
    cli.main(["unlock", "d", "-v", label, "--keyfile", str(key)])
    cli.main(["ls", "d", "-v", label, "/"])


def test_snapshots_and_earlier_states_at_an_offset(tmp_path, env, server):  # noqa: F811
    _untar("apfs-snapshots.tar.xz", tmp_path)
    mac = cli.open_any(str(tmp_path / "apfs-snapshots.dmg"))
    tank = cli.open_any(str(fixturecopy.unpack(FIXTURES / "zfs" / "tank1.img.xz", tmp_path / "tank1.img")))
    container, part = (next(v for v in volumes(d, detect=False) if v.holds) for d in (mac, tank))
    path, zfs_at = tmp_path / "mixed.img", MIB + container.size
    _write_at(path, [(MIB, container.fh), (zfs_at, part.fh)])
    disk = cli.open_any(str(path))
    snap, then = f"at:{MIB}:apfs0@snap1", f"at:{zfs_at}:zfs274@txg22"
    assert {e.path for e in get_volume(disk, snap).fs.entries()} == \
        {e.path for e in get_volume(mac, "0:apfs0@snap1").fs.entries()}
    assert "random.bin" in {e.path[1:] for e in get_volume(disk, then).fs.entries()}
    for d in (disk, mac, tank):
        d.close()
    server.json("POST", "/api/disks", {"name": "d", "url": str(path)}, expect=201)
    assert snap in {v["label"] for v in server.json("GET", vol_url("d", f"at:{MIB}", "metadata"))["volumes"]}
    server.json("POST", "/api/disks", {"name": "pool", "url": str(tmp_path / "tank1.img")}, expect=201)
    for name, label in (("d", snap), ("d", then), ("pool", "0:zfs274@txg22")):     # (the last: 404 in the API before)
        job = server.json("POST", vol_url(name, label, "index"), {}, expect=202)["job"]
        assert server.wait_job(job["id"])["status"] == "done", label
    server.json("GET", vol_url("pool", "0:zfs9999@txg22", "metadata"), expect=404)


def test_a_merged_mac_volume_is_unlocked_by_its_data_volumes_password(places, env, server, monkeypatch, capsys):  # noqa: F811
    """No fixture has an encrypted pair of system and Data volumes: the pairing alone is stood in for."""
    from cdexp import apple

    monkeypatch.setattr(apple, "apfs_groups", lambda fh: [(0, 1)])
    server.json("POST", "/api/disks", {"name": "d", "url": str(places.path)}, expect=201)
    merged, data = f"at:{places.apfs}:apfs0+apfs1", f"at:{places.apfs}:apfs1"
    with pytest.raises(SystemExit, match=f"unlock it first with `cdexp unlock d -v {data} "):     # whose key it is
        cli.main(["ls", "d", "-v", merged, "/"])
    assert server.json("GET", vol_url("d", merged, "metadata"), expect=423)["code"] == "locked"
    body = {"password": APFS_ENC["password"], "save": False}
    assert server.json("POST", vol_url("d", merged, "unlock"), body)["unlocked"]
    assert server.json("GET", vol_url("d", merged, "metadata"))["fs_type"] == "apfs"
    cli.main(["unlock", "d", "-v", merged, "--passphrase", APFS_ENC["password"]])
    assert cli.load_keys("d").keys() == {data}
    capsys.readouterr()
    cli.main(["ls", "d", "-v", merged, "/"])
    assert "hello.txt" in capsys.readouterr().out


def _damaged(places, tmp_path, at, change):
    """The first 8 MiB of what is at `at`, after 1 MiB of other bytes, with `change` made to them."""
    with open(places.path, "rb") as src:
        src.seek(at)
        data = bytearray(src.read(8 * MIB))
    change(data)
    path = tmp_path / "damaged.img"
    path.write_bytes(bytes(range(256)) * (MIB // 256) + data)
    return path


def _refused(path, label, server, match):  # noqa: F811
    """Said in the same words by opening and unlocking the place or a volume of it, by its listing and by the API."""
    cli.main(["add", "bad", str(path)])
    place = f"at:{MIB}"
    for command in (["ls", "bad", "-v", label, "/"], ["ls", "bad", "-v", place, "/"],
                    ["unlock", "bad", "-v", label, "--passphrase", "x"],
                    ["unlock", "bad", "-v", place, "--passphrase", "x"]):
        with pytest.raises(SystemExit, match=match):
            cli.main(command)
    cli.main(["info", "bad", "-v", place])
    rows = server.json("GET", vol_url("bad", place, "metadata"))["volumes"]
    assert [r["label"] for r in rows] == [place] and re.search(match, rows[0]["description"])
    for method, action, body in (("GET", "metadata", None), ("POST", "unlock", {"passphrase": "x"})):
        refused = server.json(method, vol_url("bad", label, action), body, expect=404)
        assert re.search(match, refused["error"]), refused


def test_a_damaged_apfs_container_is_said(places, tmp_path, env, server, capsys):  # noqa: F811
    def bend(data):
        data[40] ^= 1                                       # nx_block_count: the superblock's checksum fails
    _refused(_damaged(places, tmp_path, places.apfs, bend), f"at:{MIB}:apfs1", server,
             "APFS container, its volumes not listed: .*checksum")
    assert "its volumes not listed" in capsys.readouterr().out


def test_a_damaged_zfs_pool_is_said(places, tmp_path, env, server, capsys):  # noqa: F811
    def bend(data):
        for label in (0, 256 << 10):
            data[label + (16 << 10) + 100] ^= 1             # both front labels' configurations: their checksums fail
    _refused(_damaged(places, tmp_path, places.zfs, bend), f"at:{MIB}:zfs68", server, "ZFS pool, not readable yet")
    assert "not readable yet" in capsys.readouterr().out


def test_a_container_longer_than_its_place_is_said(places, env, capsys):  # noqa: F811
    """A size that cuts the container short (at:OFFSET:SIZE, or the disk's end) is said."""
    cli.main(["add", "d", str(places.path)])
    capsys.readouterr()
    cli.main(["info", "d", "-v", f"at:{places.apfs}:{8 * MIB}", "-v", f"at:{places.apfs}:{places.apfs_size}"])
    short, whole = (line for line in capsys.readouterr().out.splitlines() if "APFS container" in line)
    with open(places.path, "rb") as src:
        src.seek(places.apfs + 36)
        block_size, blocks = struct.unpack("<IQ", src.read(12))
    assert f"{block_size * blocks} bytes by its own superblock but only {8 * MIB} here" in short
    assert "by its own superblock" not in whole
