"""A deleted file whose clusters read as only zeros (cdexp/onlyzeros.py):
said wherever its bytes are hashed or copied, and matched with no hash set. The volumes are the other tests' own (ntfs-3g,
Windows, mkfs.exfat with the Linux driver, a real UDF disc, Linux's XFS), with the deleted file's clusters zeroed here."""

import csv
import hashlib
import json
import lzma
import struct

import pytest
from dissect.ntfs import NTFS

import fixturecopy
from cdexp import cli, files, onlyzeros
from test_allocation import FILE, FIX, _resident, _set_bitmap, image, patch_record  # noqa: F401 (image: a fixture)
from test_fatdeleted import windows  # noqa: F401 (a fixture)
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

SAID = ("only zeros: its blocks were discarded (TRIM), never written, zero-filled when used again, or the file held "
        "zeros")


def _delete(raw):
    struct.pack_into("<H", raw, 0x16, struct.unpack_from("<H", raw, 0x16)[0] & ~1)


def _zero(path, spans):
    with open(path, "r+b") as f:
        for at, length in spans:
            f.seek(at)
            f.write(bytes(length))


@pytest.fixture
def ntfs(image):  # noqa: F811
    """delete(zeroed): FILE (5,000 bytes, two clusters) deleted, its clusters freed, the first `zeroed` of them zeros."""
    def delete(zeroed):
        with open(image, "rb") as fh:
            fs = NTFS(fh)
            clusters = [c for lcn, n in fs.mft.get(FILE).dataruns("") if lcn is not None for c in range(lcn, lcn + n)]
        assert len(clusters) == 2
        patch_record(image, FILE, _delete)
        _set_bitmap(image, clusters, False)
        _zero(image, [(c * 4096, 4096) for c in clusters[:zeroed]])
        return image
    return delete


def _known(tmp_path, data: bytes):
    path = tmp_path / "known.txt"
    path.write_text(hashlib.sha256(data).hexdigest() + "\n", encoding="utf-8")
    return str(path)


def _hashset(capsys, image, *options):  # noqa: F811
    capsys.readouterr()
    cli.main(["hashset", str(image), *options, "--deleted", "--format", "json"])
    out, err = capsys.readouterr()
    return [json.loads(line) for line in out.splitlines() if line.startswith("{")], err


@pytest.mark.parametrize("kind, show, listed", [
    ("--known-bad", "matches", True), ("--known-bad", "known-bad", True), ("--known-good", "matches", True),
    ("--known-good", "known-bad", False), ("--known-good", "not-known-good", True)])
def test_a_zeroed_files_hash_matches_no_set_and_is_not_called_its_own(ntfs, tmp_path, capsys, kind, show, listed):
    """Its clusters were free, so its hash, that of 5,000 zeros, was "most likely the file's", and a set that held it
    called the file known."""
    rows, err = _hashset(capsys, ntfs(2), kind, _known(tmp_path, bytes(5000)), "--show", show)
    rows = [r for r in rows if r["deleted"] and r["size"] == 5000]
    assert len(rows) == listed and "1 deleted file(s) read as only zeros" in err
    for row in rows:
        assert row["sha256"] == hashlib.sha256(bytes(5000)).hexdigest()
        assert row["verdict"] is None and row["sets"] is None and (row["clusters"], row["clusters_in_use"]) == (2, 0)
        assert row["note"] == (f"deleted: its clusters are free now; {SAID}, so this is the hash of zeros, which may not be "
                               f"the file's: not matched with a set (the hash of these zeros is in known)")


def test_a_file_zeros_in_part_keeps_its_verdict_and_the_count_is_given(ntfs, tmp_path, capsys):
    path = ntfs(1)
    with open(path, "rb") as fh:
        data = NTFS(fh).mft.get(FILE).open().read()
    assert data[:4096] == bytes(4096) and any(data[4096:])
    rows, _ = _hashset(capsys, path, "--known-bad", _known(tmp_path, data))
    row, = (r for r in rows if r["deleted"])
    assert row["verdict"] == "known-bad" and row["note"] == (
        "deleted: its clusters are free now, so this is most likely the file's hash; 1 of its 2 clusters hold only zeros")


@pytest.mark.parametrize("used, said", [
    (2, "deleted: 2 of its 2 cluster(s) are in use again, so this is most likely not the file's hash; "
        "only zeros: what its clusters hold now, allocated again"),
    (1, f"deleted: 1 of its 2 cluster(s) are in use again, so this is most likely not the file's hash; {SAID}")])
def test_clusters_in_use_again_are_said_to_be(ntfs, tmp_path, capsys, used, said):
    """Where the bitmap has all of them in use, that is said, and no cause is offered. No set is matched either way."""
    path = ntfs(2)
    with open(path, "rb") as fh:
        clusters = [c for lcn, n in NTFS(fh).mft.get(FILE).dataruns("") for c in range(lcn, lcn + n)]
    _set_bitmap(path, clusters[:used], True)
    row, = (r for r in _hashset(capsys, path, "--known-bad", _known(tmp_path, bytes(5000)))[0] if r["deleted"])
    assert row["note"].startswith(said + ", so this is the hash of zeros") and row["verdict"] is None
    cli.main(["cat", str(path), f"@{FILE}"])
    assert said.split("; ", 1)[1] in capsys.readouterr().err


def test_zeros_past_the_valid_data_length_are_not_counted(ntfs, tmp_path, capsys):
    """They were never written, as the record says."""
    path = ntfs(0)

    def valid(raw):
        at = struct.unpack_from("<H", raw, 0x14)[0]
        while struct.unpack_from("<I", raw, at)[0] != 0x80:
            at += struct.unpack_from("<I", raw, at + 4)[0]
        struct.pack_into("<Q", raw, at + 0x38, 4096)
    patch_record(path, FILE, valid)
    with open(path, "rb") as fh:
        fs = NTFS(fh)
        fh.seek(next(lcn for lcn, _ in fs.mft.get(FILE).dataruns("")) * 4096)
        data = fh.read(4096) + bytes(904)
    assert any(data)
    rows, _ = _hashset(capsys, path, "--known-bad", _known(tmp_path, b""), "--show", "all")
    row, = (r for r in rows if r["deleted"] and r["size"] == 5000)
    assert row["note"] == "deleted: its clusters are free now, so this is most likely the file's hash"
    assert row["sha256"] == hashlib.sha256(data).hexdigest()


def test_live_empty_and_resident_files_are_left_alone(image, tmp_path, capsys):  # noqa: F811
    """A live file of zeros is what it is; so is a deleted one whose zeros are in its MFT record, or that is empty."""
    with open(image, "rb") as fh:
        fs = NTFS(fh)
        spans = [(lcn * 4096, n * 4096) for lcn, n in fs.mft.get(FILE).dataruns("") if lcn is not None]
        held = next(n for n in range(64, 72) if _resident(fs, n) and fs.mft.get(n).size() > 4)
        size = fs.mft.get(held).size()
    _zero(image, spans)
    rows, err = _hashset(capsys, image, "--known-bad", _known(tmp_path, bytes(5000)))
    assert [r["verdict"] for r in rows if r["size"] == 5000] == ["known-bad"] and "only zeros" not in err

    def zeroed(raw):
        at = struct.unpack_from("<H", raw, 0x14)[0]
        while struct.unpack_from("<I", raw, at)[0] != 0x80:
            at += struct.unpack_from("<I", raw, at + 4)[0]
        length, start = struct.unpack_from("<IH", raw, at + 16)
        raw[at + start:at + start + length] = bytes(length)
        _delete(raw)
    patch_record(image, held, zeroed)
    rows, err = _hashset(capsys, image, "--known-bad", _known(tmp_path, bytes(size)))
    assert any(r["deleted"] and r["verdict"] == "known-bad" and r["note"] ==
               "deleted: its contents are in no cluster, so not a later file's" for r in rows) and "only zeros" not in err


def _indexed(server, path):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "x", "url": str(path)}, expect=201)
    job = json.loads(server.request("POST", vol_url("x", "0", "index"), {})[1])["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"       # None: the CLI indexed it already


def _manifest(folder):
    with open(folder / "cdexp-manifest.csv", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def test_the_copy_the_manifest_cat_and_the_download_say_it(ntfs, tmp_path, server, capsysbinary):  # noqa: F811
    path = ntfs(2)
    cli.main(["cp", str(path), f"@{FILE}", "--deleted", "-o", str(tmp_path / "cp")])
    row, = _manifest(tmp_path / "cp")
    assert row["notes"].endswith(f"deleted: {SAID}") and row["sha256"] == hashlib.sha256(bytes(5000)).hexdigest()
    assert (tmp_path / "cp").joinpath(row["output"]).read_bytes() == bytes(5000)
    capsysbinary.readouterr()
    cli.main(["cat", str(path), f"@{FILE}"])
    out, err = capsysbinary.readouterr()
    assert out == bytes(5000) and SAID in err.decode()
    cli.main(["cat", str(path), f"@{FILE}", "--length", "100"])        # a part of it says nothing of the file
    assert SAID not in capsysbinary.readouterr().err.decode()

    _indexed(server, path)
    response, raw = server.request("GET", vol_url("x", "0", "download", path=f"@{FILE}"))
    assert raw == bytes(5000) and response.getheader("X-Cdexp-Recovery") == "2 0"
    assert response.getheader("X-Cdexp-Only-Zeros") == "whole"
    found = server.json("GET", vol_url("x", "0", "entry", path=f"@{FILE}"))["path"]
    done = server.json("POST", vol_url("x", "0", "export"),
                       {"paths": [{"path": found, "ref": FILE}], "output": str(tmp_path / "gui")}, expect=202)["job"]
    assert server.wait_job(done["id"])["status"] == "done"
    row, = _manifest(tmp_path / "gui")
    assert f"deleted: {SAID}" in row["notes"]


def test_a_download_larger_than_its_first_piece_says_how_far_it_was_looked_at(ntfs, server, monkeypatch):  # noqa: F811
    path = ntfs(2)
    monkeypatch.setattr(files, "READ", 4096)
    _indexed(server, path)
    response, raw = server.request("GET", vol_url("x", "0", "download", path=f"@{FILE}"))
    assert raw == bytes(5000) and response.getheader("X-Cdexp-Only-Zeros") == "first 4096"


@pytest.mark.parametrize("zeroed, said", [(0, None), (2, "2 of its 3 clusters hold only zeros"), (3, SAID)])
def test_a_deleted_exfat_file(env, tmp_path, capsys, zeroed, said):  # noqa: F811
    path = tmp_path / "exfat.img"
    fixturecopy.unpack(FIX / "exfat.img.gz", path)
    session = cli.Session(cli.argparse.Namespace(disk=str(path), volume="0", rebuild=True))
    row = session.index.db.execute("SELECT * FROM entries WHERE path = '/trash/deleted.bin'").fetchone()
    _, runs, unit = files.open_entry(session.volume, row)
    start = runs[0][0] * unit
    session.close()
    _zero(path, [(start, zeroed * 4096)])
    rows, _ = _hashset(capsys, path, "--known-bad", _known(tmp_path, b""), "--show", "all")
    note, = (r["note"] for r in rows if r["path"] == "/trash/deleted.bin")
    assert (said in note) if said else "zeros" not in note
    assert ("most likely the file's hash" in note) is (zeroed < 3)


def test_a_deleted_fat_file_and_an_orphans(env, windows, tmp_path, capsys):  # noqa: F811
    data = (windows / "windel-FAT.vhd").read_bytes()
    text = b"deleted contents " * 1000
    path = tmp_path / "fat.vhd"
    path.write_bytes(data.replace(text, bytes(len(text))))
    rows, _ = _hashset(capsys, path, "--known-bad", _known(tmp_path, bytes(len(text))))
    row, = (r for r in rows if r["size"] == len(text))
    assert row["path"] == "/A long deleted name.txt" and row["verdict"] is None and SAID in row["note"]

    def orphans(image):
        capsys.readouterr()
        cli.main(["fat-orphans", str(image), "--format", "json"])
        return [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    orphan = windows / "winorph.vhd"
    before = [r for r in orphans(orphan) if r["sha256"] and r["size"]]
    assert before and all("zeros" not in r["contents"] for r in before)
    volume = cli.Session(cli.argparse.Namespace(disk=str(orphan), volume="0", rebuild=False)).volume.offset
    path.write_bytes(orphan.read_bytes())
    at, length = map(int, before[0]["data_runs"].split("+"))
    _zero(path, [(volume + at, length)])
    after = next(r for r in orphans(path) if r["entry_offset"] == before[0]["entry_offset"])
    assert after["contents"] == f"{before[0]['contents']}; {SAID}"
    assert after["sha256"] == hashlib.sha256(bytes(length)).hexdigest()


def test_an_earlier_udf_versions_file(env, tmp_path, capsys):  # noqa: F811
    disc = tmp_path / "rm3.img"
    fixturecopy.unpack(FIX / "udf-history-rm3.img.gz", disc)

    def diary():
        capsys.readouterr()
        cli.main(["udf-history", str(disc), "--format", "json"])
        return next(r for r in map(json.loads, capsys.readouterr().out.splitlines()) if r["path"] == "/tr/diary_#1d.txt")
    before = diary()
    assert "zeros" not in before["contents"]
    _zero(disc, [tuple(map(int, run.split("+"))) for run in before["data_runs"].split("; ")])
    after = diary()
    assert after["contents"] == f"{before['contents']}; {SAID}"
    assert after["sha256"] == hashlib.sha256(bytes(before["size"])).hexdigest()


def test_xfs_deleted_and_xfs_log(env, tmp_path, capsys):  # noqa: F811
    def rows(image, kind):
        capsys.readouterr()
        cli.main([kind, str(image), "--format", "json"])
        return [json.loads(line) for line in capsys.readouterr().out.splitlines()]

    for name, kind, path, said, digest in (("xfs-deleted", "xfs-deleted", "/big.txt", "note", "blocks_sha256"),
                                           ("xfs-log-clean", "xfs-log", "/block/gone.txt", "blocks_state", "sha256")):
        known = json.loads((FIX / f"{name.removesuffix('-clean')}.json").read_text(encoding="utf-8"))[path]
        known = known[0] if isinstance(known, list) else known
        image = tmp_path / f"{name}.img"
        with lzma.open(FIX / f"{name}.img.xz") as src, open(image, "wb") as dst:
            fixturecopy.copyfileobj(src, dst)

        def hashed(image=image, kind=kind, inode=known["inode"], digest=digest):
            return next(r for r in rows(image, kind) if r.get("inode") == inode and r.get(digest))
        assert SAID not in (hashed()[said] or "")
        _zero(image, [(block * 4096, count * 4096) for _, block, count in known["extents"]])
        row = hashed()
        assert row[said].endswith(SAID), kind
        assert row[digest] == hashlib.sha256(bytes(row["size_up_to"] if kind == "xfs-deleted" else row["size"])).hexdigest()


def test_the_bytes_are_looked_at_as_they_go_by():
    """In pieces that fit no cluster, and only up to the valid data length: what is past it is zeros by itself."""
    data = bytes(4096) + b"x" + bytes(4095) + bytes(4096) + bytes(100)
    for step in (1, 7, 4096, 5000, len(data)):
        seen = onlyzeros.Zeros(4096)
        assert b"".join(onlyzeros.passing((data[i:i + step] for i in range(0, len(data), step)), seen)) == data
        assert not seen.only and seen.said(4) == "3 of its 4 clusters hold only zeros"
        assert seen.said(3) == seen.said(None) == ""             # compressed or sparse: the bytes are not the clusters'
    for limit, only in ((0, False), (10, True), (5000, False)):
        seen = onlyzeros.Zeros(4096, limit)
        for i in range(0, len(data), 1000):
            seen.take(data[i:i + 1000])
        assert seen.only is only and seen.total == len(data) and (seen.said(4) == SAID) is only
        assert only or seen.said(4) == ""
    assert not onlyzeros.Zeros().only
