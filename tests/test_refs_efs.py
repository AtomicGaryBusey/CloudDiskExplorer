"""EFS on ReFS, and a ReFS volume whose newest changes are only in its metadata log (Windows Server 2025).

tests/fixtures/refs-efs.vhd.xz and refs-devdrive.vhdx.xz come from tests/azure/seed-refs-compress.ps1;
tests/fixtures/refs-2025-efs.json says how (two incompressible files' clusters were zeroed afterwards) and holds
Windows' file hashes, the EFS files' plaintext hashes, and the hashes of the EFS exports, whose bytes were found
in Windows' own raw EFS backup (OpenEncryptedFileRaw) of the same files.
"""

import argparse
import csv
import hashlib
import json
import lzma
import struct

import pytest

from cdexp import cli
from cdexp.disk import volumes

from test_floppy import FIXTURES
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)
import fixturecopy

MANIFEST = json.loads((FIXTURES / "refs-2025-efs.json").read_text(encoding="utf-8"))


def _unpack(name: str, out):
    with lzma.open(FIXTURES / name) as src, open(out, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return out


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    d = tmp_path_factory.mktemp("refs-efs")
    yield {"efs": _unpack("refs-efs.vhd.xz", d / "refs-efs.vhd"),
           "devdrive": _unpack("refs-devdrive.vhdx.xz", d / "devdrive.vhdx")}
    fixturecopy.remove(d, "refs-efs")   # tmp_path_factory's folders stay otherwise


def test_files_match_windows_and_efs_files_are_flagged(images, capsys):
    want = MANIFEST["refs_efs"]
    cli.main(["cp", str(images["efs"]), "-o", str(images["efs"].parent / "all"), "-r", "/"])
    capsys.readouterr()
    out = images["efs"].parent / "all"
    for f in want["files"]:
        if f["path"] in want["zeroed"]:
            continue
        assert hashlib.sha256((out / f["path"].lstrip("/")).read_bytes()).hexdigest() == f["sha256"], f["path"]
    with open(out / "cdexp-manifest.csv", newline="", encoding="utf-8") as fh:
        rows = {r["path"]: r for r in csv.DictReader(fh)}
    assert "EFS-encrypted: contents are ciphertext" in rows["/efs/secret-small.txt"]["notes"]
    assert rows["/efs/secret-small.txt:$EFS:$LOGGED_UTILITY_STREAM"]["size"] == "672"


def test_efs_export_is_what_windows_raw_backup_holds(images, tmp_path, capsys):
    want = MANIFEST["refs_efs"]
    cli.main(["cp", str(images["efs"]), "-o", str(tmp_path), "-r", "/efs"])
    capsys.readouterr()
    got = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (tmp_path / "efs").iterdir()}
    assert got == want["efs_export_sha256"]
    plain = {f["path"].rsplit("/", 1)[1]: f for f in want["efs_plaintext"]}
    for name, f in plain.items():
        data = (tmp_path / "efs" / name).read_bytes()
        assert len(data) == -(-f["size"] // 512) * 512            # whole 512-byte EFS blocks
        assert hashlib.sha256(data).hexdigest() != f["sha256"]    # ciphertext, not the plaintext
        efs = (tmp_path / "efs" / f"{name}[$EFS]").read_bytes()
        assert struct.unpack_from("<II", efs, 0) == (len(efs), 0) and struct.unpack_from("<I", efs, 8)[0] == 2


def test_a_plain_file_has_no_efs_metadata(images):
    from cdexp.disk import get_volume

    disk = cli.open_any(str(images["efs"]))
    label = next(v.label for v in volumes(disk) if v.fs_type == "refs")
    fs = get_volume(disk, label).fs
    assert fs.efs_metadata(fs.lookup("/tiny.txt")) is None
    assert len(fs.efs_metadata(fs.lookup("/efs/secret-small.txt"))) == 672


def test_changes_only_in_the_log_are_reported(images, capsys):
    # The Dev Drive's last checkpoint (log LSN at checkpoint +0x70) predates /dev.txt: the tree is empty, the log
    # has the creates, and mlog says they are not in the checkpoint.
    disk = cli.open_any(str(images["devdrive"]))
    assert disk.describe().startswith("VHDX, dynamic, 50.00 GiB")
    vol = next(v for v in volumes(disk) if v.fs_type == "refs")
    assert vol.fs.store.checkpoint.log_lsn == 0x10000000A
    cli.main(["mlog", str(images["devdrive"])])
    captured = capsys.readouterr()
    rows = list(csv.DictReader(captured.out.splitlines()))
    assert [(r["path"], r["in_checkpoint"]) for r in rows] == [
        ("/System Volume Information", "no"), ("/System Volume Information/WPSettings.dat", "no"), ("/dev.txt", "no")]
    assert "3 of them were logged after the checkpoint" in captured.err
    assert MANIFEST["devdrive"]["files_windows_saw"][0]["path"] == "/dev.txt"
    # The log holds a log-only file's size (ReFS 3.14), not its data: /dev.txt's 22 bytes are in no logged entry
    assert {r["path"]: r["size"] for r in rows}["/dev.txt"] == str(MANIFEST["devdrive"]["files_windows_saw"][0]["size"])


def test_clean_volumes_have_everything_in_the_checkpoint(images):
    from cdexp.refs.mlog import timeline

    disk = cli.open_any(str(images["efs"]))
    vol = next(v for v in volumes(disk) if v.fs_type == "refs")
    events = timeline(vol.fs)
    assert events and all(e.in_checkpoint for e in events)
    # Each logged size is the live file's size (where the file is still there)
    sized = [(e, vol.fs.lookup(e.path)) for e in events if e.size is not None]
    still = [(e, found) for e, found in sized if found is not None and not found.deleted]
    assert still and all(found.size == e.size for e, found in still)


def _indexed(server, name, path):  # noqa: F811
    server.json("POST", "/api/disks", {"name": name, "url": str(path)}, expect=201)
    label = next(v["label"] for v in server.json("GET", f"/api/disks/{name}")["volumes"] if v["fs_type"] == "refs")
    job = server.json("POST", f"/api/disks/{name}/volumes/{label}/index", {}, expect=202)["job"]
    # The 50 GiB Dev Drive's index reads its metadata log: 20 s on the Mac, 81 s on the Windows laptop (2026-11-24);
    # since it reads only the 303 MiB the image stored (sparse.data_ranges), about 5 s on the Mac (2026-11-25)
    assert server.wait_job(job["id"], timeout=300)["status"] == "done"
    return label


def test_gui_mlog_and_efs_entry(images, env, server):  # noqa: F811
    label = _indexed(server, "devdrive", images["devdrive"])
    job = server.json("POST", f"/api/disks/devdrive/volumes/{label}/analysis/mlog", {}, expect=202)["job"]
    job = server.wait_job(job["id"], timeout=300)
    assert job["status"] == "done", job
    rows = server.json("GET", f"/api/jobs/{job['id']}/result?offset=0&limit=10")["rows"]
    assert {r["in_checkpoint"] for r in rows} == {"no"}
    label = _indexed(server, "efs", images["efs"])
    entry = server.json("GET", vol_url("efs", label, "entry", path="/efs/secret-small.txt"))
    assert "encrypted (EFS)" in entry["attributes"]


def test_names_only_in_the_log_are_listed_under_logonly(images, env, capsys):
    """The Dev Drive's three log-only names (created after its checkpoint) are in the index under /$LogOnly at the
    paths the log gives, /dev.txt with its logged size; opening one says the log holds no data."""
    from cdexp import files

    path = str(images["devdrive"])
    cli.main(["ls", "-l", path, "/$LogOnly"])
    out = capsys.readouterr().out
    assert "dev.txt" in out and "System Volume Information" in out
    session = cli.Session(argparse.Namespace(disk=path, volume="auto"))
    row = session.index.lookup("/$LogOnly/dev.txt")
    assert row["size"] == MANIFEST["devdrive"]["files_windows_saw"][0]["size"] and row["kind"] == "file"
    assert session.index.lookup("/$LogOnly/System Volume Information/WPSettings.dat") is not None
    assert session.index.lookup("/dev.txt") is None                        # not in the checkpoint's tree
    with pytest.raises(files.ContentsUnavailable, match="only in ReFS's metadata log"):
        files.open_entry(session.volume, row)
    session.close()


def test_a_real_logonly_folder_keeps_its_name_and_its_files_open(monkeypatch):
    """The commit security review: a volume's own /$LogOnly folder is not taken for the log's names (they go
    beside it), and its files open as any do: only an entry with no file ID is a log-only one."""
    import types as _types

    from cdexp import files, index as index_mod

    rows = [("/", None, "", "dir"), ("/$LogOnly", "/", "$LogOnly", "dir")]
    event = _types.SimpleNamespace(action="create", path="/new.txt", old_path=None, is_dir=False, size=3,
                                   times=None, latest_times=None, in_checkpoint=False)
    monkeypatch.setattr("cdexp.refs.mlog.timeline", lambda fs, paths: [event])
    assert index_mod._refs_log_only(object(), {}, rows, lambda t: None, lambda m: None) == 1
    assert ("/$LogOnly (2)", "/") == rows[2][:2] and rows[3][0] == "/$LogOnly (2)/new.txt"
    volume = _types.SimpleNamespace(fs_type="refs", fs=None)
    with pytest.raises(files.ContentsUnavailable, match="only in ReFS's metadata log"):
        files.open_entry(volume, {"path": "/$LogOnly (2)/new.txt", "ref": None, "kind": "file"})
    with pytest.raises(Exception) as other:                  # a real file under a real /$LogOnly: not refused so
        files.open_entry(volume, {"path": "/$LogOnly/real.txt", "ref": 123, "kind": "file"})
    assert "metadata log" not in str(other.value)


def test_mlog_goes_on_past_a_folder_id_past_64_bits(images, env, capsys):  # noqa: F811
    """A folder whose ID packs past 2^63 (a crafted ReFS object ID) is a float in the index's ref column, and mlog's
    `ref >> 32` on it raised TypeError, ending the whole analysis."""
    path = str(images["devdrive"])
    session = cli.Session(argparse.Namespace(disk=path, volume="auto"))
    session.index._insert([("/crafted", "/", "crafted", "dir", 0, (1 << 80) | 7, 0)])
    session.index.db.commit()
    session.close()
    capsys.readouterr()
    cli.main(["mlog", "--format", "json", path])
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert any(r["path"] == "/dev.txt" for r in rows)


def test_files_deleted_within_the_log_are_listed_once_each(monkeypatch):
    """ReFS: a file the metadata log deletes was only in `mlog`; it is in the index now, under /$LogOnly at the
    logged path, deleted, with its creation's times and size, one row per file (a name deleted and made again is
    two files). Not listed: a name removed while its file keeps another, a file the index has already (here node
    slack's), and none past the bound, which is said."""
    import types as _types

    from cdexp import files, index as index_mod
    from cdexp.refs.mlog import Event

    def ev(lsn, action, path, fid=None, size=None, checkpoint=True):
        return Event(lsn, action, path, None, fid, False, (116444736000000000 + lsn,) * 4, in_checkpoint=checkpoint,
                     size=size)

    events = [ev(1, "create", "/r.bin", (0x700, 1), 9000), ev(2, "delete", "/r.bin"),
              ev(3, "create", "/r.bin", (0x700, 2), 4000, checkpoint=False),      # live, only in the log
              ev(4, "create", "/slack.bin", (0x700, 3), 5), ev(5, "delete", "/slack.bin"),
              ev(6, "create", "/link.bin", (0x700, 4), 6), ev(7, "name removed", "/link.bin"),
              ev(8, "delete", "/older.bin"),                                       # its creation is not in the log
              ev(9, "delete", "/link.bin")]                  # another file of that name, made before the log
    monkeypatch.setattr("cdexp.refs.mlog.timeline", lambda fs, paths: events)
    rows = [("/", None, "", "dir"), ("/slack.bin", "/", "slack.bin", "file", 5, 0x700 << 32 | 3, 1)]
    said = []
    assert index_mod._refs_log_only(object(), {}, rows, lambda t: t, said.append) == 4
    listed = sorted((r[0], r[4], r[6], r[7]) for r in rows[2:] if r[0] != "/$LogOnly")
    assert listed == [("/$LogOnly/link.bin", None, 1, None), ("/$LogOnly/older.bin", None, 1, None),
                      ("/$LogOnly/r.bin", 4000, 0, 116444736000000003),
                      ("/$LogOnly/r.bin", 9000, 1, 116444736000000001)]
    volume = _types.SimpleNamespace(fs_type="refs", fs=None)
    with pytest.raises(files.ContentsUnavailable, match="deleted, and known only from ReFS's metadata log"):
        files.open_entry(volume, {"path": "/$LogOnly/r.bin", "ref": None, "kind": "file", "deleted": 1})
    monkeypatch.setattr(index_mod, "MAX_LOG_DELETED", 1)
    rows = [("/", None, "", "dir")]
    said.clear()
    index_mod._refs_log_only(object(), {}, rows, lambda t: t, said.append)
    assert sum(r[6] == 1 for r in rows if len(r) > 6) == 1 and any("more than 1 files deleted" in m for m in said)


def test_an_entry_the_log_changes_after_the_checkpoint_says_so(monkeypatch):
    """The tree the index lists is the checkpoint's: a file the log deletes, renames or moves after it is still
    listed live there (as nothing is hidden), with a note saying what the log has and where. On the Dev Drive,
    /deleted/victim0.bin was listed live with nothing to say Windows had deleted it. A name the log itself made after
    the checkpoint is under /$LogOnly and has no such note."""
    from cdexp import index as index_mod
    from cdexp.refs.mlog import Event

    def ev(lsn, action, path, old=None):
        return Event(lsn, action, path, old, None, False, None, in_checkpoint=False)

    events = [ev(0x10, "delete", "/gone.txt"), ev(0x11, "rename", "/new name.txt", "/old name.txt"),
              ev(0x12, "move", "/elsewhere/x.txt", "/x.txt"), ev(0x13, "name removed", "/link.txt"),
              ev(0x14, "create", "/made.txt"), ev(0x15, "delete", "/made.txt")]
    monkeypatch.setattr("cdexp.refs.mlog.timeline", lambda fs, paths: events)
    later = []
    index_mod._refs_log_only(object(), {}, [("/", None, "", "dir")], lambda t: t, lambda m: None, None, later)
    assert later == [
        ("/gone.txt", "the metadata log has a delete of it at LSN 0x10, after the last checkpoint: Windows would "
                      "have applied it"),
        ("/link.txt", "the metadata log has this name removed at LSN 0x13, after the last checkpoint: Windows "
                      "would have applied it"),
        ("/old name.txt", "the metadata log has a rename of it to /new name.txt at LSN 0x11, after the last "
                          "checkpoint: Windows would have applied it"),
        ("/x.txt", "the metadata log has a move of it to /elsewhere/x.txt at LSN 0x12, after the last checkpoint: "
                   "Windows would have applied it")]


def test_the_note_of_an_entry_the_log_deletes_is_in_the_index(images, env, capsys, monkeypatch):  # noqa: F811
    """The build writes each such note on the live entry, which `stat` shows (here a file of the EFS volume's tree,
    given a delete after its checkpoint)."""
    from cdexp.refs import mlog

    path = str(images["efs"])
    session = cli.Session(argparse.Namespace(disk=path, volume="auto"))
    live = session.index.db.execute("SELECT path FROM entries WHERE kind = 'file' AND deleted = 0 AND ref IS NOT NULL "
                                    "ORDER BY path LIMIT 1").fetchone()[0]
    session.close()
    real = mlog.timeline
    monkeypatch.setattr(mlog, "timeline", lambda fs, paths: real(fs, paths) + [
        mlog.Event(1 << 40, "delete", live, None, None, False, None, in_checkpoint=False)])
    cli.main(["index", path])
    capsys.readouterr()
    cli.main(["stat", path, live])
    said = f"the metadata log has a delete of it at LSN {1 << 40:#x}, after the last checkpoint"
    assert said in capsys.readouterr().out
    from cdexp.gui.state import entry_json          # and the browser and the API, as entry_note

    session = cli.Session(argparse.Namespace(disk=path, volume="auto"))
    assert entry_json(session.index.lookup(live), "refs")["entry_note"].startswith(said)
    session.close()
