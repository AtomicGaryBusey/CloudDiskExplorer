"""GUI and CLI parity: every analysis run through the GUI's API saves the same bytes as the CLI prints with
the same options, and the GUI exposes the CLI's other options (find --with, cat variants, cp --no-streams,
collect, unlock --header, remove).

Uses tests/fixtures/ntfs-slack.img.gz (index slack, a junction, an object ID) and history.vhd.gz (a
Windows-made volume with a change journal and shadow copies).
"""

import csv
import gzip
import hashlib
import io
import json
import sys
import threading
import time
from contextlib import redirect_stdout
from pathlib import Path
from urllib.parse import quote

import pytest

from cdexp import cli
from cdexp.gui.server import make_server

from test_gui import Client
import fixturecopy

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    work = tmp_path_factory.mktemp("parity")
    out = {}
    for name in ("ntfs-slack.img", "history.vhd"):
        with gzip.open(FIX / f"{name}.gz") as src, open(work / name, "wb") as dst:
            fixturecopy.copyfileobj(src, dst)
        out[name.split(".")[0]] = work / name
    return out


@pytest.fixture
def gui(env, images):
    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    client = Client(app.port, app.token)
    client.app = app
    for name, path in images.items():
        client.json("POST", "/api/disks", {"name": name, "url": str(path)}, expect=201)
        layout = client.json("GET", f"/api/disks/{name}")
        label = layout["volumes"][0]["label"]
        job = client.json("POST", f"/api/disks/{name}/volumes/{quote(label, safe='')}/index", {}, expect=202)["job"]
        if job:
            client.wait_job(job["id"])
    yield client
    httpd.shutdown()
    httpd.server_close()
    app.analyses.close()
    app.library.close()


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def _label(gui, disk):
    return gui.json("GET", f"/api/disks/{disk}")["volumes"][0]["label"]


def _run(gui, disk, kind, body, label=True):
    base = f"/api/disks/{disk}" + (f"/volumes/{quote(_label(gui, disk), safe='')}" if label else "")
    job = gui.json("POST", f"{base}/analysis/{kind}", body, expect=202)["job"]
    return gui.wait_job(job["id"], timeout=120)


def _saved(gui, job, fmt) -> bytes:
    ticket = gui.json("POST", f"/api/jobs/{job['id']}/result-ticket", {"format": fmt}, expect=201)["ticket"]
    response, raw = gui.request("GET", f"/api/jobs/{job['id']}/result/download?ticket={ticket}", token=False)
    assert response.status == 200, raw
    assert "attachment" in response.getheader("Content-Disposition")
    return raw


def _cli(args) -> bytes:
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        cli.main(args)
    return buffer.getvalue().encode()


CASES = [
    ("ntfs-slack", "check-volume", {}, ["check-volume"], {"txt": [], "json": ["--json"]}),
    ("ntfs-slack", "index-slack", {"path": "/big"}, ["index-slack", "/big"],
     {"csv": [], "json": ["--format", "json"], "bodyfile": ["--format", "bodyfile"]}),
    ("ntfs-slack", "index-slack", {"all": True}, ["index-slack", "--all"], {"csv": []}),
    ("ntfs-slack", "timeline", {"deleted": False}, ["timeline", "--no-deleted"], {"bodyfile": []}),
    ("ntfs-slack", "collect", {"dry_run": True, "targets": ["windows"]}, ["collect", "--dry-run", "-t", "windows"],
     {"txt": []}),
    ("ntfs-slack", "collect", {"dry_run": True, "targets": ["windows"], "max_size": 100},
     ["collect", "--dry-run", "-t", "windows", "--max-size", "100"], {"txt": []}),
    ("history", "journal", {}, ["journal"], {"csv": [], "json": ["--format", "json"], "bodyfile": ["--format", "bodyfile"]}),
    ("history", "journal", {"reason": ["FILE_DELETE"], "name": "g1*.txt", "since": "2026-10-12T21:20:05Z"},
     ["journal", "--reason", "FILE_DELETE", "--name", "g1*.txt", "--since", "2026-10-12T21:20:05Z"], {"csv": []}),
    ("history", "journal", {"summary": True}, ["journal", "--summary"],
     {"txt": [], "json": ["--format", "json"]}),
    ("history", "journal", {"rules": "default"}, ["journal", "--rules", "default"], {"csv": []}),
    ("history", "logfile", {}, ["logfile"], {"csv": [], "json": ["--format", "json"], "bodyfile": ["--format", "bodyfile"]}),
    ("history", "logfile", {"record": 40}, ["logfile", "--record", "40"], {"csv": []}),
    ("history", "check-times", {}, ["check-times"], {"txt": [], "json": ["--json"]}),
    ("history", "check-times", {"history": True, "only": ["usn", "history"]},
     ["check-times", "--history", "--only", "usn", "--only", "history"], {"json": ["--json"]}),
]


@pytest.mark.parametrize("disk,kind,body,args,formats", CASES, ids=[f"{c[1]}-{i}" for i, c in enumerate(CASES)])
def test_analysis_saves_what_the_cli_prints(gui, images, disk, kind, body, args, formats):
    job = _run(gui, disk, kind, body)
    assert job["status"] == "done", job["message"]
    assert job["kind"] == "analysis" and job["analysis"] == kind and job["result"]["formats"] == list(formats) \
        or set(formats) <= set(job["result"]["formats"])
    for fmt, extra in formats.items():
        assert _saved(gui, job, fmt) == _cli([args[0], str(images[disk]), *args[1:], *extra]), (kind, fmt)


def test_result_pages_and_summary(gui):
    job = _run(gui, "history", "journal", {"reason": ["FILE_DELETE"]})
    total = job["result"]["rows"]
    page = gui.json("GET", f"/api/jobs/{job['id']}/result?offset=10&limit=5")
    assert page["total"] == total > 15 and len(page["rows"]) == 5 and page["offset"] == 10
    assert [c["key"] for c in page["columns"]][:3] == ["usn", "time", "reasons"]
    assert all(not key.startswith("_") for row in page["rows"] for key in row)
    # 16152 version 2 and 3 records, as `cdexp journal` has counted them since this test was written (it said 16197,
    # hidden by an `or` that accepted any count while the note came last)
    assert any(note.startswith(f"{total} of 16152 records listed") for note in page["summary"]["notes"])
    summary = _run(gui, "history", "journal", {"summary": True})
    page = gui.json("GET", f"/api/jobs/{summary['id']}/result")
    assert page["total"] == 0 and "deletions by directory:" in page["summary"]["text"]
    check = _run(gui, "ntfs-slack", "check-volume", {})
    page = gui.json("GET", f"/api/jobs/{check['id']}/result")
    assert page["summary"]["coverage"]["reparse"] == "1 index entries, 1 files with reparse points"


def test_bad_options_and_errors_use_the_cli_messages(gui):
    label = quote(_label(gui, "history"), safe="")
    response, raw = gui.request("POST", f"/api/disks/history/volumes/{label}/analysis/check-times", {"only": ["nope"]})
    assert response.status == 400 and b"nope" in raw
    job = _run(gui, "history", "journal", {"reason": ["NOT_A_REASON"]})
    assert job["status"] == "error" and 'unknown reason "NOT_A_REASON"' in job["message"]
    response, _ = gui.request("POST", f"/api/jobs/{job['id']}/result-ticket", {"format": "csv"})
    assert response.status == 409
    response, raw = gui.request("POST", f"/api/disks/history/volumes/{label}/analysis/logfile", {"record": "40"})
    assert response.status == 400 and b"record must be an MFT record number" in raw
    job = _run(gui, "ntfs-slack", "journal", {})
    assert job["status"] == "error" and "this volume has no change journal" in job["message"]
    done = _run(gui, "ntfs-slack", "timeline", {})
    response, raw = gui.request("POST", f"/api/jobs/{done['id']}/result-ticket", {"format": "csv"})
    assert response.status == 400 and b"bad_format" in raw
    response, _ = gui.request("GET", f"/api/jobs/{done['id']}/result/download?ticket=forged", token=False)
    assert response.status == 401


def test_clock_changes_checks_the_times_asked_for(gui):
    """check_times (the MCP server's round r1224): refused before a job starts, and answered in the summary."""
    label = quote(_label(gui, "ntfs-slack"), safe="")
    for bad in ("2012-07-02T19:30:00Z", ["yesterday"], [1], ["2012-07-02T19:30:00Z"] * 201):
        response, raw = gui.request("POST", f"/api/disks/ntfs-slack/volumes/{label}/analysis/clock-changes",
                                    {"check_times": bad})
        assert response.status == 400 and b"check_times" in raw, bad
    job = _run(gui, "ntfs-slack", "clock-changes", {"check_times": ["2012-07-02T19:30:00Z"]})
    assert job["status"] == "done", job
    (checked,) = gui.json("GET", f"/api/jobs/{job['id']}/result")["summary"]["checked_times"]
    assert checked["verdict"] == "not_known" and "System.evtx" in checked["note"]     # this volume has no logs


def test_diff_and_pageranges(gui, images):
    job = _run(gui, "ntfs-slack", "diff", {"other_disk": "history", "other_volume": _label(gui, "history"),
                                           "only": ["added"]})
    assert job["status"] == "done", job["message"]
    expected = _cli(["diff", str(images["ntfs-slack"]), str(images["history"]), "--only", "added",
                     "-b", _label(gui, "history")])
    assert _saved(gui, job, "txt") == expected
    job = _run(gui, "ntfs-slack", "pageranges", {}, label=False)
    assert job["status"] == "error" and "does not support Get Page Ranges" in job["message"]
    gui.app.library.disk("ntfs-slack").disk.allocated = [(0, 4096), (65536, 131072)]
    job = _run(gui, "ntfs-slack", "pageranges", {}, label=False)
    assert _saved(gui, job, "txt") == b"0\t4096\t4096\n65536\t131072\t65536\n"


def test_diff_from_folders_like_the_cli(gui, images):
    job = _run(gui, "ntfs-slack", "diff", {"other_disk": "history", "other_volume": _label(gui, "history"),
                                           "root_a": "/big", "root_b": "/"})
    assert job["status"] == "done", job["message"]
    expected = _cli(["diff", str(images["ntfs-slack"]), str(images["history"]), "--root-a", "/big", "--root-b", "/",
                     "-b", _label(gui, "history")])
    assert _saved(gui, job, "txt") == expected
    job = _run(gui, "ntfs-slack", "diff", {"other_disk": "history", "other_volume": _label(gui, "history"),
                                           "root_a": "/no/such/folder"})
    assert job["status"] == "error" and "not a folder on" in job["message"], job["message"]


def test_diff_options_like_the_cli(gui, images):
    """--deleted, --hash, --under, --exclude and the labels, through the GUI's body as through the CLI."""
    body = {"other_disk": "history", "other_volume": _label(gui, "history"), "deleted": True, "hash": True,
            "under": "/", "exclude": ["/$Orphan*", "/$Extend*"], "label_a": "slack", "label_b": "history",
            "only": ["added", "removed", "moved", "deleted"]}
    job = _run(gui, "ntfs-slack", "diff", body)
    assert job["status"] == "done", job["message"]
    expected = _cli(["diff", str(images["ntfs-slack"]), str(images["history"]), "-b", _label(gui, "history"),
                     "--deleted", "--hash", "--under", "/", "--exclude", "/$Orphan*", "--exclude", "/$Extend*",
                     "--label-a", "slack", "--label-b", "history", "--only", "added", "--only", "removed",
                     "--only", "moved", "--only", "deleted"])
    assert _saved(gui, job, "txt") == expected and expected
    page = gui.json("GET", f"/api/jobs/{job['id']}/result")
    assert page["summary"]["a"] == "slack" and "from" in [c["key"] for c in page["columns"]]
    response, raw = gui.request("POST", f"/api/disks/ntfs-slack/volumes/{_label(gui, 'ntfs-slack')}/analysis/diff",
                                {**body, "only": ["renamed"]})
    assert response.status == 400 and b"renamed" in raw
    assert "diff-filters" in gui.json("GET", "/api/info")["features"]


def test_collect_exports_like_the_cli(gui, images, tmp_path):
    out = tmp_path / "collected"
    job = _run(gui, "ntfs-slack", "collect", {"targets": ["windows"], "output": str(out)})
    assert job["kind"] == "export" and job["status"] == "done", job["message"]
    cli_out = tmp_path / "cli"
    cli.main(["collect", str(images["ntfs-slack"]), "-t", "windows", "-o", str(cli_out)])
    rows = lambda d: sorted(line.split(",")[2:7] for line in (d / "cdexp-manifest.csv").read_text(encoding="utf-8").splitlines()[1:])  # noqa: E731
    assert rows(out) == rows(cli_out)


def test_collect_names_the_files_it_skips_for_size_in_the_job(gui, images, tmp_path):
    job = _run(gui, "ntfs-slack", "collect", {"targets": ["windows"], "dry_run": True, "max_size": 100})
    assert job["status"] == "done" and "larger than 100B not collected" in job["message"], job["message"]
    job = _run(gui, "ntfs-slack", "collect", {"targets": ["windows"], "output": str(tmp_path / "o"), "max_size": 100})
    assert job["status"] == "done" and "larger than 100B not collected" in job["message"], job["message"]
    for bad in (-1, "16", 1.5, True):
        response, _ = gui.request("POST", f"/api/disks/ntfs-slack/volumes/{quote(_label(gui, 'ntfs-slack'), safe='')}"
                                          "/analysis/collect", {"dry_run": True, "max_size": bad})
        assert response.status == 400, bad


def test_find_with_filters_and_download_variants(gui, images):
    label = quote(_label(gui, "ntfs-slack"), safe="")
    found = gui.json("GET", f"/api/disks/ntfs-slack/volumes/{label}/find?with=object-id")
    assert [e["path"] for e in found] == ["/other/new.txt"]
    response, _ = gui.request("GET", f"/api/disks/ntfs-slack/volumes/{label}/find?with=bogus")
    assert response.status == 400
    for variant, args in (("record-slack", ["--record-slack"]), ("", [])):
        ticket = gui.json("POST", f"/api/disks/ntfs-slack/volumes/{label}/download-ticket",
                          {"path": "/big" if variant else "/other/new.txt", "variant": variant}, expect=201)["ticket"]
        response, raw = gui.request("GET", f"/api/disks/ntfs-slack/volumes/{label}/download?ticket={ticket}",
                                    token=False)
        assert response.status == 200
        buffer = io.BytesIO()
        with redirect_stdout(io.TextIOWrapper(buffer, encoding="utf-8")) as wrapper:
            cli.main(["cat", str(images["ntfs-slack"]), "/big" if variant else "/other/new.txt", *args])
            wrapper.flush()
        assert raw == buffer.getvalue()
        if variant:
            assert "file-036.txt".encode("utf-16-le") in raw
            assert f".{variant}" in response.getheader("Content-Disposition")
    response, _ = gui.request("POST", f"/api/disks/ntfs-slack/volumes/{label}/download-ticket",
                              {"path": "/other/new.txt", "variant": "evil"})
    assert response.status == 400


def test_cli_remove_matches_gui_remove(env, images, capsys):
    cli.main(["add", "gone", str(images["ntfs-slack"])])
    cli.main(["remove", "gone"])
    assert "gone" not in cli._load_sources()
    with pytest.raises(SystemExit, match="unknown name"):
        cli.main(["remove", "gone"])


def test_azure_open_needs_explicit_snapshot_for_a_disk(gui, monkeypatch):
    from cdexp import azure

    calls = []
    monkeypatch.setattr(azure, "find", lambda target, sub: {"kind": "disk", "id": "/x/disks/d1", "name": "d1"})
    monkeypatch.setattr(azure, "create_snapshot", lambda disk_id: calls.append(("snapshot", disk_id)) or "/x/snapshots/s1")
    monkeypatch.setattr(azure, "grant_read", lambda sid, seconds: calls.append(("grant", sid)) or "https://h/b?sig=S")
    job = gui.json("POST", "/api/azure/open", {"target": "d1", "name": "case1"}, expect=202)["job"]
    job = gui.wait_job(job["id"])
    assert job["status"] == "error" and "Re-run with --snapshot" in job["message"] and not calls
    job = gui.wait_job(gui.json("POST", "/api/azure/open", {"target": "d1", "name": "case1", "snapshot": True},
                                expect=202)["job"]["id"])
    assert job["status"] == "done" and calls == [("snapshot", "/x/disks/d1"), ("grant", "/x/snapshots/s1")]
    opened = gui.json("GET", "/api/azure/opened")
    assert opened["case1"]["created_by_cdexp"] is True
    assert all(b"sig=S" not in body for body in gui.bodies)
    monkeypatch.setattr(azure, "revoke", lambda sid: calls.append(("revoke", sid)))
    monkeypatch.setattr(azure, "delete_snapshot", lambda sid: calls.append(("delete", sid)))
    gui.json("POST", "/api/azure/opened/case1/close", {"delete_snapshot": True})
    assert calls[-2:] == [("revoke", "/x/snapshots/s1"), ("delete", "/x/snapshots/s1")]
    assert "case1" not in cli._load_sources()


def test_unlock_with_a_detached_header(env, tmp_path):
    """`unlock --header LABEL:PATH` in the GUI (tests/fixtures/make-luks-detached.sh: volume 1 has no LUKS
    header; its header is /luks/header.img on volume 0)."""
    image = tmp_path / "detached.img"
    with gzip.open(FIX / "luks-detached.img.gz") as src, open(image, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    gui = Client(app.port, app.token)
    try:
        gui.json("POST", "/api/disks", {"name": "ade", "url": str(image)}, expect=201)
        base = "/api/disks/ade/volumes/1"
        response, raw = gui.request("POST", f"{base}/unlock", {"passphrase": "azvhd-test-passphrase"})
        assert response.status == 409 and b"not_encrypted" in raw  # without the header it is just random data
        response, _ = gui.request("POST", f"{base}/unlock", {"passphrase": "azvhd-test-passphrase", "header": "nope"})
        assert response.status == 400
        result = gui.json("POST", f"{base}/unlock", {"passphrase": "azvhd-test-passphrase",
                                                    "header": "0:/luks/header.img"})
        assert result == {"unlocked": True, "encryption": "luks", "fs_type": "ext", "saved": True}
        assert b"azvhd-test-passphrase" not in b"".join(gui.bodies)
        volume = next(v for v in gui.json("GET", "/api/disks/ade?refresh=1")["volumes"] if v["label"] == "1")
        assert volume["fs_type"] == "ext" and not volume.get("locked")
        job = gui.json("POST", f"{base}/index", {}, expect=202)["job"]
        assert gui.wait_job(job["id"])["status"] == "done"
        assert "luks-known.txt" in [e["name"] for e in gui.json("GET", f"{base}/ls?path=/")]
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.library.close()


def test_cli_unlock_with_a_detached_header(env, tmp_path, capsysbinary):
    image = tmp_path / "detached.img"
    with gzip.open(FIX / "luks-detached.img.gz") as src, open(image, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    with pytest.raises(SystemExit):  # no LUKS header of its own
        cli.main(["unlock", str(image), "-v", "1", "--passphrase", "azvhd-test-passphrase"])
    cli.main(["unlock", str(image), "-v", "1", "--header", "0:/luks/header.img", "--passphrase", "azvhd-test-passphrase"])
    capsysbinary.readouterr()
    cli.main(["cat", str(image), "-v", "1", "/luks-known.txt"])
    assert capsysbinary.readouterr().out == b"detached header known content\n"


def test_review_fixes(gui, images, tmp_path, monkeypatch):
    # A disk name outside Latin-1 still downloads results (the header gets an ASCII fallback name).
    gui.json("POST", "/api/disks", {"name": "证据", "url": str(images["ntfs-slack"])}, expect=201)
    job = _run(gui, quote("证据"), "timeline", {})
    assert job["status"] == "done", job["message"]
    assert _saved(gui, job, "bodyfile").startswith(b"0|")
    # Durations: no zero, no fraction without a unit.
    for bad in ("0s", "1.5", "soon"):
        response, _ = gui.request("POST", "/api/azure/open", {"target": "d", "name": "x", "duration": bad})
        assert response.status == 400, bad
    # azure open never replaces a saved name.
    response, raw = gui.request("POST", "/api/azure/open", {"target": "d", "name": "history"})
    assert response.status == 409 and b"name_taken" in raw
    with pytest.raises(SystemExit, match="already a saved name"):
        cli.azure_open("d", "history", False, "4h", None, lambda *_: None)


def test_bad_detached_header_is_not_reported_as_a_wrong_key(env, tmp_path):
    image = tmp_path / "detached.img"
    with gzip.open(FIX / "luks-detached.img.gz") as src, open(image, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    gui = Client(app.port, app.token)
    try:
        gui.json("POST", "/api/disks", {"name": "ade", "url": str(image)}, expect=201)
        for header in ("0:/luks/missing.img", "1:/luks/header.img", "9:/x"):
            response, raw = gui.request("POST", "/api/disks/ade/volumes/1/unlock",
                                        {"passphrase": "azvhd-test-passphrase", "header": header})
            assert response.status == 400 and b"bad_header" in raw, (header, raw)
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.library.close()


def test_check_disk_saves_what_the_cli_prints(gui, images):
    job = _run(gui, "history", "check-disk", {}, label=False)
    assert job["status"] == "done", job["message"]
    for fmt, extra in (("txt", []), ("json", ["--json"])):
        assert _saved(gui, job, fmt) == _cli(["check-disk", str(images["history"]), *extra])
    response, _ = gui.request("POST", f"/api/disks/history/volumes/{quote(_label(gui, 'history'), safe='')}"
                                      "/analysis/check-disk", {})
    assert response.status == 404  # a disk-level analysis


def test_check_volume_with_every_option_matches_the_cli(gui, images, tmp_path):
    job = _run(gui, "ntfs-slack", "check-volume", {"ram_slack": True})
    assert job["status"] == "done", job["message"]
    assert _saved(gui, job, "json") == _cli(["check-volume", str(images["ntfs-slack"]), "--ram-slack", "--json"])


def test_check_times_also_takes_saved_disks_only(gui, images):
    """Like diff's other disk: an also item is NAME[:VOLUME] of a saved disk, never a path or a source to open."""
    label = quote(_label(gui, "history"), safe="")
    url = f"/api/disks/history/volumes/{label}/analysis/check-times"
    for item in (f"{images['ntfs-slack']}:0", f"chain:{images['ntfs-slack']}", "nosuchdisk", "http://127.0.0.1:9/x.vhd"):
        response, raw = gui.request("POST", url, {"history": True, "also": [item]})
        assert response.status == 400 and b"does not name a saved disk" in raw, item
    job = _run(gui, "history", "check-times", {"history": True, "also": ["ntfs-slack:" + _label(gui, "ntfs-slack")]})
    assert job["status"] in ("done", "error")   # accepted: what it finds is not this test's business


def test_preserve_takes_a_custody_folder(tmp_path):
    """The preserve endpoints' custody_dir (`--custody-dir`): an absolute folder, checked before any cloud call."""
    from cdexp.gui.server import ApiError, _custody_dir

    assert _custody_dir({}) is None and _custody_dir({"custody_dir": ""}) is None
    assert _custody_dir({"custody_dir": str(tmp_path)}) == tmp_path
    assert _custody_dir({"custody_dir": str(tmp_path / "new")}) == tmp_path / "new"     # made when the record is saved
    afile = tmp_path / "f"
    afile.write_text("x", encoding="utf-8")
    for bad in ("relative/dir", str(afile), 5, "x" * 5000):
        with pytest.raises(ApiError) as refused:
            _custody_dir({"custody_dir": bad})
        assert refused.value.code == "bad_output"


def test_a_saved_result_has_its_provenance_and_the_record_its_hash(gui, images, env):
    """Standards item 1's last part: a result saved from the GUI gets NAME.provenance.json, as the CLI's --output does
    (GET .../result/provenance, feature result-provenance): its SHA-256 and size are the download's, it names both
    volumes a diff read, and with a case open the download's record line carries the same SHA-256."""
    import hashlib
    import json

    from cdexp import build, case

    folder = env / "case-provenance"
    case.open_case(cli.CONFIG, folder, "p-1", None)
    try:
        job = _run(gui, "ntfs-slack", "diff", {"other_disk": "history", "other_volume": _label(gui, "history")})
        raw = _saved(gui, job, "txt")
        found = gui.json("GET", f"/api/jobs/{job['id']}/result/provenance?format=txt")
        assert found["sha256"] == hashlib.sha256(raw).hexdigest() and found["size"] == len(raw)
        assert [(r["disk"], r["volume"]) for r in found["read_from"]] == [
            ("ntfs-slack", _label(gui, "ntfs-slack")), ("history", _label(gui, "history"))]
        assert found["analysis"] == "diff" and found["format"] == "txt" and found["output"].endswith(".txt")
        assert found["build"]["version"] == build.stamp()["version"] and found["job"]["status"] == "done"
        response, _ = gui.request("GET", f"/api/jobs/{job['id']}/result/provenance?format=xlsx")
        assert response.status == 400
        lines = [json.loads(line) for line in (folder / case.RECORD).read_text(encoding="utf-8").splitlines()]
        download = [e for e in lines if e.get("action") == "GET jobs result download"][-1]
        assert download["sent"]["sha256"] == found["sha256"] and download["sent"]["size"] == len(raw)
        assert download["sent"]["complete"] is True
    finally:
        case.close_case(cli.CONFIG)


def test_the_case_report_lists_gui_downloads_with_what_was_sent(gui, images, env):
    """Self-serve item 2: every download the GUI streams (a file, a saved result) has the SHA-256 and size of the
    bytes it sent in its record line, and `case report` lists them beside the exports, as having no manifest."""
    import hashlib
    import json

    from cdexp import case, casereport

    folder = env / "case-downloads"
    case.open_case(cli.CONFIG, folder, "d-1", None)
    try:
        label = quote(_label(gui, "ntfs-slack"), safe="")
        ticket = gui.json("POST", f"/api/disks/ntfs-slack/volumes/{label}/download-ticket",
                          {"path": "/other/new.txt"}, expect=201)["ticket"]
        response, raw = gui.request("GET", f"/api/disks/ntfs-slack/volumes/{label}/download?ticket={ticket}",
                                    token=False)
        assert response.status == 200 and raw
        job = _run(gui, "ntfs-slack", "diff", {"other_disk": "history", "other_volume": _label(gui, "history")})
        result = _saved(gui, job, "txt")
    finally:
        case.close_case(cli.CONFIG)
    lines = [json.loads(line) for line in (folder / case.RECORD).read_text(encoding="utf-8").splitlines()]
    file_line = next(e for e in lines if e.get("action") == "GET download" and e["event"] == "gui")
    assert file_line["sent"]["sha256"] == hashlib.sha256(raw).hexdigest() and file_line["sent"]["size"] == len(raw)
    data = casereport.draft(folder)
    by = {d["action"]: d for d in data["downloads"]}
    assert set(by) == {"GET download", "GET jobs result download"}
    assert by["GET download"]["what"] == "/other/new.txt" and by["GET download"]["complete"] is True
    assert by["GET jobs result download"]["sha256"] == hashlib.sha256(result).hexdigest()
    text = casereport.markdown(data)
    assert "Downloaded through the GUI (no manifest" in text and hashlib.sha256(raw).hexdigest() in text


def test_the_case_report_marks_a_partial_or_unhashed_download():
    """A download that did not end is said to be partial, and one recorded before downloads were hashed says so."""
    from cdexp import casereport

    work = [{"event": "gui", "action": "GET download", "at": "t1", "disk": "d", "volume": "0", "status": "ok",
             "query": {"path": "/a"}, "sent": {"sha256": "ab" * 32, "size": 5, "complete": False}},
            {"event": "gui", "action": "GET download", "at": "t2", "disk": "d", "volume": "0", "status": "ok",
             "query": {"path": "/b", "sha256": "cd" * 32, "size": 9, "complete": True}},   # the client's, not taken
            {"event": "gui", "action": "GET registry", "at": "t3", "status": "ok", "query": {}}]
    found = casereport._downloads(work)
    assert [(d["what"], d["complete"], d["sha256"]) for d in found] == [("/a", False, "ab" * 32), ("/b", None, None)]


def test_a_download_hash_is_the_servers_not_the_query(gui, env):
    """Commit review of 3b3ace33: the record's download hash is what the server sent, under `sent`; a client's
    `sha256`, `size` or `complete` in the query is kept as the query it wrote and never read as the hash."""
    import json

    from cdexp import case, casereport

    folder = env / "case-forged"
    case.open_case(cli.CONFIG, folder, "f-1", None)
    try:
        label = quote(_label(gui, "ntfs-slack"), safe="")
        response, _ = gui.request("GET", f"/api/disks/ntfs-slack/volumes/{label}/download?path=/no-such-file"
                                         f"&sha256={'ab' * 32}&size=5&complete=true")
        assert response.status == 404
    finally:
        case.close_case(cli.CONFIG)
    lines = [json.loads(line) for line in (folder / case.RECORD).read_text(encoding="utf-8").splitlines()]
    line = next(e for e in lines if e.get("action") == "GET download" and e.get("event") == "gui")
    assert "sent" not in line and line["query"]["sha256"] == "ab" * 32
    (download,) = casereport.draft(folder)["downloads"]
    assert download["sha256"] is None and download["size"] is None and download["complete"] is None


def test_gui_requests_and_jobs_write_a_start_line_and_an_end_that_names_it(gui, env):
    """Self-serve item 3: a recorded GUI request writes "gui started" before it is handled, and its line names it
    (start_seq); a job it started writes "gui job ended", naming the same start line, when it ends. So a GUI stopped
    during a download or a job leaves a start with no end, which `case report` lists."""
    import json

    from cdexp import case, casereport

    folder = env / "case-started"
    case.open_case(cli.CONFIG, folder, "s-1", None)
    try:
        label = quote(_label(gui, "ntfs-slack"), safe="")
        ticket = gui.json("POST", f"/api/disks/ntfs-slack/volumes/{label}/download-ticket",
                          {"path": "/other/new.txt"}, expect=201)["ticket"]
        response, _ = gui.request("GET", f"/api/disks/ntfs-slack/volumes/{label}/download?ticket={ticket}",
                                  token=False)
        assert response.status == 200
        job = _run(gui, "ntfs-slack", "nonzero-map", {})
        assert job["status"] == "done"
    finally:
        case.close_case(cli.CONFIG)
    found = _record_with_job_end(folder, job["id"])
    starts = {e["seq"]: e for e in found if e["event"] == "gui started"}
    download = next(e for e in found if e["event"] == "gui" and e["action"] == "GET download")
    assert starts[download["start_seq"]]["action"] == "GET download"
    assert starts[download["start_seq"]]["query"]["path"] == "/other/new.txt"      # the ticket's, not the query's
    post = next(e for e in found if e["event"] == "gui" and e["action"].startswith("POST analysis"))
    assert post["job"] == job["id"] and starts[post["start_seq"]]["action"] == post["action"]
    (ended,) = [e for e in found if e["event"] == "gui job ended"]
    assert ended["start_seq"] == post["start_seq"] and ended["job"] == job["id"] and ended["status"] == "done"
    assert casereport.draft(folder)["gui_not_ended"] == []


def test_a_job_end_is_written_once_whichever_comes_first():
    """Job.attach_record: a job that ended before its request's handler attached the record is written then; one
    still running is written when it ends; never twice."""
    import threading

    from cdexp.gui.jobs import JobManager

    written = []
    release = threading.Event()
    fast = JobManager().start("analysis", "fast", lambda job: None)
    while fast.finished is None:
        threading.Event().wait(0.01)
    fast.attach_record(("dir", 1), written.append)
    slow = JobManager().start("analysis", "slow", lambda job: release.wait(10) and None)
    slow.attach_record(("dir", 2), written.append)
    assert written == [fast]
    release.set()
    while slow.finished is None:
        threading.Event().wait(0.01)
    threading.Event().wait(0.05)
    assert written == [fast, slow]


@pytest.mark.parametrize("path, status", [("/no-such-file", 404), (None, 200)])
def test_a_requests_line_is_in_the_record_before_its_reply_is_complete(gui, env, monkeypatch, path, status):
    """The line was written after the reply, so a client that had its answer and at once closed the case found the
    request missing from the record (a loaded Windows 11 ARM64 machine lost a test's line that way, 2026-12-03).
    Here the record's write is made slow: the case is closed the moment the reply is read, and the line is there,
    for an error's reply and for a download's body."""
    import json
    import time

    from cdexp import case

    real = case.record_gui

    def slow(*args, **kwargs):
        time.sleep(0.5)
        return real(*args, **kwargs)

    monkeypatch.setattr(case, "record_gui", slow)
    label = _label(gui, "ntfs-slack")
    if path is None:
        listing = gui.json("GET", f"/api/disks/ntfs-slack/volumes/{quote(label, safe='')}/ls?path=/")
        path = next(e["path"] for e in listing if not e.get("is_dir") and e.get("size"))
    folder = env / "case-order"
    case.open_case(cli.CONFIG, folder, "o-1", None)
    try:
        response, body = gui.request(
            "GET", f"/api/disks/ntfs-slack/volumes/{quote(label, safe='')}/download?path={quote(path)}")
        assert response.status == status
    finally:
        case.close_case(cli.CONFIG)
    lines = [json.loads(line) for line in (folder / case.RECORD).read_text(encoding="utf-8").splitlines()]
    line = next(e for e in lines if e.get("action") == "GET download" and e.get("event") == "gui")
    if status == 200:
        assert line["sent"]["complete"] is True and line["sent"]["size"] == len(body)


def test_carve_over_the_api_takes_a_folder_and_never_a_program(gui, images, tmp_path):
    """The MCP server's round r1216: fat-orphans and check-disk point at `cdexp carve`, which the API did not offer.
    It does now, for the disk or a volume, its folder absolute as export's; PhotoRec comes only from CDEXP_PHOTOREC or
    the PATH, never the request, and its file types are names, nothing else."""
    import os
    import shutil

    from cdexp.gui import analysis
    from cdexp.gui.state import ApiError

    opts = analysis.Analyses._options("carve", {"out": str(tmp_path / "c"), "photorec": "/bin/sh", "types": "jpg,png"})
    assert opts.photorec is None and opts.types == "jpg,png" and opts.out == str(tmp_path / "c")
    for body in ({}, {"out": "relative/c"}, {"out": str(tmp_path / "c"), "types": "jpg;rm -rf"},
                 {"out": str(tmp_path / "c"), "free_only": "yes"}):
        with pytest.raises(ApiError):
            analysis.Analyses._options("carve", body)
    response, raw = gui.request("POST", "/api/disks/history/analysis/carve", {"out": str(tmp_path / "c"),
                                                                             "free_only": True})
    assert response.status == 400 and b"ask it of a volume" in raw          # free space is a volume's
    # with output_identity (feature carve-output-identity), as export's: a folder that is not the one named is
    # refused before any work
    from cdexp import outdir
    held, other = tmp_path / "held", tmp_path / "other"
    held.mkdir()
    other.mkdir()
    response, raw = gui.request("POST", "/api/disks/history/analysis/carve",
                                {"out": str(held), "output_identity": outdir.identity_of(other)})
    assert response.status == 409 and b"output_changed" in raw
    assert "carve-output-identity" in gui.json("GET", "/api/info")["features"]
    if not (os.environ.get("CDEXP_PHOTOREC") or shutil.which("photorec") or shutil.which("photorec_win")):
        return
    job = _run(gui, "history", "carve", {"out": str(held), "types": "jpg", "output_identity": outdir.identity_of(held)},
               label=False)
    assert job["status"] == "done", job["message"]
    assert (held / "cdexp-manifest.csv").exists()
    job = _run(gui, "history", "carve", {"out": str(tmp_path / "whole"), "types": "jpg"}, label=False)
    assert job["status"] == "done", job["message"]
    assert (tmp_path / "whole" / "cdexp-manifest.csv").exists()
    job = _run(gui, "history", "carve", {"out": str(tmp_path / "vol"), "types": "jpg"})
    assert job["status"] == "done", job["message"]
    assert (tmp_path / "vol" / "cdexp-manifest.csv").exists()


def test_the_carve_plan_of_a_disk_and_of_a_volume(gui, monkeypatch):
    """What the Carve dialog says before it starts: a raw image is read in place, a volume is copied."""
    from cdexp import carve

    monkeypatch.setattr(carve, "photorec", lambda path=None: "photorec")
    monkeypatch.setattr(carve, "version", lambda program: "7.2")
    layout = gui.json("GET", "/api/disks/history")
    volume = layout["volumes"][0]
    whole = gui.json("GET", "/api/disks/history/carve-plan")
    one = gui.json("GET", f"/api/disks/history/carve-plan?volume={quote(volume['label'], safe='')}")
    assert whole["photorec"] == one["photorec"] == "7.2" and whole["problem"] is None and whole["types"] == list(carve.TYPES)
    assert whole["size"] == layout["size"] and one["size"] == one["copied"] == volume["size"]
    assert whole["copied"] == 0
    for path, status in (("nothing/carve-plan", 404), ("history/carve-plan?volume=77", 404)):
        response, _ = gui.request("GET", f"/api/disks/{path}")
        assert response.status == status
    assert "carve-plan" in gui.json("GET", "/api/info")["features"]


def test_a_carved_picture_is_shown_by_its_row_while_it_is_what_was_carved(gui, tmp_path, monkeypatch):
    """The page names a row of the job, never a path; a file changed, replaced by a link or moved since is not shown."""
    import os
    import shutil

    from cdexp import carve
    from cdexp.gui import settings

    picture = b"\xff\xd8\xff" + bytes(range(256)) * 8

    def stand_in(argv, staging, *_):
        folder = staging / "carved.1"
        folder.mkdir()
        (folder / "report.xml").write_text("x", encoding="utf-8")
        for name, data in (("f0000001.jpg", picture), ("f0000002.jpg", b"second")):
            (folder / name).write_bytes(data)
        return 0, ""

    monkeypatch.setattr(carve, "photorec", lambda path=None: "photorec")
    monkeypatch.setattr(carve, "version", lambda program: "7.2")
    monkeypatch.setattr(carve, "run_photorec", stand_in)
    monkeypatch.setattr(carve, "report", lambda folder: [carve.Carved(p.name, p.stat().st_size, [(0, 512)], p)
                                                         for p in sorted(folder.glob("*.jpg"))])
    from cdexp import outdir

    held = tmp_path / "held"
    held.mkdir()
    for out, more in ((tmp_path / "out", {}), (held, {"output_identity": outdir.identity_of(held)})):
        job = _run(gui, "history", "carve", {"out": str(out), **more}, label=False)
        assert job["status"] == "done", job["message"]
        base = f"/api/jobs/{job['id']}/carved"
        response, raw = gui.request("GET", f"{base}?row=0")
        assert response.status == 200 and raw == picture
        assert response.getheader("X-Cdexp-Size") == str(len(picture)) and response.getheader("X-Cdexp-View-Cut") == "0"
        assert gui.request("GET", f"{base}?row=1")[1] == b"second"
        for row in ("2", "-1", "x", "", "1e0", "%2e%2e"):
            response, raw = gui.request("GET", f"{base}?row={row}")
            assert response.status == 404 and b"no such row" in raw, row
        loaded = settings.load()
        with monkeypatch.context() as patch:
            patch.setattr(settings, "load", lambda: {**loaded, "viewer_max_bytes": 7})
            response, raw = gui.request("GET", f"{base}?row=0")
            assert raw == picture[:7] and response.getheader("X-Cdexp-View-Cut") == "1"
            assert response.getheader("X-Cdexp-Size") == str(len(picture))
        with monkeypatch.context() as patch:
            patch.setattr(settings, "VIEWER_MAX", 7)
            assert gui.request("GET", f"{base}?row=0")[0].status == 413

        def refused(why: bytes):
            response, raw = gui.request("GET", f"{base}?row=0")
            assert response.status == 409 and b"output_changed" in raw and why in raw, raw
        known = hashlib.sha256(picture).hexdigest()
        try:                    # a hash-set job matched a file of these contents, on a volume of the disk or another disk's
            for disk, asked in (("ntfs-slack", False), ("history", True)):
                gui.app.note_known_bad(disk, "another", [{"path": "/x.jpg", "verdict": "known-bad", "sets": "badset", "sha256": known}])
                response, raw = gui.request("GET", f"{base}?row=0")
                assert (response.status, b"known_bad" in raw and b"badset" in raw) == ((409, True) if asked else (200, False))
            assert gui.request("GET", f"{base}?row=1")[0].status == 200
            assert gui.request("GET", f"{base}?row=0&confirm_known_bad=0")[0].status == 409
            assert gui.request("GET", f"{base}?row=0&confirm_known_bad=1")[1] == picture
            with monkeypatch.context() as patch:
                patch.setattr(settings, "load", lambda: {**loaded, "confirm_known_bad": False})
                assert gui.request("GET", f"{base}?row=0")[1] == picture
        finally:
            gui.app.forget_known_bad("ntfs-slack")
            gui.app.forget_known_bad("history")
        first = out / "carved.1" / "f0000001.jpg"
        kept = first.with_name("kept")
        first.rename(kept)
        refused(b"cannot be read")
        first.write_bytes(picture[:-1] + b"!")
        refused(b"its SHA-256 is another now")
        first.write_bytes(picture + b"!")           # longer, with the same beginning
        refused(b"its SHA-256 is another now")
        first.unlink()
        try:
            os.symlink(kept, first)                 # the same bytes, through a link
        except OSError:
            pass                                    # Windows without Developer Mode
        else:
            refused(b"cannot be read")
            first.unlink()
        kept.rename(first)
        assert gui.request("GET", f"{base}?row=0")[1] == picture
        moved = out.with_name(out.name + "-moved")
        out.rename(moved)
        shutil.copytree(moved, out)                 # another folder at the path, with the same files
        refused(b"cannot be read")
    other = _run(gui, "history", "check-disk", {}, label=False)
    response, raw = gui.request("GET", f"/api/jobs/{other['id']}/carved?row=0")
    assert response.status == 404 and b"carved no files" in raw
    assert gui.request("GET", "/api/jobs/999999/carved?row=0")[0].status == 404
    assert "carve-view" in gui.json("GET", "/api/info")["features"]


def test_a_look_at_a_carved_picture_is_in_the_examination_record():
    from cdexp.gui.server import recorded_action

    assert recorded_action("GET", ["jobs", "7", "carved"]) == ("GET jobs carved", None, None, False)
    assert recorded_action("GET", ["jobs", "7", "result"]) is None


def test_collect_holds_its_folder_as_export_does(gui, images, tmp_path):
    """The engineering review's D-301 (2026-12-15): the GUI's collect, an export too, called export() with no held
    folder, so output_identity was not taken and the copy went by path. It takes it now, as the export route does:
    a folder that is not the one named is refused before any work, and the named one is written relative to."""
    from cdexp import outdir

    held, other = tmp_path / "held", tmp_path / "other"
    held.mkdir()
    other.mkdir()
    base = f"/api/disks/ntfs-slack/volumes/{quote(_label(gui, 'ntfs-slack'), safe='')}/analysis/collect"
    response, raw = gui.request("POST", base, {"targets": ["windows"], "output": str(held),
                                               "output_identity": outdir.identity_of(other)})
    assert response.status == 409 and b"output_changed" in raw and not any(held.iterdir())
    job = _run(gui, "ntfs-slack", "collect", {"targets": ["windows"], "output": str(held),
                                              "output_identity": outdir.identity_of(held)})
    assert job["status"] == "done", job["message"]
    assert (held / "cdexp-manifest.csv").exists()


def test_collect_names_the_files_matched_to_a_known_bad_set(gui, tmp_path):
    """As an export does (tests/test_hashset.py runs the hash-set job itself)."""
    first = _run(gui, "ntfs-slack", "collect", {"targets": ["windows"], "output": str(tmp_path / "one")})
    rows = list(csv.DictReader((tmp_path / "one" / "cdexp-manifest.csv").read_text(encoding="utf-8-sig").splitlines()))
    path, sha256 = next((r["path"], r["sha256"]) for r in rows if r["sha256"])
    assert "known_bad" not in first
    gui.app.note_known_bad("ntfs-slack", _label(gui, "ntfs-slack"), [{"path": path, "verdict": "known-bad", "sets": "badset", "sha256": sha256}])
    job = _run(gui, "ntfs-slack", "collect", {"targets": ["windows"], "output": str(tmp_path / "two")})
    assert f"{path}: badset" in job["known_bad"] and len(job["known_bad"]) == sum(r["sha256"] == sha256 for r in rows) and "of them matched a known-bad hash set" in job["message"]


def test_extracted_files_are_made_through_private_create(monkeypatch, tmp_path):
    """The engineering review's D-301: volcheck's, allocation's, udf-history's, dedup's and ReFS index slack's
    extracted files were opened with open(path, "xb"), which on Windows skips the private access list and the long
    path form that private.create gives. They go through private.create now."""
    import types

    from cdexp import private, volcheck

    made = []
    real = private.create
    monkeypatch.setattr(private, "create", lambda path: made.append(str(path)) or real(path))
    volume = types.SimpleNamespace(size=4096 * 4, fh=io.BytesIO(b"\x11" * (4096 * 4)), cluster_size=4096)
    rows = volcheck.extract_slack(volume, [{"kind": "file slack", "offset": 0, "length": 4096}], tmp_path / "out")
    assert len(rows) == 1 and made == [str(tmp_path / "out" / "file-slack-0-4096.bin")]
    assert (tmp_path / "out" / "file-slack-0-4096.bin").read_bytes() == b"\x11" * 4096


def test_check_times_opens_the_also_pairs_it_checked():
    """Our commit security review of ffa81f6e: the GUI checked each --also item split with names only, then
    _check_times split it again with paths allowed, and the two splits could name different sources. The pairs the
    check approved are handed on and are the ones opened."""
    from cdexp.gui import analysis

    saved = {"case": "x"}
    import cdexp.cli as c
    real = c._load_sources
    c._load_sources = lambda: saved
    try:
        opts = analysis.Analyses._options("check-times", {"history": True, "also": ["case:1@vss2"]})
    finally:
        c._load_sources = real
    assert opts.also_pairs == [("case", "1@vss2")]


def _record_with_job_end(folder, job_id, seconds=20):
    """The case record's lines once the job's "gui job ended" is there: a job's status is seen before its end is
    recorded, so a test that read the record at once failed on a busy machine (2026-12-22)."""
    from cdexp import case

    until = time.monotonic() + seconds
    while True:
        lines = [json.loads(line) for line in (folder / case.RECORD).read_text(encoding="utf-8").splitlines(True)
                 if line.endswith("\n")]
        if any(e["event"] == "gui job ended" and e["job"] == job_id for e in lines) or time.monotonic() > until:
            return lines
        time.sleep(0.05)


@pytest.mark.skipif(sys.platform == "win32", reason="the stand-in PhotoRec is a shell script")
def test_a_failed_gui_carve_keeps_the_staging_leftover_warning(gui, tmp_path, monkeypatch):
    """Codex's third-candidate review (2026-12-17): a carve that failed and also left part of its staging folder (a
    copy of the input may be in it) said so only through log(), which a GUI job's final message, its error, then
    replaced: the job ended saying nothing of the copy left. The carve's error carries the warning now. A PhotoRec
    stand-in that exits 3, and a clean-up that leaves a synthetic path."""
    from cdexp import carve, cli as cli_module

    stand_in = tmp_path / "photorec"
    # 600 characters of its own output before it fails: the error's PhotoRec tail is long (Codex's review of 3e9b87e6:
    # the case record keeps 500 characters of a job's message)
    stand_in.write_text("#!/bin/sh\nprintf 'x%.0s' $(seq 600)\necho\nexit 3\n", encoding="utf-8")
    stand_in.chmod(0o700)
    # a long, valid nested cache path (Codex's review of a9fd9430): the staging folder's path alone near 500 characters
    deep = tmp_path.joinpath(*(["d" * 60] * 7), "cache")
    assert len(str(deep)) > 450
    monkeypatch.setattr(cli_module, "CACHE", deep)
    cli_module.main(["case", "open", str(tmp_path / "case")])
    monkeypatch.setattr(carve, "photorec", lambda path=None: str(stand_in))
    monkeypatch.setattr(carve, "version", lambda program: "7.2")
    real = carve.remove_tree
    monkeypatch.setattr(carve, "remove_tree", lambda path: real(path) or [f"{path}/input.raw: in use"])
    job = _run(gui, "history", "carve", {"out": str(tmp_path / "out"), "types": "jpg"}, label=False)
    assert job["status"] == "error", job
    assert "exited with status 3" in job["message"] and "not wholly removed" in job["message"], job["message"]
    assert "input.raw: in use" in job["message"]
    # and the case record's line for the job keeps the warning within its 500 characters
    record = _record_with_job_end(tmp_path / "case", job["id"])
    ended = [e for e in record if e["event"] == "gui job ended" and e["kind"] == "analysis"]
    # the fixed alert within the record's 500 characters, whatever the path's length; the path is in the job's message
    assert ended and "a copy of the input may be left" in ended[-1]["message"] \
        and "not wholly removed" in ended[-1]["message"], ended
    cli_module.main(["case", "close"])


@pytest.mark.skipif(sys.platform == "win32", reason="the stand-in PhotoRec is a shell script")
def test_a_cancelled_gui_carve_keeps_the_staging_leftover_warning(gui, tmp_path, monkeypatch):
    """Codex's third-candidate review (2026-12-17), the cancel path: a cancelled carve whose clean-up left a path must
    still say so in the job's final message, with the job cancelled."""
    from cdexp import carve, cli as cli_module

    stand_in = tmp_path / "photorec"
    stand_in.write_text("#!/bin/sh\nexec sleep 30\n", encoding="utf-8")             # one process, as PhotoRec is
    stand_in.chmod(0o700)
    monkeypatch.setattr(cli_module, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(carve, "photorec", lambda path=None: str(stand_in))
    monkeypatch.setattr(carve, "version", lambda program: "7.2")
    real = carve.remove_tree
    monkeypatch.setattr(carve, "remove_tree", lambda path: real(path) or [f"{path}/input.raw: in use"])
    job = gui.json("POST", "/api/disks/history/analysis/carve", {"out": str(tmp_path / "out"), "types": "jpg"},
                   expect=202)["job"]
    deadline = time.time() + 30
    while not any(p.name.startswith("cdexp-carve-") for p in (tmp_path / "cache" / "carve-staging").glob("*")) \
            and time.time() < deadline:
        time.sleep(0.1)
    time.sleep(1)                                                   # PhotoRec started
    gui.json("POST", f"/api/jobs/{job['id']}/cancel", {}, expect=200)
    done = gui.wait_job(job["id"], timeout=60)
    assert time.time() < deadline, "the cancel did not stop the stand-in PhotoRec"
    assert done["status"] == "cancelled", done                    # Codex's review of 3e9b87e6: cancelled, not error
    assert "not wholly removed" in done["message"] and "input.raw: in use" in done["message"], done["message"]


def test_a_jobs_progress_phase_is_read_from_its_progress_line():
    """The MCP server's list of notes it matched by their words (2026-12-19, item 3): a job's phase, its counts and
    bytes, which phase of how many, and the part (udf-history's partition), as fields (feature job-progress-phase),
    from the "checked/read N of M" lines; null for any other line."""
    from cdexp.gui import analysis, server

    assert "job-progress-phase" in server.FEATURES
    assert analysis.phase_of("checked 120 of 4000 free clusters (phase 1 of 2), 3 directories found") == {
        "name": "free clusters", "done": 120, "total": 4000, "bytes_done": None, "bytes_total": None, "phase": 1,
        "phases": 2, "part": None}
    second = analysis.phase_of("read 5 of 40 entries of the directories found (phase 2 of 2), 1200 of 9000 bytes")
    assert (second["name"], second["bytes_done"], second["bytes_total"], second["phase"]) == (
        "entries of the directories found", 1200, 9000, 2)
    udf = analysis.phase_of("read 10 of 200 blocks of partition 1 (phase 1 of 2): 4 file entries")
    assert (udf["name"], udf["part"], udf["phase"], udf["phases"]) == ("blocks", "partition 1", 1, 2)
    whole = analysis.phase_of("read 300 of 1000 bytes: 2 runs")
    assert (whole["bytes_done"], whole["bytes_total"], whole["phase"]) == (300, 1000, None)
    assert analysis.phase_of("opening the image /x.vmdk") is None


def test_a_jobs_chunks_not_decoded_are_counted_as_a_field():
    """The MCP server's list of notes it matched by their words (2026-12-19, item 7): it counted a job's notes saying
    "a record could not be decoded" (evtx.py's, per chunk, from any analysis that reads a log). The job's summary gives
    chunks_not_decoded; none, and the field is left out."""
    import time as _time

    from cdexp import evtx, ops
    from cdexp.gui.analysis import Analyses
    from cdexp.gui.jobs import JobManager
    from cdexp.gui.state import Library

    class App:
        jobs = JobManager()
        library = Library()

    def run(notes):
        def build(job, log):
            result = ops.Result("evtx", [("x", "x")], [], {})
            result.notes.extend(notes)
            return result
        analyses = Analyses(App())
        job = App.jobs.jobs[analyses._run("Event logs", "evtx", "d", "0", build)["job"]["id"]]
        for _ in range(300):
            if job.status != "running":
                break
            _time.sleep(0.01)
        assert job.status == "done", job.message
        return analyses.results[job.id].result.summary

    said = [f"System.evtx chunk 3: {evtx.UNDECODED_MARK} (ValueError); the records after it ...",
            f"Security.evtx chunk 9: {evtx.UNDECODED_MARK} (KeyError); the records after it ...", "another note"]
    assert run(said)["chunks_not_decoded"] == 2
    assert "chunks_not_decoded" not in run(["another note"])


def test_the_download_buttons_csv_has_a_bom_and_its_provenance_hashes_those_bytes(gui):
    """The engineering review's D-1001 (owner's choice 2026-12-20): a CSV the GUI's Download button saves starts with
    UTF-8's byte order mark, so Excel reads it (as the CLI's -o), asked for with bom=1; its provenance hashes those
    same bytes. Without the flag (the API's and the MCP server's downloads) nothing changes."""
    import hashlib

    job = _run(gui, "ntfs-slack", "index-slack", {"path": "/big"})
    plain = _saved(gui, job, "csv")
    ticket = gui.json("POST", f"/api/jobs/{job['id']}/result-ticket", {"format": "csv"}, expect=201)["ticket"]
    response, marked = gui.request("GET", f"/api/jobs/{job['id']}/result/download?ticket={ticket}&bom=1", token=False)
    assert response.status == 200 and marked == "\ufeff".encode() + plain and not plain.startswith(b"\xef\xbb\xbf")
    with_bom = gui.json("GET", f"/api/jobs/{job['id']}/result/provenance?format=csv&bom=1")
    without = gui.json("GET", f"/api/jobs/{job['id']}/result/provenance?format=csv")
    assert (with_bom["sha256"], with_bom["size"]) == (hashlib.sha256(marked).hexdigest(), len(marked))
    assert (without["sha256"], without["size"]) == (hashlib.sha256(plain).hexdigest(), len(plain))
    ticket = gui.json("POST", f"/api/jobs/{job['id']}/result-ticket", {"format": "json"}, expect=201)["ticket"]
    _, as_json = gui.request("GET", f"/api/jobs/{job['id']}/result/download?ticket={ticket}&bom=1", token=False)
    assert not as_json.startswith(b"\xef\xbb\xbf")                     # a CSV's only
