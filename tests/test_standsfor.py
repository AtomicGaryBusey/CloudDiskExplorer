"""A saved name that another program gave to another image while the GUI's server runs (standsfor.py)."""
import io
import json
import tarfile
from types import SimpleNamespace

import pytest

from cdexp import cli, standsfor
from test_gui import env, server, vol_url            # noqa: F401  (fixtures)

HOST = "https://store.example/disks/a.vhd"


def _tar(path, name, data):
    with tarfile.open(path, "w") as tar:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return path


def _save(name, url):
    cli.cmd_add(SimpleNamespace(name=name, url=str(url)))


@pytest.fixture
def two(tmp_path):
    return _tar(tmp_path / "one.tar", "a.txt", b"FIRST-IMAGE"), _tar(tmp_path / "two.tar", "b.txt", b"SECOND-IMAG")


def _bytes(server, name, expect=200):
    return server.json("GET", f"/api/disks/{name}/bytes?offset=512&length=11", expect=expect)


def _swapped(server, two):
    _save("s", two[0])
    first = _bytes(server, "s")
    cli.cmd_remove(SimpleNamespace(name="s"))
    _save("s", two[1])
    return first


def test_nothing_is_read_of_the_earlier_image_under_the_name_of_the_new_one(server, two):
    first = _swapped(server, two)
    for path in ("/api/disks/s", "/api/disks/s/source", "/api/disks/s/bytes?offset=512&length=11", vol_url("s", "0", "ls", path="/"),
                 "/api/disks/s/carve-plan"):
        assert server.json("GET", path, expect=409)["code"] == "disk_replaced", path
    assert server.json("POST", vol_url("s", "0", "index"), {}, expect=409)["code"] == "disk_replaced"
    assert server.json("GET", "/api/disks/s?refresh=1")["volumes"]
    assert _bytes(server, "s") != first
    label = server.json("GET", "/api/disks/s")["volumes"][0]["label"]
    job = server.json("POST", vol_url("s", label, "index"), {}, expect=202)["job"]["id"]
    assert server.wait_job(job)["status"] == "done"
    assert [e["name"] for e in server.json("GET", vol_url("s", label, "ls", path="/"))] == ["b.txt"]


def test_what_was_set_for_the_earlier_image_in_this_session_is_not_used_for_the_new_one(server, two):
    library = server.app.library
    _save("s", two[0])
    server.json("GET", "/api/disks/s")
    library.set_session_zone("s", None, "Asia/Tokyo")
    server.app._known_bad[("s", "0")] = {"/a.txt": "SET"}
    _save("s", two[1])
    server.json("GET", "/api/disks/s?refresh=1")
    assert "s" not in library.memory_zones
    assert ("s", "0") not in server.app._known_bad


def test_an_image_replaced_in_the_window_loses_the_zone_of_the_earlier_one(server, two):
    _save("s", two[0])
    server.app.library.set_session_zone("s", None, "Asia/Tokyo")
    server.json("POST", "/api/disks", {"name": "s", "url": str(two[0])}, expect=201)
    assert "s" in server.app.library.memory_zones               # the same image again
    server.json("POST", "/api/disks", {"name": "s", "url": str(two[1])}, expect=201)
    assert "s" not in server.app.library.memory_zones


def test_while_a_job_reads_the_earlier_image_a_refresh_refuses_too(server, two, monkeypatch):
    _swapped(server, two)
    held = server.app.library._disks["s"]
    with monkeypatch.context() as patch:
        patch.setattr(server.app.jobs, "list", lambda: [{"status": "running", "disk": "s"}])
        assert server.json("GET", "/api/disks/s?refresh=1", expect=409)["code"] == "disk_replaced"
        assert server.app.library._disks["s"] is held               # the job's disk was not closed under it
    assert server.json("GET", "/api/disks/s?refresh=1")["name"] == "s"


def test_an_image_opened_from_inside_the_earlier_one_is_refused_and_then_closed(server, two, tmp_path):
    outer = []
    for n, inner in enumerate(two):
        outer.append(_tar(tmp_path / f"outer{n}.tar", "in.tar", inner.read_bytes()))
    _save("s", outer[0])
    label = server.json("GET", "/api/disks/s")["volumes"][0]["label"]
    job = server.json("POST", vol_url("s", label, "index"), {}, expect=202)["job"]["id"]
    assert server.wait_job(job)["status"] == "done"
    opened = server.json("POST", vol_url("s", label, "open-inner"), {"path": "/in.tar"}, expect=201)["name"]
    assert _bytes(server, opened)
    _save("s", outer[1])
    assert _bytes(server, opened, expect=409)["code"] == "disk_replaced"
    with_job = [{"status": "running", "disk": opened}]
    jobs, server.app.jobs.list = server.app.jobs.list, lambda: with_job         # a job on the inner image holds the outer one
    try:
        assert server.json("GET", "/api/disks/s?refresh=1", expect=409)["code"] == "disk_replaced"
    finally:
        server.app.jobs.list = jobs
    server.json("GET", "/api/disks/s?refresh=1")
    assert server.json("GET", f"/api/disks/{opened}", expect=404)["code"] == "no_disk"


def test_results_of_the_earlier_image_say_so(server, two):
    _save("s", two[0])
    label = server.json("GET", "/api/disks/s")["volumes"][0]["label"]
    job = server.json("POST", vol_url("s", label, "index"), {}, expect=202)["job"]["id"]
    server.wait_job(job)
    job = server.json("POST", vol_url("s", label, "analysis/browser-profiles"), {}, expect=202)["job"]["id"]
    assert server.wait_job(job)["status"] == "done"

    def summary():
        return server.json("GET", f"/api/jobs/{job}/result")["summary"]
    assert "disk_replaced" not in summary()
    _save("s", two[1])
    for path in ("/api/info", "/api/disks/s?refresh=1"):            # before the new image is opened, and after
        server.json("GET", path)
        said = summary()
        assert said["disk_replaced"] is True and "given to another image since" in said["notes"][0]
    cli.cmd_remove(SimpleNamespace(name="s"))
    assert summary()["disk_replaced"] is True
    _save("s", two[0])
    assert "disk_replaced" not in summary()


def test_a_disk_removed_in_the_terminal_is_not_read_on(server, two):
    _save("s", two[0])
    _bytes(server, "s")
    cli.cmd_remove(SimpleNamespace(name="s"))
    assert _bytes(server, "s", expect=404)["code"] == "no_disk"


def test_a_change_while_the_disk_is_opened_is_seen(server, two, monkeypatch):
    _save("s", two[0])
    real = cli.open_any

    def slow(source, *args, **more):
        disk = real(source, *args, **more)
        _save("s", two[1])
        return disk
    with monkeypatch.context() as patch:
        patch.setattr(cli, "open_any", slow)
        server.app.library.disk("s")
    assert _bytes(server, "s", expect=409)["code"] == "disk_replaced"


def test_a_link_file_that_is_gone_is_no_sign_of_a_change(env, tmp_path):
    link = tmp_path / "a.sas"
    link.write_text(HOST + "?sig=1", encoding="utf-8")
    _save("s", f"@{link}")
    before = standsfor.of("s")
    link.write_text(HOST + "?sig=2&se=2027", encoding="utf-8")
    assert standsfor.of("s") == before
    link.write_text(HOST.replace("a.vhd", "b.vhd") + "?sig=2", encoding="utf-8")
    assert standsfor.of("s") != before
    link.unlink()
    with pytest.raises(standsfor.NotKnown):
        standsfor.of("s")


def test_where_it_is_not_known_the_open_disk_is_read_on(server, two, monkeypatch):
    _save("s", two[0])
    first = _bytes(server, "s")

    def unknown(source):
        raise standsfor.NotKnown("no file")
    with monkeypatch.context() as patch:
        patch.setattr(standsfor, "of", unknown)
        assert _bytes(server, "s") == first


@pytest.mark.parametrize("other", ["?sig=2", "?sv=1&SIG=3&se=9&sp=r", "?X-Amz-Signature=a&X-Amz-Date=b", "?X-Goog-Signature=q", ""])
def test_a_renewed_link_is_the_same_disk(env, other):
    assert standsfor.of(HOST + "?sig=1") == standsfor.of(HOST + other)
    assert standsfor.of(HOST + "?snapshot=A&sig=1") == standsfor.of(HOST + "?sig=7&snapshot=A")


@pytest.mark.parametrize("other", [HOST + "?snapshot=B", HOST, HOST + "?snapshot=A&versionId=1", HOST + "?snapshot=A&id=",
                                   HOST.replace("a.vhd", "A.vhd") + "?snapshot=A", HOST.replace("store", "other") + "?snapshot=A"])
def test_what_names_other_data_is_another_disk(env, other):
    assert standsfor.of(HOST + "?snapshot=A") != standsfor.of(other)


@pytest.mark.parametrize("source", ["chain:x+a", "inner:a#/d.vhd", "raw:a", "snapshot:1#a", "parents:/p#a", "md:x+a#0",
                                    "parts:a+x", "inner:snapshot:1#a#/d.vhd"])
def test_a_source_made_of_saved_disks_changes_with_each_of_them(env, two, source):
    _save("a", two[0])
    _save("x", two[0])
    _save("made", source)
    before = standsfor.of("made")
    assert standsfor.of("made") == before
    _save("a", two[1])
    assert standsfor.of("made") != before


def test_what_is_picked_from_a_source_is_part_of_it(env):
    for one, other in (("inner:a#/d.vhd", "inner:a#/e.vhd"), ("snapshot:1#a", "snapshot:2#a"), ("parents:/p#a", "parents:/q#a"),
                       ("md:a+b#0", "md:a+b#1"), ("md:a+b", "vg:a+b"), ("raw:a", "a"), ("chain:a+b", "chain:b+a")):
        assert standsfor.of(one) != standsfor.of(other)


def test_names_that_go_round_end(env, monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(cli, "_load_sources", lambda: {"a": "chain:b+b", "b": "chain:a+a"})
        with pytest.raises(standsfor.NotKnown):
            standsfor.of("a")


def test_an_azure_snapshot_is_the_same_disk_with_another_link(env, tmp_path, monkeypatch):
    state = tmp_path / "azure.json"
    state.write_text("{}", encoding="utf-8")
    held = {"s": {"snapshot": "/subscriptions/x/snapshots/one"}}
    _save("s", HOST + "?sig=1")
    with monkeypatch.context() as patch:
        patch.setattr(cli, "_azure_state_file", lambda: state)
        patch.setattr(cli, "_azure_state", lambda: json.loads(json.dumps(held)))
        before = standsfor.of("s")
        _save_raw = cli._load_sources()
        patch.setattr(cli, "_load_sources", lambda: {**_save_raw, "s": "https://md-other.example/x/abcd?sig=2"})
        assert standsfor.of("s") == before
        held["s"]["snapshot"] = "/subscriptions/x/snapshots/two"
        assert standsfor.of("s") != before


def test_a_google_snapshot_is_the_same_disk_through_another_reader(env):
    one = "gcp://case-42/europe-west1-b/reader-one/evidence?snapshot=1"
    from cdexp import gcp

    assert gcp.parse_full(one)[4] == "1"
    assert standsfor.of(one) == standsfor.of(one.replace("reader-one", "reader-two"))
    assert standsfor.of(one) != standsfor.of(one.replace("snapshot=1", "snapshot=2"))
