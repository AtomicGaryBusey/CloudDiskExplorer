"""`cdexp containers` (cdexp/containers.py). containers-classic.img.xz and containers-containerd.img.xz are volumes that Docker 29.1,
Podman 4.9 and containerd 2.2 wrote, copied while their containers ran; the .json.xz beside each is what the engines said of
themselves then (tests/fixtures/make-containers.sh). The rest is on an index built here."""

import json
import lzma
import sqlite3
import types
from pathlib import Path

import pytest

from cdexp import cli, containers, files, limits
from cdexp.index import Index
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"
OWN, SECRET = "/var/lib/docker", "not-a-real-one"


# -- volumes that the engines wrote ------------------------------------------------------------------------------------------

@pytest.fixture(scope="module", params=["classic", "containerd"])
def real(request, tmp_path_factory):
    """(which, its image, its rows, what the engines said)"""
    folder = tmp_path_factory.mktemp(request.param)
    image = folder / "c.img"
    image.write_bytes(lzma.decompress((FIXTURES / f"containers-{request.param}.img.xz").read_bytes()))
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(cli, "CACHE", folder / "cache")
        patch.setattr(cli, "CONFIG", folder / "config")
        cli.main(["containers", str(image), "--format", "json", "-o", str(folder / "rows")])
    rows = [json.loads(line) for line in (folder / "rows").read_text(encoding="utf-8").splitlines()]
    said = json.loads(lzma.decompress((FIXTURES / f"containers-{request.param}.json.xz").read_bytes()))
    return request.param, image, rows, said


def _of(rows, engine, record):
    return [r for r in rows if (r["engine"], r["record"]) == (engine, record)]


def _time(text):
    return None if text.startswith("0001") else text


def test_docker_containers_are_as_docker_says(real):
    which, _, rows, said = real
    found = {r["id"]: r for r in _of(rows, "docker", "container")}
    assert set(found) == {c["Id"] for c in said["docker"]} and len(found) == 8
    for c in said["docker"]:
        row, state, host = found[c["Id"]], c["State"], c["HostConfig"]
        assert (row["name"], row["image"], row["image_id"], row["state"]) == (c["Name"][1:], c["Config"]["Image"], c["Image"], state["Status"])
        assert (row["created"], row["started"], row["finished"]) == (c["Created"], _time(state["StartedAt"]), _time(state["FinishedAt"]))
        assert row["exit_code"] == (state["ExitCode"] if _time(state["FinishedAt"]) else None)
        assert row["privileged"] == ("yes" if host["Privileged"] else "no")
        assert (row["cap_add"] or "").split("; ") == (host["CapAdd"] or [""])
        assert (row["mounts"] or "").count(" -> ") == len(c["Mounts"]) and all(m["Destination"] in row["mounts"] for m in c["Mounts"])
        assert {v.partition(" ")[0] for v in row["env_names"].split("; ")} == {v.partition("=")[0] for v in c["Config"]["Env"]}
        assert {n.partition(" ")[0] for n in row["network"].split("; ")} == set(c["NetworkSettings"]["Networks"])
        if which == "classic":
            assert row["upper_path"] == c["GraphDriver"]["Data"]["UpperDir"]
        assert row["log_path"] == (c["LogPath"] or row["log_path"])


def test_the_running_and_the_powerful(real):
    _, _, rows, _ = real
    found = {r["name"]: r for r in _of(rows, "docker", "container")}
    web, powerful = found["web"], found["powerful"]
    assert web["ports"] == "127.0.0.1:8081 -> 8080/tcp; *:9000 -> 9000/udp; *:9001 -> 9001/udp"
    assert "bind /srv/share -> /mnt/share (read-only)" in web["mounts"] and web["restart"] == "unless-stopped"
    assert "DB_PASSWORD (has a value)" in web["env_names"] and "EMPTY (empty)" in web["env_names"]
    assert web["labels"] == "api_token=(not shown); org.example.title=app; tier=front"
    assert "recorded as running: no stop was written" in web["note"]
    assert powerful["namespaces"] == "network=host; pid=host" and powerful["privileged"] == "yes"
    assert "bind / -> /host" in powerful["mounts"] and "bind /var/run/docker.sock -> /var/run/docker.sock" in powerful["mounts"]
    assert found["held"]["state"] == "paused" and found["held"]["restart"] == "on-failure, 5 times at most"
    assert found["never"]["log_path"] is None and found["local"]["log_path"].endswith("/local-logs/container.log")
    assert "log driver none, which keeps no file here" in found["silent"]["note"]


def test_what_a_container_wrote_is_in_its_upper_folder(real, capfdbinary):
    _, image, rows, _ = real
    writer = next(r for r in _of(rows, "docker", "container") if r["name"] == "writer")
    capfdbinary.readouterr()
    cli.main(["cat", str(image), writer["upper_path"] + "/etc/added.txt"])
    assert capfdbinary.readouterr().out == b"written in the container\n"


def test_images_volumes_and_leftovers(real):
    which, _, rows, said = real
    assert {r["name"] for r in _of(rows, "docker", "volume")} == {v["Name"] for v in said["volumes"]}
    if which == "classic":
        images = {r["id"]: r for r in _of(rows, "docker", "image")}
        assert {"sha256:" + i for i in images} == {i["Id"] for i in said["images"]}
        assert {r["name"] for r in images.values()} == {"example/app:1", "example/app:latest"}
        assert all("changed since" not in r["note"] for r in images.values())
        assert {(r["engine"], r["source"].replace(r["id"], r["id"][0])) for r in rows if r["record"] == "leftover"} == {
            ("docker", OWN + "/containers/e"), ("docker", OWN + "/volumes/l"),
            ("docker", OWN + "/overlay2/f"), ("podman", "/var/lib/containers/storage/overlay/d")}
    else:
        assert {(r["name"], r["id"]) for r in _of(rows, "containerd", "image") if "namespace moby" in r["note"]} == {
            (f"docker.io/{t}", i["Id"]) for i in said["images"] for t in i["RepoTags"]}
        assert [r["source"] for r in rows if r["record"] == "leftover"] == [
            "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/999"]
    assert not any("NOT READ" in (r["note"] or "") for r in rows)


def test_podman_is_as_podman_says(real):
    which, _, rows, said = real
    if which != "classic":
        assert not _of(rows, "podman", "container")
        return
    found = {r["id"]: r for r in _of(rows, "podman", "container")}
    assert set(found) == {c["Id"] for c in said["podman"]} and len(found) == 5
    for c in said["podman"]:
        row, state = found[c["Id"]], c["State"]
        assert (row["name"], row["state"], row["image"]) == (c["Name"], state["Status"], c["ImageName"])
        assert (row["started"], row["finished"]) == (_time(state["StartedAt"]), _time(state["FinishedAt"]))
        assert row["exit_code"] == (state["ExitCode"] if _time(state["FinishedAt"]) else None)
        assert row["upper_path"] == c["GraphDriver"]["Data"]["UpperDir"] and row["privileged"] == ("yes" if c["HostConfig"]["Privileged"] else "no")
    by = {r["name"]: r for r in found.values()}
    assert by["pweb"]["ports"] == "*:8085 -> 8080/tcp" and by["pweb"]["cap_add"] == "NET_ADMIN" and by["pweb"]["restart"] == "always"
    assert "bind /srv/share -> /mnt/share (read-only); volume poddata -> /data" == by["pweb"]["mounts"] and "secrets apppass" in by["pweb"]["note"]
    assert "recorded as running: no stop was written" in by["pweb"]["note"] and "running" not in (by["pfailed"]["note"] or "")
    assert by["ppowerful"]["namespaces"] == "pid=host; network=host"
    pod, = _of(rows, "podman", "pod")
    assert pod["name"] == "both" and f"in pod {pod['id']}" in by["inpod"]["note"]
    assert {"poddata"} < {r["name"] for r in _of(rows, "podman", "volume")}


def test_containerd_itself(real):
    which, _, rows, said = real
    if which != "containerd":
        pytest.skip("the volume of Docker's own store has no container that was made with ctr")
    row = next(r for r in _of(rows, "containerd", "container") if r["id"] == "byhand")
    assert row["created"] == said["ctr"]["CreatedAt"] and row["image"] == said["ctr"]["Image"]
    assert "owner=example" in row["labels"] and "DB_PASSWORD (has a value)" in row["env_names"] and row["upper_path"].endswith("/fs")
    assert "whether it ran is not kept here" in row["note"] and row["state"] is None


def test_no_value_and_no_login_is_shown(real):
    _, _, rows, _ = real
    assert SECRET not in json.dumps(rows) and "bm90" not in json.dumps(rows)
    assert {(r["name"], "stored in the file" in r["note"]) for r in rows if r["record"] == "login"} == {
        ("registry.example.org", True), ("other.example.org", False)}


def test_the_api_gives_the_same(real, server):  # noqa: F811
    _, image, rows, _ = real
    server.json("POST", "/api/disks", {"name": "c", "url": str(image)}, expect=201)
    label = server.json("GET", "/api/disks/c")["volumes"][0]["label"]
    cli.main(["index", "c", "-v", label])
    job = server.json("POST", vol_url("c", label, "analysis/containers"), {}, expect=202)["job"]
    done = server.wait_job(job["id"])
    assert done["status"] == "done", done
    page = server.json("GET", f"/api/jobs/{job['id']}/result?limit=500")
    assert [r["id"] for r in page["rows"]] == [r["id"] for r in rows]
    server.json("POST", vol_url("c", label, "analysis/containers"), {"root": ["lxc:/x"]}, expect=400)


def test_what_is_not_read_is_said(real, capsys):
    which, image, rows, _ = real
    cli.main(["containers", str(image)])
    assert "not read: Kubernetes' own records" in capsys.readouterr().err
    assert any("freed page(s)" in (r["note"] or "") for r in rows if r["record"] == "store")


# -- made here --------------------------------------------------------------------------------------------------------------

def _find(tmp_path, monkeypatch, contents, links=(), folders=(), roots=()):
    dirs = set(folders)
    for path in [*contents, *(link for link, _ in links), *folders]:
        parts = path.strip("/").split("/")
        dirs.update("/" + "/".join(parts[:n]) for n in range(1, len(parts)))
    rows = [("/", None, "", "dir", 0, 1, 0)]
    for path in sorted(dirs):
        rows.append((path, path.rsplit("/", 1)[0] or "/", path.rsplit("/", 1)[1], "dir", 0, 2 + len(rows), 0))
    for path, data in contents.items():
        rows.append((path, path.rsplit("/", 1)[0] or "/", path.rsplit("/", 1)[1], "file", len(data), 2 + len(rows), 0))
    for path, target in links:
        rows.append((path, path.rsplit("/", 1)[0] or "/", path.rsplit("/", 1)[1], "symlink", 0, 2 + len(rows), 0, None, None, None, None, None, None, target))
    index = Index(tmp_path / f"i{len(list(tmp_path.iterdir()))}")
    index._reset()
    index._insert(rows)
    index._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    monkeypatch.setattr(files, "open_entry", lambda volume, row, **_: (__import__("io").BytesIO(contents[row["path"]]), [], 512))
    return containers.find(types.SimpleNamespace(fs_type="ext"), None, index, roots)


def _bolt(tree):
    """A bolt database of one leaf, the buckets of `tree` inside their values."""
    import test_bolt

    def items(held):
        return [(k, test_bolt.inline(items(v)), True) if isinstance(v, dict) else (k, v) for k, v in held.items()]
    return test_bolt.make({3: test_bolt.leaf(3, items(tree))})


def _json(value):
    return json.dumps(value).encode()


def _docker(at=OWN, ident="a" * 64, host=None, **config):
    return {f"{at}/containers/{ident}/config.v2.json": _json({"ID": ident, "Name": "/one", "Driver": "overlay2", **config}),
            f"{at}/containers/{ident}/hostconfig.json": _json(host or {"Privileged": False})}


def test_a_store_is_found_where_the_configuration_says(tmp_path, monkeypatch):
    contents = {"/etc/docker/daemon.json": _json({"data-root": "/srv/link/docker"}), **_docker("/data/docker"),
                "/etc/containers/storage.conf": b'[storage]\ngraphroot = "/data/podman"\n', "/data/podman/overlay-layers/layers.json": b"[]",
                "/etc/containerd/config.toml": b'root = "/gone/containerd"\n', "/data/given/containers/x": b"",
                "/etc/systemd/system/docker.service.d/own.conf": b"# --data-root /commented\nExecStart=/usr/bin/dockerd -H fd:// --data-root \\\n   /data/unit\n",
                "/data/unit/volumes/x": b"", "/home/ann/.local/share/docker/image/x": b""}
    rows, _ = _find(tmp_path, monkeypatch, contents, links=[("/srv/link", "/data")], roots=[("docker", "/data/given")])
    stores = {(r["engine"], r["store"]): r for r in rows if r["record"] == "store"}
    assert set(stores) == {("docker", "/data/docker"), ("docker", "/data/unit"), ("docker", "/home/ann/.local/share/docker"),
                           ("docker", "/data/given"), ("podman", "/data/podman"), ("containerd", "/gone/containerd")}
    assert stores["docker", "/data/docker"]["named_by"] == "data-root in /etc/docker/daemon.json"
    assert "not on this volume" in stores["containerd", "/gone/containerd"]["note"]
    assert [r["store"] for r in rows if r["record"] == "container"] == ["/data/docker"]


def test_a_containerd_store_is_found_where_an_imported_file_says(tmp_path, monkeypatch):
    def root(name, *imports):
        return f'imports = {json.dumps(imports)}\nroot = "/data/{name}"\n'.encode()
    contents = {"/etc/containerd/config.toml": root("main", "own/*.toml", "/srv/*/[^b]?.toml", "../alone.toml", "gone.toml", "config.toml"),
                "/etc/containerd/own/a.toml": root("a", "deep.toml"), "/etc/containerd/own/deep.toml": root("deep", "../config.toml"),
                "/etc/containerd/own/a.conf": root("not-toml"), "/etc/containerd/own/sub/b.toml": root("below"),
                "/srv/x/c1.toml": root("c1"), "/srv/y/b1.toml": root("b1"), "/srv/y/c22.toml": root("c22"), "/etc/alone.toml": b'root = "/data/alone"\nimports = 5\n',
                "/etc/containerd/conf.d/z.toml": root("dropped-in", 7)}
    rows, notes = _find(tmp_path, monkeypatch, contents)
    stores = {r["store"]: r["named_by"] for r in rows if r["record"] == "store"}
    assert stores == {"/data/main": "root in /etc/containerd/config.toml", "/data/a": "root in /etc/containerd/own/a.toml",
                      "/data/deep": "root in /etc/containerd/own/deep.toml", "/data/c1": "root in /srv/x/c1.toml", "/data/alone": "root in /etc/alone.toml",
                      "/data/dropped-in": "root in /etc/containerd/conf.d/z.toml"}
    assert not any("TOML" in note or "NOT READ" in note for note in notes), notes          # two that import each other are each read once


@pytest.mark.parametrize("pattern, takes, leaves", [
    ("*.toml", ["a.toml", ".toml", "a\nb.toml"], ["a.tom", "a.toml~", "a.TOML"]), ("[!b]*", ["!x", "bx", "b"], ["ax"]), ("[^b]*", ["!x", "ax"], ["bx", ""]),
    (r"\b*", ["bx"], [r"\bx", "ax"]), (r"[\]a-c]?", ["]x", "bx"], [r"\x", "-x", "d1"]), ("[c-a]*", [], ["b", "-"]), ("[^c-a]x", ["bx"], ["x"]),
    ("a*b*c", ["abc", "axbxbc", "abcc"], ["acb", "ab"]), (r"a\*", ["a*"], ["ab", r"a\*"]), ("[a^]", ["^", "a"], ["b"]), ("a.c", ["a.c"], ["abc"]),
    ("**", ["", "x"], []), ("[c-ax]", ["x"], ["b"]), (r"[\[\-&&~~||\^]", ["[", "-", "&", "~", "|", "^"], ["a", "\\"]), ("*a", ["a", "aba"], ["ab"])])
def test_a_pattern_is_read_by_gos_rules(pattern, takes, leaves):
    rule = containers._go_match(pattern)
    assert [name for name in takes if not rule.fullmatch(name)] == [] and [name for name in leaves if rule.fullmatch(name)] == []


@pytest.mark.parametrize("sign", ["[aaaaaaaa]", "[aa-zb-ya]", "[^bb]", "?"])
def test_a_pattern_is_tried_in_one_way_only(sign):
    """A name that does not fit took eight ways to the power of fifteen."""
    for pattern in (sign * 15 + "x*", "*" + sign * 15 + "x", (sign + "*") * 8 + "x"):
        assert not containers._go_match(pattern).fullmatch("a" * 200 + "y")


def test_a_pattern_that_go_refuses_or_that_is_made_slow_is_said(tmp_path, monkeypatch):
    for wrong in ("[", "[a", "[]a]", "[-a]", "[a-]", "[a--]", "a\\", "[^", "[a-", "[\\"):
        assert containers._go_match(wrong) is None, wrong
    named = ["own/[a*.toml", "own/" + "*a" * 17, "own/*" + "/x" * 3000, "own/[!b]*.toml", "s*b/deep/plain.toml"]
    contents = {"/etc/containerd/config.toml": f"imports = [\n{''.join(json.dumps(n)[:1000] + (chr(34) if len(n) > 998 else '') + ',' + chr(10) for n in named)}]\n".encode(),
                "/etc/containerd/own/b.toml": b'root = "/data/b"\n', "/etc/containerd/sub/deep/plain.toml": b'root = "/data/plain"\n'}
    monkeypatch.setattr(containers, "MAX_PATH", 900)
    rows, notes = _find(tmp_path, monkeypatch, contents)
    assert sum("NOT READ" in note for note in notes) == 2 and sum("no pattern that containerd takes" in note for note in notes) == 1, notes
    assert [r["store"] for r in rows if r["record"] == "store"] == ["/data/b", "/data/plain"]


def test_imports_made_to_be_many_have_a_limit_and_it_is_said(tmp_path, monkeypatch):
    monkeypatch.setattr(containers, "MAX_STORES", 3)
    contents = {"/etc/containerd/config.toml": b'imports = ["many/*.toml"]\n'} | {f"/etc/containerd/many/{n}.toml": b"version = 2\n" for n in range(5)}
    _, notes = _find(tmp_path, monkeypatch, contents)
    assert any("/etc/containerd/many/*.toml: names 5 places, of which the first 3 are looked in" in note for note in notes), notes


def test_a_store_of_remapped_users_is_one_of_its_own(tmp_path, monkeypatch):
    rows, _ = _find(tmp_path, monkeypatch, _docker(OWN + "/100000.100000"))
    row, = [r for r in rows if r["record"] == "container"]
    assert row["store"] == OWN + "/100000.100000"


@pytest.mark.parametrize("target", ["/data/docker", "../../data/docker", "../.././data/x/../docker"])
def test_a_link_to_a_store_is_followed_from_where_it_is(tmp_path, monkeypatch, target):
    rows, _ = _find(tmp_path, monkeypatch, {**_docker("/data/docker"), "/data/x/y": b""}, links=[(OWN, target)])
    assert {r["store"] for r in rows} == {"/data/docker"}


def test_links_are_followed_as_the_engines_and_systemd_follow_them(tmp_path, monkeypatch):
    """Only plain files and folders were listed: a container's folder or a drop-in that is a link was left out with no word."""
    ident, gone, unit = "b" * 64, "c" * 64, "/etc/systemd/system/docker.service.d"
    moved = {path.replace(OWN + "/containers", "/srv/moved"): data for path, data in _docker(ident=ident).items()}
    rows, notes = _find(tmp_path, monkeypatch, {**_docker(), **moved, "/data/unit/volumes/x": b"", "/opt/own.conf": b"ExecStart=/usr/bin/dockerd -g /data/unit\n"},
                        links=[(f"{OWN}/containers/{ident}", f"/srv/moved/{ident}"), (f"{OWN}/containers/{gone}", "/not/here"),
                               (f"{unit}/own.conf", "/opt/own.conf"), (f"{unit}/off.conf", "/dev/null"), (f"{OWN}/containers/{'d' * 64}", "/dev/null")])
    assert {r["id"]: r["name"] for r in rows if r["record"] == "container"} == {"a" * 64: "one", ident: "one"}
    assert "/data/unit" in {r["store"] for r in rows if r["record"] == "store"}
    assert [n for n in notes if "a link that leads to nothing" in n] == [
        f"{OWN}/containers/{one}: a link that leads to nothing on this volume: not read" for one in (gone, "d" * 64)]


def test_stores_past_the_limit_are_said(tmp_path, monkeypatch):
    monkeypatch.setattr(containers, "MAX_STORES", 2)
    contents = {f"/data/{n}/containers/x": b"" for n in "abc"}
    rows, notes = _find(tmp_path, monkeypatch, contents, roots=[("docker", f"/data/{n}") for n in "aabc"])
    assert {r["store"] for r in rows if r["record"] == "store"} == {"/data/a", "/data/b"}
    assert list(notes) == ["more than 2 stores: /data/c, and any named after it, is NOT READ"]


def test_places_that_are_not_there_count_too_and_the_usual_ones_come_first(tmp_path, monkeypatch):
    """A unit of 16 MiB names a million places: each was looked up and gave a row (the commit security review of 78c17922)."""
    monkeypatch.setattr(containers, "MAX_STORES", 4)
    unit = "ExecStart=/usr/bin/dockerd " + "--data-root /gone/a " * 50 + " ".join(f"--data-root /gone/{n}" for n in range(20))
    rows, notes = _find(tmp_path, monkeypatch, {**_docker(), "/data/x/containers/x": b"", "/etc/systemd/system/docker.service": unit.encode()},
                        roots=[("docker", "/data/x")])
    stores = [r["store"] for r in rows if r["record"] == "store"]
    assert {OWN, "/data/x"} <= set(stores) and len(stores) == 4 and stores.count("/gone/a") == 1
    assert any("names 21 places, of which the first 4 are looked in" in n for n in notes) and any(n.startswith("more than 4 stores") for n in notes)


def test_a_path_longer_than_linux_takes_is_not_looked_up(tmp_path, monkeypatch):
    import time

    long, began = "/a" * 4_000_000, time.process_time()
    rows, notes = _find(tmp_path, monkeypatch, {**_docker(), "/etc/docker/daemon.json": _json({"data-root": long})})
    assert [r["store"] for r in rows if r["record"] == "store"] == [OWN]
    assert any("8000000 characters" in n and len(n) < 600 for n in notes) and time.process_time() - began < 10


def test_one_large_file_named_many_times_is_read_within_a_budget(tmp_path, monkeypatch):
    import base64

    ident, top = "a" * 64, "/var/lib/containers/storage/overlay-images"
    config = _json({"config": {"Labels": {"a": "x" * 1000}}})
    own = f"{top}/{ident}/=" + base64.b64encode(f"sha256:{ident}".encode()).decode()
    contents = {f"{top}/images.json": _json([{"id": ident, "names": ["n"]}] * 50), own: config, "/var/lib/containers/storage/overlay-layers/layers.json": b"[]"}
    monkeypatch.setattr(containers, "MAX_READ", {**containers.MAX_READ, "a store": len(contents[f"{top}/images.json"]) + 2 + 3 * len(config)})
    rows, notes = _find(tmp_path, monkeypatch, contents)
    images = [r for r in rows if r["record"] == "image"]
    assert len(images) == 50 and sum(r["source"] == own for r in images) == 3
    assert len([n for n in notes if "the rest is NOT READ" in n]) == 1
    assert next(r for r in rows if r["record"] == "store")["note"].startswith("NOT READ WHOLE")


def test_an_error_is_told_and_its_text_is_not(tmp_path, monkeypatch):
    rows, _ = _find(tmp_path, monkeypatch, _docker(Path="/bin/x", Args=["Tr0ub4 dor", "hunter22"], Config={"Env": ["K=val77"]},
                                                   State={"Error": 'exec: "Tr0ub4 dor": hunter22 val77 not found'}))
    row, = [r for r in rows if r["record"] == "container"]
    assert "an error is recorded, not shown" in row["note"] and not any(s in json.dumps(row) for s in ("Tr0ub4", "hunter22", "val77"))


def test_an_image_is_read_once_for_its_settings_and_its_digest(tmp_path, monkeypatch):
    """Read a second time, past the budget, a changed one was not said to be changed."""
    raw, ident = _json({"config": {}}), "9" * 64
    monkeypatch.setattr(containers, "MAX_READ", {**containers.MAX_READ, "the configuration": 0, "a store": len(raw)})
    rows, _ = _find(tmp_path, monkeypatch, {f"{OWN}/image/overlay2/imagedb/content/sha256/{ident}": raw})
    row, = [r for r in rows if r["record"] == "image"]
    assert "changed since it was stored, or damaged" in row["note"]


def test_databases_count_against_the_budget_and_snapshots_against_the_limit(tmp_path, monkeypatch):
    top = "/var/lib/containerd"
    raw = _bolt({b"v1": {b"snapshots": {f"k{n}".encode(): {b"id": bytes([n])} for n in range(1, 4)}}})
    contents = {f"{top}/io.containerd.snapshotter.v1.{n}/metadata.db": raw for n in ("a", "b", "c")}
    with monkeypatch.context() as patch:
        patch.setattr(containers, "MAX_READ", {**containers.MAX_READ, "a store": 2 * len(raw)})
        _, notes = _find(tmp_path, monkeypatch, contents)
    assert any(n.startswith(top) and "the rest is NOT READ" in n for n in notes)
    monkeypatch.setattr(containers, "MAX_OBJECTS", 5)
    _, notes = _find(tmp_path, monkeypatch, contents)
    assert any("more than 5 snapshots in the store" in n for n in notes)


def test_homes_put_into_a_path_do_not_make_it_too_long(tmp_path, monkeypatch):
    conf = b'[storage]\nrootless_storage_path = "' + b"$HOME" * 150 + b'"\n'
    _, notes = _find(tmp_path, monkeypatch, {**_docker(), "/etc/containers/storage.conf": conf, f"/home/{'a' * 40}/x": b"", "/home/bob/x": b""})
    assert len([n for n in notes if "home folder(s) in it the path is over" in n]) == 1 and all(len(n) < 600 for n in notes)


def test_a_file_that_gives_more_than_its_size_is_not_read(tmp_path, monkeypatch):
    monkeypatch.setattr(containers, "MAX_SETTINGS", 1000)
    given = []

    def stream(volume, disk, row, **_):
        for _ in range(100):
            given.append(1)
            yield b" " * 300
    with monkeypatch.context() as patch:
        notes = []
        patch.setattr(files, "stream", stream)
        disk = containers._Disk(None, None, None, notes)
        patch.setattr(disk, "resolve", lambda path: {"path": path, "kind": "file", "size": 5})
        assert disk.read("/x", 1000) is None
        assert len(given) == 4 and "though it is recorded as" in notes[0]


def test_logins_and_rows_have_one_limit_for_all_homes(tmp_path, monkeypatch):
    monkeypatch.setattr(containers, "MAX_OBJECTS", 5)
    held = _json({"auths": {f"r{n}.example": {"auth": "eA=="} for n in range(4)}})
    contents = {f"/home/{name}/.docker/config.json": held for name in ("alice", "ann", "bob")}
    rows, notes = _find(tmp_path, monkeypatch, contents, links=[("/home/again", "/home/ann")])
    assert len([r for r in rows if r["record"] == "login"]) == 5 and any("more than 5 logins kept" in n for n in notes)
    monkeypatch.setattr(containers, "MAX_OBJECTS", 100)
    rows, _ = _find(tmp_path, monkeypatch, contents, links=[("/home/again", "/home/ann")])
    assert len([r for r in rows if r["record"] == "login"]) == 12           # and the home that is a link gives none again
    monkeypatch.setattr(containers, "MAX_ROWS", 3)
    rows, notes = _find(tmp_path, monkeypatch, {**contents, **_docker()})
    assert len([r for r in rows if r["record"] != "store"]) == 3 and [n for n in notes if "more than 3 rows" in n] == [f"more than 3 rows, or {containers.MAX_TEXT} characters in them: the rest are NOT GIVEN"]
    assert [r["store"] for r in rows if r["record"] == "store"] == [OWN]


def test_one_image_named_again_and_again_does_not_fill_the_memory(tmp_path, monkeypatch):
    """Each row kept its own copy of all that the image's settings say (the commit security review of 86c93921)."""
    top, ident = "/var/lib/containers/storage", "9" * 64
    own = f"{top}/overlay-images/{ident}/=" + __import__("base64").b64encode(f"sha256:{ident}".encode()).decode()
    contents = {f"{top}/overlay-layers/layers.json": b"[]", f"{top}/overlay-images/images.json": _json([{"id": ident, "names": ["app"]}] * 500),
                own: _json({"config": {"Labels": {f"k{n}": "x" * 1000 for n in range(20)}}})}
    monkeypatch.setattr(containers, "MAX_TEXT", 200_000)
    rows, notes = _find(tmp_path, monkeypatch, contents)
    assert 9 <= len([r for r in rows if r["record"] == "image"]) <= 11 and len([n for n in notes if "200000 characters in them" in n]) == 1
    store, = [r for r in rows if r["record"] == "store"]
    assert store["store"] == top and "NOT READ WHOLE" in store["note"]


def test_what_the_engines_show_and_the_rows_did_not_say(tmp_path, monkeypatch):
    """The differences found beside real Docker and Podman: a command that was not found leaves 127 and no end; an empty store; no images."""
    never = {"State": {"ExitCode": 127, "StartedAt": "0001-01-01T00:00:00Z", "FinishedAt": "0001-01-01T00:00:00Z"}}
    rows, _ = _find(tmp_path, monkeypatch, _docker(**never), folders=["/var/lib/containers/storage/overlay-layers"])
    assert [r["exit_code"] for r in rows if r["record"] == "container"] == [127]
    notes = {r["engine"]: r["note"] for r in rows if r["record"] == "store"}
    assert "empty: no container" in notes["podman"] and "empty" not in notes["docker"] and "namespace moby" in notes["docker"]
    never["State"]["ExitCode"] = 0
    rows, _ = _find(tmp_path, monkeypatch, {**_docker(**never), OWN + "/image/overlay2/x": b""})
    assert [r["exit_code"] for r in rows if r["record"] == "container"] == [None]
    assert "namespace moby" not in next(r["note"] for r in rows if r["record"] == "store")


def test_places_that_many_drop_ins_name_have_a_limit_in_all(tmp_path, monkeypatch):
    """Each name of a store was looked for in a list of all before it (the commit security review of 7633af85)."""
    unit = "[Service]\nExecStart=\nExecStart=/usr/bin/dockerd --data-root /data/%d --data-root /var/lib/docker\n"
    ins = {f"/etc/systemd/system/docker.service.d/{n:04}.conf": (unit % (n % 3)).encode() for n in range(40)}
    monkeypatch.setattr(containers, "MAX_PLACES", 30)
    monkeypatch.setattr(containers, "MAX_SHOWN", 5)
    rows, notes = _find(tmp_path, monkeypatch, {**_docker(), **ins, "/data/1/image/x": b""})
    own = next(r for r in rows if r["record"] == "store" and r["store"] == OWN)
    assert own["named_by"].startswith("a usual place; the daemon's options in /etc/systemd/system/docker.service.d/0000.conf") and own["named_by"].endswith("at least 11 more")
    assert "/data/1" in {r["store"] for r in rows if r["record"] == "store"}
    assert len([n for n in notes if "of which the first 0 are looked in" in n]) == 25


def test_storage_drivers_that_are_none_take_no_real_ones_place(tmp_path, monkeypatch):
    many = {f"{OWN}/image/a{n:03}/x": b"" for n in range(60)}
    contents = {**_docker(), **many, OWN + "/image/overlay2/imagedb/content/sha256/" + "7" * 64: b"{}"}
    asked = []
    children = containers._Disk.children
    monkeypatch.setattr(containers._Disk, "children", lambda self, path, *a, **k: asked.append(path) or children(self, path, *a, **k))
    rows, notes = _find(tmp_path, monkeypatch, contents)
    assert ["7" * 64] == [r["id"] for r in rows if r["record"] == "image"] and asked.count(OWN + "/containers") == 1
    assert any("more than 16 storage drivers" in n for n in notes) and not any(r["record"] == "leftover" for r in rows)


@pytest.mark.parametrize("layers,links", [(60, 0), (3, 1)], ids=["entries", "a link, which costs more"])
def test_entries_gone_through_have_a_limit_in_all(tmp_path, monkeypatch, layers, links):
    monkeypatch.setattr(containers, "MAX_LISTED", 50)
    contents = {**_docker(), **{f"{OWN}/image/overlay2/layerdb/sha256/{n:064x}/x": b"" for n in range(layers)}, f"{OWN}/overlay2/{1:064x}/diff/x": b""}
    rows, notes = _find(tmp_path, monkeypatch, contents, links=[(f"{OWN}/containers/z", f"{OWN}/containers/" + "a" * 64)] * links)
    assert any("entries were gone through before it" in n for n in notes) and not any(r["record"] == "leftover" for r in rows)
    assert "a" * 64 in [r["id"] for r in rows if r["record"] == "container"]
    monkeypatch.setattr(containers, "MAX_LISTED", 5000)
    assert any(r["record"] == "leftover" for r in _find(tmp_path, monkeypatch, contents)[0])


def test_a_databases_rows_have_a_limit_and_only_what_is_used_is_kept(tmp_path, monkeypatch):
    from cdexp import browsers
    raw = _podman_db([(c * 64, '{"name": "%s"}' % c, "{}") for c in "abcde"])
    kept, rows_of = [], browsers._rows
    monkeypatch.setattr(browsers, "_rows", lambda *a: kept.extend(found := rows_of(*a)) or found)
    monkeypatch.setattr(containers, "MAX_OBJECTS", 3)
    contents = {"/var/lib/containers/storage/db.sql": raw, "/var/lib/containers/storage/overlay-layers/layers.json": b"[]",
                "/var/lib/containers/storage/overlay/" + "1" * 64 + "/diff/x": b""}
    rows, notes = _find(tmp_path, monkeypatch, contents)
    assert len([r for r in rows if r["record"] == "container"]) == 3 and any("only the first 3 rows read" in n for n in notes)
    assert {frozenset(row) for row in kept} == {frozenset(("ID", "JSON"))} and not any(r["record"] == "leftover" for r in rows)


def test_a_databases_records_are_read_one_at_a_time_and_none_over_the_limit(tmp_path, monkeypatch):
    path, text = "/var/lib/containers/storage/db.sql", '{"name": "n%s", "labels": {"k": "%s"}}'
    raw = _podman_db([("a" * 64, text % (1, "x"), "{}"), ("b" * 64, text % (2, "x" * 5000), "{}"), ("c" * 64, text % (3, "x"), "{}")])
    monkeypatch.setattr(containers, "MAX_SETTINGS", 4000)
    live, most, loads = [], [], containers._loads

    class Held(dict):
        def __init__(self, found):
            super().__init__(found)
            live.append(1)
            most.append(len(live))

        def __del__(self):
            live.pop()
    monkeypatch.setattr(containers, "_loads", lambda raw, kind=dict: Held(found) if isinstance(found := loads(raw, kind), dict) and "name" in found else found)
    rows, notes = _find(tmp_path, monkeypatch, {path: raw})
    names = {r["id"][0]: r["name"] for r in rows if r["record"] == "container"}
    assert names == {"a": "n1", "b": None, "c": "n3"} and any("over 4000 bytes: not read" in n for n in notes)
    assert max(most) <= 2           # (the one before it is let go when the next is there)


def test_paths_made_long_by_links_have_a_limit_in_all(tmp_path, monkeypatch):
    """Each link leads to the next by a/../a/../a: with a hundred thousand names for the first, a day of looking up."""
    monkeypatch.setattr(containers, "MAX_STEPS", 5000)
    way = "a/../" * 400
    links = [(f"/l{n}", f"{way}l{n + 1}") for n in range(10)] + [(f"{OWN}/containers/c{n}", "/l0") for n in range(40)]
    began = []
    row = containers._Disk.row
    monkeypatch.setattr(containers._Disk, "row", lambda self, path: began.append(1) or row(self, path))
    rows, notes = _find(tmp_path, monkeypatch, {"/l10/x": b"", "/a/x": b"", OWN + "/image/overlay2/x": b"", OWN + "/overlay2/" + "d" * 64 + "/link": b""}, links=links)
    assert len(began) < 20_000 and len([n for n in notes if "paths made long" in n]) == 1
    assert not any(r["record"] == "leftover" for r in rows)


def test_lists_past_the_limit_are_not_gone_through(tmp_path, monkeypatch):
    monkeypatch.setattr(containers, "MAX_OBJECTS", 3)
    tags = {f"app:{n}": f"sha256:{n:064x}" for n in range(5)}
    rows, notes = _find(tmp_path, monkeypatch, {OWN + "/image/overlay2/repositories.json": _json({"Repositories": {"app": tags}})})
    assert len([r for r in rows if r["record"] == "image"]) == 3 and any("more than 3 named images" in n for n in notes)


def test_rows_past_the_limit_are_said_and_no_leftover_is_told(tmp_path, monkeypatch):
    """One list of 16 MiB can name a million images: only the folders were counted (the commit security review of 903274f0)."""
    monkeypatch.setattr(containers, "MAX_OBJECTS", 3)
    top = "/var/lib/containers/storage"
    images = [{"id": f"{n:064x}", "names": [f"app:{n}"]} for n in range(5)]
    contents = {f"{top}/overlay-images/images.json": _json(images), f"{top}/overlay-layers/layers.json": b"[]", f"{top}/overlay/{'d' * 64}/link": b""}
    rows, notes = _find(tmp_path, monkeypatch, contents)
    assert [r["name"] for r in rows if r["record"] == "image"] == ["app:0", "app:1", "app:2"]
    assert [n for n in notes if "more than" in n] == [f"{top}: more than 3 images in a list: the rest are not read"]
    store, = [r for r in rows if r["record"] == "store"]
    assert store["note"].startswith("NOT READ WHOLE") and not any(r["record"] == "leftover" for r in rows)


@pytest.mark.parametrize("text", [b"a = " + b"9" * 5000, b"a = [" * 5000, b"a = 2026-13-45", b"\xff\xfe", b"a." * 100_000 + b"b = 1"],
                         ids=["number", "deep", "date", "bytes", "parts"])
def test_a_configuration_that_is_not_toml_costs_only_itself(tmp_path, monkeypatch, text):
    rows, notes = _find(tmp_path, monkeypatch, {**_docker(), "/etc/containers/storage.conf": text})
    assert [r["id"] for r in rows if r["record"] == "container"] == ["a" * 64]
    assert any(n.startswith("/etc/containers/storage.conf: not read as TOML") for n in notes)


def test_settings_made_slow_for_pythons_toml_have_limits(tmp_path, monkeypatch):
    """The parser takes the square of a name's parts: a file of 16 MiB was as good as endless (the commit security review of 15a5a096)."""
    import tomllib

    parsed = []
    monkeypatch.setattr(containers.tomllib, "loads", lambda text, loads=tomllib.loads: parsed.append(len(text)) or loads(text))
    small = b'[storage]\ngraphroot = "/data/%s"\n'
    contents = {f"/home/{name}/.config/containers/storage.conf": small % name.encode() for name in ("alice", "ann", "bob")}
    big = {"/etc/containers/storage.conf": b"# x\n" * 100_000}
    monkeypatch.setattr(containers, "MAX_TOML_ALL", 2 * len(small) + 12)
    _, notes = _find(tmp_path, monkeypatch, {**contents, **big})
    assert len(parsed) == 2 and any(n.startswith("/home/bob/") and "bytes of such files" in n for n in notes)
    assert any("/etc/containers/storage.conf: 400000 bytes, over the 262144 read of such a file" in n for n in notes)


def test_a_database_that_holds_a_number_for_text_costs_only_that_row(tmp_path, monkeypatch):
    raw = _podman_db([("a" * 64, 7, "{}"), ("b" * 64, json.dumps({"name": "whole"}), 1.5)], json_as="BLOB")
    rows, notes = _find(tmp_path, monkeypatch, {"/var/lib/containers/storage/db.sql": raw})
    found = {r["id"]: r for r in rows if r["record"] == "container"}
    assert found["a" * 64]["note"].startswith("NOT READ") and found["b" * 64]["name"] == "whole"
    assert any("its record is not whole JSON" in n for n in notes)


def test_long_words_made_to_be_slow_are_not(tmp_path, monkeypatch):
    """`-u` over and over in one label, or in one word of a command, took the square of its length: hours for 16 MiB."""
    import time

    slow, began = "-u" * 200_000, time.process_time()
    rows, _ = _find(tmp_path, monkeypatch, _docker(Config={"Labels": {"a": slow, "b": slow + "x:secret"}}, Path="/bin/x", Args=[slow, "/etc/a"]))
    row, = [r for r in rows if r["record"] == "container"]
    assert "b=(not shown)" in row["labels"] and row["command"].startswith("/bin/x ")
    assert time.process_time() - began < 20


def test_links_that_turn_in_a_circle_end(tmp_path, monkeypatch):
    rows, _ = _find(tmp_path, monkeypatch, {"/x": b""}, links=[("/var/lib/docker", "/var/lib/other"), ("/var/lib/other", "/var/lib/docker")])
    assert rows == []


@pytest.mark.parametrize("state,given", [
    ({"Running": True}, "running"), ({"Running": True, "Paused": True}, "paused"), ({"Running": True, "Restarting": True}, "restarting"),
    ({"Dead": True}, "dead"), ({"StartedAt": "2026-01-02T03:04:05Z"}, "exited"), ({"StartedAt": "0001-01-01T00:00:00Z"}, "created"), ({}, None)])
def test_docker_states(state, given):
    assert containers._docker_state(state) == given


@pytest.mark.parametrize("text,given", [
    ("2026-01-02T03:04:05.120Z", "2026-01-02T03:04:05.12Z"), ("2026-01-02T03:04:05.123456789+02:30", "2026-01-02T00:34:05.123456789Z"),
    ("2026-01-02T03:04:05-01:00", "2026-01-02T04:04:05Z"), ("0001-01-01T00:00:00Z", None), ("2026-13-02T03:04:05Z", None), ("no time", None), (7, None)])
def test_times_as_go_writes_them(text, given):
    assert containers._time(text) == given


def test_a_container_that_cannot_be_read_is_a_row(tmp_path, monkeypatch):
    broken, bare = "b" * 64, "c" * 64
    rows, notes = _find(tmp_path, monkeypatch, {**_docker(), f"{OWN}/containers/{broken}/config.v2.json": b'{"ID": "b', f"{OWN}/containers/{bare}/x": b"",
                                                OWN + "/image/overlay2/x": b"", OWN + "/overlay2/" + "d" * 64 + "/link": b""})
    found = {r["id"]: r for r in rows if r["record"] != "store"}
    assert found[broken]["record"] == "container" and found[broken]["note"].startswith("NOT READ")
    store, = [r for r in rows if r["record"] == "store"]
    assert store["note"].startswith("NOT READ WHOLE") and any("not whole JSON" in n for n in notes)
    assert "d" * 64 not in found and any("not called leftovers" in n for n in notes)         # what could name it was not read
    assert "no settings" in found[bare]["note"]


def test_settings_of_every_wrong_type_cost_nothing_else(tmp_path, monkeypatch):
    for wrong in (7, "text", [1], {"a": 1}, None, True, [None], [{"a": [1]}]):
        names = ("Config", "State", "MountPoints", "NetworkSettings", "Path", "Args", "Name", "Created", "LogPath", "Driver", "Image")
        hosts = ("PortBindings", "RestartPolicy", "LogConfig", "Devices", "Binds", "CapAdd", "Privileged", "NetworkMode")
        inner = {"Env": wrong, "Labels": wrong, "Image": wrong}
        for config in (dict.fromkeys(names, wrong), {"Config": inner, "State": {"StartedAt": wrong, "ExitCode": wrong, "Error": wrong},
                                                     "MountPoints": {"/a": wrong}, "NetworkSettings": {"Networks": {"n": wrong}}}):
            rows, _ = _find(tmp_path, monkeypatch, _docker(host=dict.fromkeys(hosts, wrong), **config))
            assert [r["id"] for r in rows if r["record"] == "container"] == ["a" * 64]


def test_an_image_whose_configuration_was_changed_is_said(tmp_path, monkeypatch):
    import hashlib

    raw, top = _json({"created": "2026-01-02T03:04:05Z", "config": {}}), OWN + "/image/overlay2/"
    good, bad = hashlib.sha256(raw).hexdigest(), "9" * 64
    rows, _ = _find(tmp_path, monkeypatch, {f"{top}imagedb/content/sha256/{good}": raw, f"{top}imagedb/content/sha256/{bad}": raw,
                                            top + "repositories.json": _json({"Repositories": {"app": {"app:1": "sha256:" + good, "app:2": "sha256:" + "8" * 64}}})})
    found = {r["id"]: r for r in rows if r["record"] == "image"}
    assert "changed since it was stored, or damaged" in found[bad]["note"] and "no name" in found[bad]["note"]
    assert found[good]["name"] == "app:1" and "changed" not in found[good]["note"]
    assert found["8" * 64]["note"] == "named, and its configuration is not here"


def _podman_db(rows, wal=False, json_as="TEXT"):
    db = sqlite3.connect(":memory:")
    db.executescript(f"CREATE TABLE ContainerConfig(ID TEXT PRIMARY KEY, Name TEXT, PodID TEXT, JSON {json_as});"
                     f"CREATE TABLE ContainerState(ID TEXT PRIMARY KEY, State INTEGER, ExitCode INTEGER, JSON {json_as});"
                     "CREATE TABLE PodConfig(ID TEXT, JSON TEXT); CREATE TABLE PodState(ID TEXT, JSON TEXT);"
                     "CREATE TABLE VolumeConfig(Name TEXT, JSON TEXT); CREATE TABLE VolumeState(Name TEXT, JSON TEXT);")
    for ident, config, state in rows:
        db.execute("INSERT INTO ContainerConfig VALUES(?,?,NULL,?)", (ident, "n", config))
        db.execute("INSERT INTO ContainerState VALUES(?,0,0,?)", (ident, state))
    db.commit()
    raw = db.serialize()
    db.close()
    return raw


def test_podmans_storage_and_database_are_put_together(tmp_path, monkeypatch):
    top, one, torn, build = "/var/lib/containers/storage", "a" * 64, "b" * 64, "c" * 64
    kept = [{"id": build, "names": ["work-container"], "layer": "1" * 64, "created": "2026-01-02T03:04:05Z", "image": "9" * 64}]
    contents = {top + "/db.sql": _podman_db([(one, json.dumps({"id": one, "name": "one", "spec": {"process": {"env": ["K=" + SECRET]}},
                                                               "CreateCommand": ["podman", "run", "--cap-add=SYS_ADMIN", "--cap-add", "NET_RAW", "x"]}), '{"state": 6}'),
                                              (torn, '{"id": "b', "{}")]),
                top + "/overlay-containers/containers.json": _json(kept), top + "/overlay-layers/layers.json": _json([{"id": "1" * 64}]),
                top + "/overlay/" + "1" * 64 + "/diff/x": b"", top + "/overlay/" + "2" * 64 + "/diff/x": b""}
    rows, _ = _find(tmp_path, monkeypatch, contents)
    found = {r["id"]: r for r in rows if r["record"] == "container"}
    assert found[one]["cap_add"] == "SYS_ADMIN; NET_RAW" and found[one]["state"] == "exited" and SECRET not in json.dumps(rows)
    assert found[torn]["note"].startswith("NOT READ") and found[build]["name"] == "work-container"
    assert "in the storage's list only" in found[build]["note"] and found[build]["upper_path"] == top + "/overlay/" + "1" * 64 + "/diff"
    assert not [r for r in rows if r["record"] == "leftover"]                                # one record was not read
    contents[top + "/db.sql"] = _podman_db([])
    rows, _ = _find(tmp_path, monkeypatch, contents)
    assert [r["id"] for r in rows if r["record"] == "leftover"] == ["2" * 64]


def test_where_podmans_lists_are_not_there_nothing_is_a_leftover(tmp_path, monkeypatch):
    top = "/var/lib/containers/storage"
    contents = {top + "/overlay-layers/x": b"", top + "/overlay/" + "2" * 64 + "/diff/x": b"", top + "/volumes/data/_data/x": b"", top + "/overlay/l/x": b""}
    rows, notes = _find(tmp_path, monkeypatch, contents)
    assert [r["record"] for r in rows] == ["store"] and rows[0]["note"].startswith("NOT READ WHOLE")
    assert any("layers.json: not there" in n for n in notes) and any("no database of Podman's" in n for n in notes)
    # each list alone makes only its own folders known, and the other's absence still stops it
    for more in ({top + "/overlay-layers/layers.json": b"[]"}, {top + "/db.sql": _podman_db([])}):
        assert not [r for r in _find(tmp_path, monkeypatch, {**contents, **more})[0] if r["record"] == "leftover"]
    rows, _ = _find(tmp_path, monkeypatch, {**contents, top + "/overlay-layers/layers.json": b"[]", top + "/db.sql": _podman_db([])})
    assert {r["id"] for r in rows if r["record"] == "leftover"} == {"2" * 64, "data"}


def test_a_list_read_late_that_is_not_whole_stops_the_leftovers_found_before_it(tmp_path, monkeypatch):
    # Docker: a volume, then the build cache's database
    contents = {OWN + "/image/overlay2/layerdb/sha256/x": b"", OWN + "/overlay2/" + "d" * 64 + "/diff/x": b"",
                OWN + "/volumes/metadata.db": _bolt({b"volumes": {}}), OWN + "/volumes/strange/_data/x": b""}
    rows, _ = _find(tmp_path, monkeypatch, contents)
    assert {r["id"] for r in rows if r["record"] == "leftover"} == {"d" * 64, "strange"}
    rows, notes = _find(tmp_path, monkeypatch, {**contents, OWN + "/buildkit/snapshots.db": b"damaged"})
    assert not [r for r in rows if r["record"] == "leftover"] and sum("not called leftovers" in n for n in notes) == 2
    # containerd: a snapshot, then its containers' database
    top = "/var/lib/containerd"
    contents = {top + "/io.containerd.snapshotter.v1.overlayfs/metadata.db": _bolt({b"v1": {b"snapshots": {}}}),
                top + "/io.containerd.snapshotter.v1.overlayfs/snapshots/7/fs/x": b"", top + "/io.containerd.metadata.v1.bolt/meta.db": _bolt({b"v1": {}})}
    assert [r["id"] for r in _find(tmp_path, monkeypatch, contents)[0] if r["record"] == "leftover"] == ["7"]
    contents[top + "/io.containerd.metadata.v1.bolt/meta.db"] = b"damaged"
    assert not [r for r in _find(tmp_path, monkeypatch, contents)[0] if r["record"] == "leftover"]


def test_a_new_store_with_nothing_in_it_is_whole(tmp_path, monkeypatch):
    top = "/var/lib/containers/storage"
    rows, notes = _find(tmp_path, monkeypatch, {top + "/overlay/l/x": b"", OWN + "/overlay2/l/x": b""},
                        folders=[top + "/overlay-layers", top + "/volumes", OWN + "/image/overlay2", OWN + "/containers"])
    assert len(rows) == 2 and not any("NOT READ" in (r["note"] or "") for r in rows) and not notes


def test_where_dockers_layer_database_is_not_there_no_layer_is_a_leftover(tmp_path, monkeypatch):
    contents = {OWN + "/image/overlay2/repositories.json": b"{}", OWN + "/overlay2/" + "d" * 64 + "/diff/x": b""}
    rows, notes = _find(tmp_path, monkeypatch, contents)
    assert not [r for r in rows if r["record"] == "leftover"] and any("layerdb: not there" in n for n in notes)
    rows, _ = _find(tmp_path, monkeypatch, {**contents, OWN + "/image/overlay2/layerdb/sha256/x": b""})
    assert [r["id"] for r in rows if r["record"] == "leftover"] == ["d" * 64]


def test_the_storage_drivers_own_folders(tmp_path, monkeypatch):
    top = "/var/lib/containers/storage"
    names = ["l", "staging", "tempdirs", "compat3154", "metacopy-check77", "compat", "compatible1", "layer"]
    contents = {top + "/overlay-layers/layers.json": b"[]", **{f"{top}/overlay/{n}/x": b"" for n in names}}
    rows, _ = _find(tmp_path, monkeypatch, contents)
    found = {r["id"]: "own check" in r["note"] for r in rows if r["record"] == "leftover"}
    assert found == {"compat3154": True, "metacopy-check77": True, "compat": False, "compatible1": False, "layer": False}


@pytest.mark.parametrize("fmt", ["csv", "json"])
def test_half_a_surrogate_pair_is_given_as_text(tmp_path, monkeypatch, capsysbinary, fmt):
    raw = b'{"Name": "/a\\ud800b", "Driver": "overlay2", "LogPath": "/x\\udfff", "Config": {"Image": "\xed\xa0\x80", "Labels": {"\\ud83d\\ude00": "\\udc00"}, "Env": ["\\ud801=1"]}}'
    contents = {f"{OWN}/containers/{'a' * 64}/config.v2.json": raw, OWN + "/image/overlay2/repositories.json": b'{"Repositories": {"a": {"a:\\ud800": "7"}}}',
                "/var/lib/containers/storage/db.sql": _podman_db([("b" * 64, '{"name": "p\\ud800", "spec": {}}', "{}")])}
    rows, _ = _find(tmp_path, monkeypatch, contents)
    row = next(r for r in rows if r["id"] == "a" * 64)
    assert row["name"] == "a\\ud800b" and row["labels"] == "\U0001f600=\\udc00" and "\\udfff" in row["note"]
    assert next(r for r in rows if r["id"] == "b" * 64)["name"] == "p\\ud800"
    json.dumps(rows, ensure_ascii=False).encode()               # nothing left that no output can hold
    monkeypatch.setattr(containers, "find", lambda *a, **k: (rows, []))
    monkeypatch.setattr(cli, "Session", lambda args: types.SimpleNamespace(volume=None, disk=types.SimpleNamespace(stats=""), index=None, close=lambda: None))
    monkeypatch.setattr("cdexp.norows.explained", lambda session, result, looked: result)
    cli.cmd_containers(types.SimpleNamespace(root=None, format=fmt, output=None, disk="x"))
    assert b"a\\ud800b" in capsysbinary.readouterr().out.replace(b"\\\\", b"\\")


def test_a_damaged_bolt_database_is_said_and_names_no_leftover(tmp_path, monkeypatch):
    top = "/var/lib/containerd"
    contents = {top + "/io.containerd.metadata.v1.bolt/meta.db": bytes(8192), top + "/io.containerd.snapshotter.v1.overlayfs/metadata.db": b"x" * 100,
                top + "/io.containerd.snapshotter.v1.overlayfs/snapshots/7/fs/x": b""}
    rows, notes = _find(tmp_path, monkeypatch, contents)
    row, = rows
    assert row["record"] == "store" and row["note"].startswith("NOT READ WHOLE") and sum("not read as a bolt database" in n for n in notes) == 2


def test_a_long_port_with_many_bindings_and_a_message_of_many_fields(tmp_path, monkeypatch):
    """Each binding was given its own copy of the port's name, and each field of two bytes a number of its own (the commit security review of a4b0486f)."""
    import tracemalloc

    contents = _docker(host={"PortBindings": {"8" * 1_000_000: [{"HostPort": "1"}] * 1000}})
    tracemalloc.start()
    rows, _ = _find(tmp_path, monkeypatch, contents)
    assert tracemalloc.get_traced_memory()[1] < 60_000_000
    tracemalloc.stop()
    row, = [r for r in rows if r["record"] == "container"]
    assert row["ports"].startswith("*:1 -> 8888") and row["ports"].endswith("; and 800 more") and len(row["ports"]) < 40_000
    assert sum(map(len, containers._proto(b"\x18\x01" * 100_000).values())) == containers.MAX_FIELDS
    monkeypatch.setattr(containers, "_proto", lambda raw: pytest.fail("a value over the limit was taken apart"))
    assert containers._any_json(b"\x12" * (containers.MAX_SETTINGS + 5000)) is None


def test_the_settings_of_many_homes_are_not_kept(tmp_path, monkeypatch):
    """Each home's daemon.json was held, taken apart, to the end (the commit security review of c824f4c2)."""
    import tracemalloc

    raw = b'{"data-root": "/data/%d", "x": [' + b"{}," * 100_000 + b"{}]}"
    contents = {f"/home/u{n}/.config/docker/daemon.json": raw % n for n in range(20)}
    contents["/data/7/containers/x"] = contents["/data/7/image/x"] = b""
    tracemalloc.start()
    rows, _ = _find(tmp_path, monkeypatch, contents)
    assert tracemalloc.get_traced_memory()[1] < 40_000_000
    tracemalloc.stop()
    assert "data-root in /home/u7/.config/docker/daemon.json" in [r["named_by"] for r in rows if r["store"] == "/data/7"]


@pytest.mark.parametrize("value,said", [(True, "turns containerd's image store on"), (False, "turns containerd's image store off"), ("yes", None), (None, None)])
def test_the_setting_of_the_image_store_is_told(tmp_path, monkeypatch, value, said):
    rows, _ = _find(tmp_path, monkeypatch, {**_docker(), "/etc/docker/daemon.json": _json({"features": {"containerd-snapshotter": value}})})
    note = next(r for r in rows if r["record"] == "store")["note"] or ""
    assert said in note if said else "daemon.json turns" not in note


def test_the_names_kept_of_bolt_databases_have_a_limit_in_all(tmp_path, monkeypatch):
    """Snapshots were kept without number, by names of any length (the commit security review of d579397f)."""
    top, own = "/var/lib/containerd", "io.containerd.snapshotter.v1.overlayfs"
    spaces = {b"n%d" % space: {b"snapshots": {b"overlayfs": {b"k%02d" % n: {b"name": b"s%02d" % n} for n in range(8)}},
                               b"containers": {b"c": {b"image": b"i", b"snapshotter": b"overlayfs", b"snapshotKey": b"k01"}}} for space in range(2)}
    contents = {f"{top}/io.containerd.metadata.v1.bolt/meta.db": _bolt({b"v1": spaces}), f"{top}/{own}/snapshots/99/fs/x": b"", f"{top}/{own}/snapshots/2/fs/x": b"",
                f"{top}/{own}/metadata.db": _bolt({b"v1": {b"snapshots": {b"s%02d" % n: {b"id": bytes([n + 1])} for n in range(8)}}}),
                **_docker(), f"{OWN}/image/overlay2/layerdb/sha256/x": b"", f"{OWN}/overlay2/lost/diff/x": b"",
                f"{OWN}/buildkit/snapshots.db": _bolt({b"a": {b"k%02d" % n: b"v%02d" % n for n in range(8)}, b"x" * 300: b""})}

    def tried(most):
        monkeypatch.setattr(containers, "MAX_NAMES", most)
        rows, notes = _find(tmp_path, monkeypatch, contents)
        return [r["source"] for r in rows if r["record"] == "leftover"], [n.partition(":")[0].rpartition("/")[2] for n in notes if "bytes of names" in n], \
            [r["upper_path"] is not None for r in rows if r["engine"] == "containerd" and r["record"] == "container"]
    each = containers.NAME_COSTS + 3
    snapshot, layer = f"{top}/{own}/snapshots/99", f"{OWN}/overlay2/lost"
    assert tried(45 * each) == ([snapshot, layer], [], [True, True])           # 8 snapshots, 8 in each space, 17 of the build cache
    assert tried(30 * each) == ([snapshot], ["snapshots.db"], [True, True])
    assert tried(10 * each) == ([], ["meta.db", "snapshots.db"], [True, False])
    assert tried(5 * each)[1] == ["metadata.db", "meta.db", "snapshots.db"]


def test_a_protobuf_cut_short_or_turned_long_ends():
    assert containers._proto(b"\x0a\x03abc\x10\x96\x01") == {1: [b"abc"], 2: [150]}
    assert containers._proto(b"\x0a\x7fab") == {} and containers._proto(b"\xff" * 40) == {} and containers._proto(b"\x10") == {}


def test_a_root_must_name_its_engine(real, capsys):
    _, image, _, _ = real
    for wrong in ("/data", "lxc:/data", "docker:data"):
        with pytest.raises(SystemExit, match="ENGINE:PATH"):
            cli.main(["containers", str(image), "--root", wrong])


def test_the_limits_are_listed():
    named = {cap["name"] for cap in limits.caps()}
    assert {"MAX_OBJECTS", "MAX_SETTINGS", "MAX_BOLT", "MAX_BOLT_GIVEN"} <= named


@pytest.mark.parametrize("raw", ['{"a": [' + "{}," * 30 + "1]}", b'{"a": [' + b"{}," * 30 + b"1]}"])
def test_json_that_can_have_very_many_values_is_not_parsed(monkeypatch, raw):
    assert containers._loads(raw)["a"][-1] == 1
    monkeypatch.setattr("cdexp.bounded.MAX_JSON", 50)
    assert containers._loads(raw) is None
