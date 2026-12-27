"""A directory the index build could not list (the cdexp MCP server's round 24: on usb-0716 a remote read timed out
under /NGDC things, the build ended "done", and the folder listed as empty, so a diff would have called its files
deleted). It is tried again after a remote failure; one that still fails is recorded, and ls, the GUI's index job and
listing, and diff say so."""

import json
import stat
import types

import pytest

from cdexp import cli, index as indexmod, ops
from cdexp.blob import RemoteError
from cdexp.index import Index
from test_diff_options import _index, _session
from test_gui import env, server, vol_url  # noqa: F401  (fixtures)


class Node:
    def __init__(self, name, kids=None, fail=0, error=None, inum=None):
        self.name, self.kids, self.fail, self.inum = name, kids, fail, inum
        self.error = error or RemoteError("example.org did not answer in time")
        self.filetype = stat.S_IFDIR if kids is not None else stat.S_IFREG
        self.size, self.listed = 0, 0

    def iterdir(self):
        self.listed += 1
        if self.fail:
            self.fail -= 1
            raise self.error
        return iter(self.kids)


def _build(tmp_path, root):
    ix = Index(tmp_path / "ix")
    ix._reset()
    ix._finish(indexmod._walk(root, ix, lambda m: None, kind_of=indexmod._generic_kind))
    return ix


@pytest.fixture(autouse=True)
def no_waits(monkeypatch):
    monkeypatch.setattr(indexmod, "DIR_RETRY_WAITS", (0, 0), raising=False)


def test_a_remote_failure_is_tried_again(tmp_path):
    things = Node("NGDC things", [Node("plan.pdf", inum=12)], fail=1, inum=11)
    ix = _build(tmp_path, Node("", [things], inum=10))
    assert things.listed == 2 and ix.lookup("/NGDC things/plan.pdf") is not None
    assert ix.meta()["unreadable_dirs"] == "0" and ix.unreadable() == {}


def test_a_directory_that_keeps_failing_is_recorded(tmp_path):
    things = Node("NGDC things", [Node("plan.pdf", inum=12)], fail=99, inum=11)
    ix = _build(tmp_path, Node("", [things, Node("kept.txt", inum=13)], inum=10))
    assert things.listed == 2 and ix.lookup("/kept.txt") is not None     # once more, at the end
    assert ix.meta()["unreadable_dirs"] == "1"
    assert list(ix.unreadable()) == ["/NGDC things"] and "did not answer" in ix.unreadable()["/NGDC things"]
    assert ix.unread_above("/NGDC things/plan.pdf")[0] == "/NGDC things" and ix.unread_above("/kept.txt") is None
    note = cli.unread_note(ix, "/NGDC things")
    assert note.startswith("this directory could not be read when the index was built") and "missing" in note
    assert cli.unread_note(ix, "/NGDC things/plan.pdf").startswith("/NGDC things could not be read")


def test_damage_is_recorded_but_not_retried(tmp_path):
    broken = Node("broken", [], fail=99, error=ValueError("a bad directory entry"), inum=11)
    ix = _build(tmp_path, Node("", [broken], inum=10))
    assert broken.listed == 1 and ix.unreadable() == {"/broken": "a bad directory entry"}


def test_a_folder_not_given_is_told_from_a_damaged_one(tmp_path):
    """Both are missing from the index; only the first may be there when the index is built again."""
    kids = [Node("lost", [], fail=99, inum=11), Node("broken", [], fail=99, error=ValueError("a bad entry"), inum=12),
            Node("kept.txt", inum=13)]
    ix = _build(tmp_path, Node("", kids, inum=10))
    assert ix.meta()["unreadable_dirs"] == "2" and json.loads(ix.meta()["unanswered_paths"]) == ["/lost"]
    assert ix.unanswered() == ix.unanswered("/") == ix.unanswered("/Lost/x") == ix.unanswered(["/kept.txt", "/lost"]) == 1
    assert ix.unanswered("/broken") == ix.unanswered("/kept.txt") == ix.unanswered("/", below=False) == 0
    # building again is advised only for what the source did not give (the MCP server's evaluation, 2026-12-24)
    assert indexmod.meta_try_again(ix.meta()).startswith("index the volume again to try again the 1 the disk's source")
    assert "index the volume again" in cli.unread_note(ix, "/lost/x")
    assert "would not bring it back" in cli.unread_note(ix, "/broken") and "index the volume" not in cli.unread_note(ix, "/broken")
    ix.db.execute("DELETE FROM meta WHERE key LIKE 'unanswered%'")          # an index built before they were told apart
    assert indexmod.meta_try_again(ix.meta()) == indexmod.TRY_AGAIN and "index the volume again" in cli.unread_note(ix, "/broken")
    assert ix.unanswered() == 0 and ix.meta()["unreadable_dirs"] == "2"


@pytest.mark.parametrize("tells, met, kept", [(True, True, ["/lost"]), (False, True, ["/"]), (False, False, []),
                                               (True, False, ["/lost"])])
def test_a_reader_that_does_not_tell_them_apart_is_not_guessed_for(tmp_path, tells, met, kept):
    from cdexp import unread

    lost = RemoteError("no answer")

    class Reader:
        root_entry, fs_type, problems, tells_no_answer = None, "other", [], tells
        unreadable = {"/broken": "bad", **({"/lost": unread.reason(lost)} if tells else {})}

        def describe(self):
            return "a file system"

        def entries(self):
            if met:
                unread.met(RemoteError("no answer"))
            return []
    ix = Index(tmp_path / "ix")
    ix._reset()
    info = indexmod._build_optical(types.SimpleNamespace(fs=Reader(), fs_type="other"), None, ix, lambda m: None)
    # what a reader does not tell can be missing anywhere: "/" stands for it
    assert info["unreadable_dirs"] == 1 + (tells or met) and info["unanswered_dirs"] == len(kept)
    assert json.loads(info["unanswered_paths"]) == kept


@pytest.mark.parametrize("metas, again, gone", [
    ([("2", "2")], True, False), ([("2", "0")], False, True), ([("2", "1")], True, True), ([("2", None)], True, False),
    ([("2", "0"), ("0", None)], False, True), ([("2", "0"), ("1", "1")], True, True), ([("2", "0"), ("1", None)], True, False)])
def test_building_again_is_advised_for_what_was_not_given(metas, again, gone):
    metas = [{"unreadable_dirs": count, **({} if lost is None else {"unanswered_dirs": lost})} for count, lost in metas]
    said = indexmod.meta_try_again(*metas)
    assert ("index the volume again" in said, "overwritten on the disk" in said) == (again, gone)


def test_an_older_indexs_problems_do_not_advise_it_for_damage():
    old = json.dumps(["1 directories could not be read (e.g. /); index the volume again to try them again", "other"])
    damaged = indexmod.meta_problems({"problems": old, "unreadable_dirs": "1", "unanswered_dirs": "0"})
    assert "index the volume again" not in damaged[0] and "would not bring them back" in damaged[0] and damaged[1] == "other"
    assert indexmod.meta_problems({"problems": old, "unreadable_dirs": "1", "unanswered_dirs": "1"})[0].endswith("try them again")


def test_a_failure_whose_cause_is_remote_is_retried(tmp_path):
    error = OSError("read failed")
    error.__cause__ = RemoteError("example.org reset the connection")
    flaky = Node("d", [], fail=1, error=error, inum=11)
    _build(tmp_path, Node("", [flaky], inum=10))
    assert flaky.listed == 2


def test_diff_leaves_out_what_one_side_could_not_read(tmp_path):
    a = _index(tmp_path / "a", [("/NGDC things", "dir", 0, 30, None, None, 0),
                                ("/NGDC things/plan.pdf", "file", 9, 31, None, None, 0),
                                ("/kept.txt", "file", 5, 32, None, None, 0)])
    b = _index(tmp_path / "b", [("/NGDC things", "dir", 0, 30, None, None, 0),
                                ("/kept.txt", "file", 6, 32, None, None, 0)])
    b.db.execute("INSERT OR REPLACE INTO meta VALUES ('unreadable_paths', ?)",
                 (json.dumps({"/NGDC things": "RemoteError: example.org did not answer in time"}),))
    result = ops.run_diff(_session(a), _session(b), types.SimpleNamespace(only=None))
    changes = {(r["change"], r["path"]) for r in result.rows}
    assert changes == {("modified", "/kept.txt")}                     # plan.pdf is not "removed"
    assert result.summary["not_compared"] == 1 and result.summary["unread_directories"] == {"/ngdc things": ["B"]}
    assert any("not compared" in n and "not read in B" in n for n in result.notes)


@pytest.mark.parametrize("known", [True, False])
def test_an_index_job_says_whether_indexing_again_can_help(server, env, fat_image, monkeypatch, known):  # noqa: F811
    """A damaged folder stays unread however often it is indexed; where the two are not told apart, that is not known."""
    real, report = indexmod._children, indexmod._Unreadable.report

    def damaged(node):
        if str(getattr(node, "name", "")).lower() == "system32":
            raise ValueError("a bad directory entry")
        return real(node)

    def untold(self, info):
        self.unanswered = None
        return report(self, info)
    monkeypatch.setattr(indexmod, "_children", damaged)
    if not known:
        monkeypatch.setattr(indexmod._Unreadable, "report", untold)
    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    label = next(v for v in server.json("GET", "/api/disks/t")["volumes"] if v["fs_type"] == "fat")["label"]
    job = server.wait_job(server.json("POST", vol_url("t", label, "index"), {"rebuild": True}, expect=202)["job"]["id"])
    assert job["incomplete"] is True and job["unreadable_dirs"] == 1 and "source_failures" not in job
    assert job.get("unanswered_dirs") == (0 if known else None) and ("unanswered_dirs" in job) == known
    assert ("would not bring them back" in job["message"]) == known
    assert "with gaps: 1 directory could not be read, so what it holds is missing from the index (e.g. " in job["message"]
    assert job["partial_dirs"] == 0
    assert ("to try them again" in job["message"]) == (not known)
    meta, = [v for v in server.json("GET", "/api/disks/t")["volumes"] if v["label"] == label]
    assert any(p.startswith("1 directory could not be read, so what it holds") for p in meta["problems"])
    assert any("index the volume again" in p for p in meta["problems"]) == (not known)


def test_cli_and_gui_say_so(server, env, fat_image, monkeypatch, capsys):  # noqa: F811
    real = indexmod._children

    def flaky(node):
        if str(getattr(node, "name", "")).lower() == "system32":
            raise RemoteError("example.org did not answer in time")
        return real(node)
    monkeypatch.setattr(indexmod, "_children", flaky)

    with pytest.raises(SystemExit) as ended:
        cli.main(["ls", str(fat_image), "/Windows/System32"])
    assert ended.value.code == 3
    err = capsys.readouterr().err
    assert "1 directory could not be read, so what it holds is" in err and "this directory could not be read" in err
    with pytest.raises(SystemExit, match="could not be read when the index was built"):
        cli.main(["ls", str(fat_image), "/Windows/System32/hello.txt"])
    assert "1 directory could not be read when this index was built, so what it holds is" in capsys.readouterr().err

    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    label = next(v for v in server.json("GET", "/api/disks/t")["volumes"] if v["fs_type"] == "fat")["label"]
    job = server.wait_job(server.json("POST", vol_url("t", label, "index"), {"rebuild": True}, expect=202)["job"]["id"])
    assert job["status"] == "done" and job["incomplete"] is True and job["unreadable_dirs"] == 1
    assert job["unreadable_paths"][0].lower() == "/windows/system32" and "with gaps" in job["message"]
    assert job["unreadable_why"] == {job["unreadable_paths"][0]: "example.org did not answer in time"}
    assert job["unanswered_dirs"] == 1 and "index the volume again to try them again" in job["message"]
    root = server.json("GET", vol_url("t", label, "ls", path="/"))
    windows = next(r for r in root if r["name"].lower() == "windows")["name"]
    response, _ = server.request("GET", vol_url("t", label, "ls", path=f"/{windows}/System32"))
    assert "could%20not%20be%20read" in (response.getheader("X-Cdexp-Note") or "").replace(" ", "%20")
    missing = server.json("GET", vol_url("t", label, "ls", path=f"/{windows}/System32/hello.txt"), expect=404)
    assert "could not be read when the index was built" in missing["error"]
    # find under it says so too (the cdexp MCP server's round r1109: find under /usr/php, which the build could not
    # read, matched nothing, and nothing said why)
    response, raw = server.request("GET", vol_url("t", label, "find", pattern="*", under=f"/{windows}/System32"))
    assert json.loads(raw) == [] and "could%20not%20be%20read" in (response.getheader("X-Cdexp-Note") or "").replace(
        " ", "%20")
    assert response.getheader("X-Cdexp-Unread") == "1"
    # a find from above the unread folder, or with no `under`, could have matched inside it: flagged too (asked by
    # the MCP server, 2026-11-12: its offers were decided by finds with no `under`, which said nothing of the gap)
    for query in ({"under": "/"}, {}, {"under": f"/{windows}"}, {"under": f"/{windows.swapcase()}"}):
        response, _ = server.request("GET", vol_url("t", label, "find", pattern="hello.txt", **query))
        note = (response.getheader("X-Cdexp-Note") or "").replace("%20", " ")
        assert response.getheader("X-Cdexp-Unread") == "1", query
        assert "1 folder(s) under" in note and "no match is not an absence" in note and "System32" in note, query
    response, _ = server.request("GET", vol_url("t", label, "find", pattern="*", under="/elsewhere"))   # none under it
    assert response.getheader("X-Cdexp-Note") is None and response.getheader("X-Cdexp-Unread") == "0"
    assert "find-unread-anywhere" in server.json("GET", "/api/info")["features"]
    # the same as a flag that names no text (the MCP server's security review, 2026-11-12: the note begins with a
    # folder's path, which is evidence, so a client telling "not read" by the note's words could be fooled)
    response, _ = server.request("GET", vol_url("t", label, "ls", path=f"/{windows}/System32"))
    assert response.getheader("X-Cdexp-Unread") == "1"
    response, _ = server.request("GET", vol_url("t", label, "ls", path="/"))
    assert response.getheader("X-Cdexp-Unread") == "0"
    assert missing["unread"] is True
    assert "unread" not in server.json("GET", vol_url("t", label, "ls", path="/nothing here"), expect=404)
    assert "unread-flag" in server.json("GET", "/api/info")["features"]
    # and on the other routes that answer "not found" for a path: entry (stat), the downloads, open-inner and the
    # registry's hive (the MCP server: a stat or a read of a file there looked absent, with nothing to say it may
    # be the index's gap)
    gone, there = f"/{windows}/System32/hello.txt", "/nothing here"
    for method, url, body in (("GET", vol_url("t", label, "entry", path=gone), None),
                              ("POST", vol_url("t", label, "download-ticket"), {"path": gone}),
                              ("POST", vol_url("t", label, "open-inner"), {"path": gone}),
                              ("GET", vol_url("t", label, "registry", hive=gone), None)):
        refused = server.json(method, url, body, expect=404) if body else server.json(method, url, expect=404)
        assert refused["unread"] is True and "could not be read when the index was built" in refused["error"], url
    for method, url, body in (("GET", vol_url("t", label, "entry", path=there), None),
                              ("POST", vol_url("t", label, "download-ticket"), {"path": there}),
                              ("GET", vol_url("t", label, "entry", path="@999999999"), None)):
        refused = server.json(method, url, body, expect=404) if body else server.json(method, url, expect=404)
        assert "unread" not in refused, url


class Unstat(Node):
    """An entry whose inode read fails on a remote read `fail` times: its kind is not known until it is read."""

    def __init__(self, *args, unstat=0, **kwargs):
        self.unstat = 0
        super().__init__(*args, **kwargs)       # sets filetype, through the setter
        self.unstat = unstat

    @property
    def filetype(self):
        if self.unstat:
            self.unstat -= 1
            raise RemoteError("example.org did not answer in time")
        return self.real_type

    @filetype.setter
    def filetype(self, value):
        self.real_type = value


def test_an_entry_whose_inode_a_remote_read_missed_is_tried_again_then_recorded(tmp_path):
    """The cdexp MCP server's round r1109: /etc on the Linux web server, read remotely, was kind "other" and listed
    nothing, and the index had no gap recorded: the walk took a failed inode read for an entry of no known kind."""
    etc = Unstat("etc", [Node("passwd", inum=21)], inum=20, unstat=1)
    ix = _build(tmp_path, Node("", [etc], inum=10))
    assert ix.lookup("/etc")["kind"] == "dir" and ix.lookup("/etc/passwd") is not None and ix.unreadable() == {}

    etc = Unstat("etc", [Node("passwd", inum=21)], inum=20, unstat=99)
    (tmp_path / "again").mkdir()
    ix = _build(tmp_path / "again", Node("", [etc, Node("kept.txt", inum=13)], inum=10))
    assert ix.lookup("/etc")["kind"] == "other" and ix.meta()["unreadable_dirs"] == "1"
    assert ix.unreadable()["/etc"].startswith("its inode could not be read, so whether it is a directory is not known")
    assert cli.unread_note(ix, "/etc").startswith("this directory could not be read")


# -- HFS+ and APFS (apple.py): the MCP session's reviewer of 9f48f6e found their unreadable directories went only to
# the build log, never to unreadable_dirs ---------------------------------------------------------------------------

import lzma
import tarfile
from pathlib import Path

from cdexp.disk import volumes

FIXTURES = Path(__file__).parent / "fixtures"


class _Dir:
    """A libfshfs directory whose listing fails `fail` times on a remote read (libfshfs objects take no patches)."""

    def __init__(self, real, fail):
        self._real, self._fail = real, fail

    def __getattr__(self, name):
        return getattr(self._real, name)

    @property
    def number_of_sub_file_entries(self):
        if self._fail[0]:
            self._fail[0] -= 1
            raise RemoteError("example.org did not answer in time")
        return self._real.number_of_sub_file_entries


def _hfs(fail):
    disk = cli.open_any(str(FIXTURES / "dmg-hfs-zlib.dmg"))
    volume = next(v for v in volumes(disk) if v.fs_type == "hfs")
    real, counter = volume.fs.volume, [fail]
    volume.fs.volume = types.SimpleNamespace(get_root_directory=lambda: _Dir(real.get_root_directory(), counter),
                                             **{k: getattr(real, k) for k in ("get_file_entry_by_identifier",)
                                                if hasattr(real, k)})
    return disk, volume, counter


def test_hfs_retries_then_records_an_unreadable_directory(tmp_path):
    disk, volume, counter = _hfs(fail=2)
    entries = volume.fs.entries()
    assert counter == [0] and entries and volume.fs.unreadable == {}
    disk, volume, _ = _hfs(fail=99)
    ix = indexmod.build_index(volume, disk, tmp_path / "ix")
    assert ix.meta()["unreadable_dirs"] == "1" and list(ix.unreadable()) == ["/"]
    assert "did not answer" in ix.unreadable()["/"] and cli.unread_note(ix, "/").startswith("this directory")


@pytest.fixture(scope="module")
def apfs_plain(tmp_path_factory):
    out = tmp_path_factory.mktemp("apfs-encrypted")
    with lzma.open(FIXTURES / "apfs-encrypted.tar.xz") as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(out, filter="data")
    return out / "apfs-encrypted.sparseimage"


def test_apfs_records_an_unreadable_directory(apfs_plain, tmp_path, monkeypatch):
    disk = cli.open_any(str(apfs_plain))
    volume = next(v for v in volumes(disk) if "'PLAIN'" in v.description)
    root = volume.fs.volume.get("/")
    real = type(root).iterdir
    calls = []

    def failing(self):
        if self.oid == root.oid:
            calls.append(1)
            raise RemoteError("example.org did not answer in time")
        return real(self)
    monkeypatch.setattr(type(root), "iterdir", failing)
    volume.fs._entries = None                      # listed already while the volume was described
    ix = indexmod.build_index(volume, disk, tmp_path / "ix")
    assert len(calls) == 2 and ix.meta()["unreadable_dirs"] == "1" and list(ix.unreadable()) == ["/"]


def test_apfs_names_the_folder_of_an_entry_that_was_not_given(apfs_plain, tmp_path, monkeypatch):
    disk = cli.open_any(str(apfs_plain))
    volume = next(v for v in volumes(disk) if "'PLAIN'" in v.description)
    entry = next(e for e in volume.fs.entries() if e.kind == "file")
    real = volume.fs.volume.inode

    def failing(number, *args):
        if number == entry.ref:
            raise RemoteError("example.org did not answer in time")
        return real(number, *args)
    monkeypatch.setattr(volume.fs.volume, "inode", failing)
    volume.fs._entries = None
    ix = indexmod.build_index(volume, disk, tmp_path / "ix")
    assert ix.lookup(entry.path) is None and ix.unanswered(entry.path) == 1
    assert json.loads(ix.meta()["unanswered_paths"]) == [entry.path.rpartition("/")[0] or "/"]


def test_the_merged_mac_volume_places_both_volumes_gaps():
    from cdexp import apple

    merged = object.__new__(apple.MergedMacFS)
    folder = apple.Entry("/Users", "Users", "dir", 0, 5)
    folder.firmlink = "Users"
    system = types.SimpleNamespace(entries=lambda: [folder], problems=[],
                                   unreadable={"/System/Library": "RemoteError: a", "/Users/old": "RemoteError: b"})
    data = types.SimpleNamespace(entries=lambda: [apple.Entry("/Users", "Users", "dir", 0, 9)], problems=[],
                                 unreadable={"/Users/x": "RemoteError: c"})
    merged.system, merged.data, merged.problems, merged._entries = system, data, [], None
    merged._by_ref, merged.firmlinks, merged.unreadable = {}, {}, {}
    merged.entries()
    assert merged.unreadable == {"/System/Library": "system volume: RemoteError: a",       # /Users/old is hidden
                                 apple.DATA_MOUNT + "/Users/x": "Data volume: RemoteError: c",
                                 "/Users/x": "Data volume: RemoteError: c"}


def test_the_reason_is_in_the_errors_own_words(tmp_path):
    """The MCP server's round r1229: "ValueError: it reads as zeros, though ..." gave the examiner a Python name. It stays
    where nobody foresaw the error, and where the error has no words."""
    gaps = indexmod._Unreadable(lambda _: None)
    for path, exc in (("/a", ValueError("it reads as zeros")), ("/b", KeyError("x")), ("/c", EOFError()),
                      ("/d", TypeError("'NoneType' object is not iterable"))):
        gaps.record(path, exc, indexmod.IN_PART if path == "/a" else "")
    assert gaps.paths == {"/a": indexmod.IN_PART + "it reads as zeros", "/b": "KeyError: 'x'", "/c": "EOFError",
                          "/d": "TypeError: 'NoneType' object is not iterable"}
