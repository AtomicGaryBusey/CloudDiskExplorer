"""An index build whose source does not answer. When it is gone the build stops at once: no new index, and the one made
before is as it was. A folder not given while the source answers is asked for once more at the end; if it is not given
then either, the index is kept and says so. Damage is another matter (test_unreadable_dirs.py)."""

import gzip
import json
import lzma
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from cdexp import account, blob, cli, disk, index, unread
from test_gui import env, server, vol_url  # noqa: F401  (fixtures)
from test_unreadable_dirs import Node

FIXTURES = Path(__file__).parent / "fixtures"
GONE = "example.org did not answer in time"
IMAGES = ["kernel-ext4.img.xz", "kernel-ext4-cut.img.xz 0@replayed", "kernel-xfs-v5.img.xz", "kernel-xfs-cut.img.xz",
          "kernel-xfs-cut.img.xz 0@replayed", "kernel-btrfs.img.xz", "ufs1.img.gz", "vmfs5.bin.gz", "cramfs.img.xz",
          "squashfs-gzip.img.gz", "ntfs-tricks.img.gz", "exfat.img.gz", "fat32-names.img.gz", "hfs-finder.img.gz",
          "optical-udf.img.gz", "reiserfs-3.6.img.gz", "f2fs-default.img.gz", "qnx4.bin.gz", "qnx6-le.bin.gz"]


@pytest.fixture(autouse=True)
def no_waits(monkeypatch):
    monkeypatch.setattr(index, "DIR_RETRY_WAITS", (0, 0))


class _Disk(blob.LocalDisk):
    """A disk that is gone after `left` more reads, or never gives (or, `times` times) what lies at `bad`."""
    left, bad, times, gone, asked, places = 1 << 60, None, 1 << 60, False, 0, None

    def read(self, n=-1):
        at = self.tell()
        self.asked += 1
        if self.places is not None:
            self.places.append(at)
        self.left -= 1
        self.gone = self.left < 0
        if self.gone or self.times and self.bad is not None and at <= self.bad < at + max(n, 1):
            self.times -= 1
            exc = blob.RemoteError(GONE)
            unread.met(exc, self)
            raise exc
        return super().read(n)

    def answers(self):
        return not self.gone


def _open(tmp_path, name):
    name, _, label = name.partition(" ")
    image = tmp_path / "disk.img"
    if not image.exists():
        raw = (FIXTURES / name).read_bytes()
        image.write_bytes(lzma.decompress(raw) if name.endswith(".xz") else gzip.decompress(raw))
    source = _Disk(image)
    return source, disk.get_volume(source, label) if label else next(v for v in disk.volumes(source) if v.fs_type)


def _build(volume, source, path, log=lambda m: None):
    """(the index's entries, its meta), closed."""
    ix = index.build_index(volume, source, path, log=log)
    try:
        return _entries(ix), ix.meta(), ix.unanswered()
    finally:
        ix.db.close()


def _entries(ix):
    return sorted(tuple(r) for r in ix.db.execute("SELECT path, kind, size, mtime, link, streams, deleted, ntfs "
                                                  "FROM entries"))


def _kept(path):
    ix = index.open_index(path)
    try:
        assert ix.complete
        return _entries(ix)
    finally:
        ix.db.close()


def _reads(tmp_path, name):
    """(the sound index, its problems, where the build's reads are), and `ix` is made."""
    source, volume = _open(tmp_path, name)
    source.places = []
    whole, meta, missing = _build(volume, source, tmp_path / "ix")
    assert source.places and len(whole) > 1 and not missing
    return whole, meta.get("problems"), source.places


@pytest.mark.parametrize("name", IMAGES)
def test_a_source_that_is_gone_ends_the_build_there(tmp_path, name):
    whole, problems, places = _reads(tmp_path, name)
    for left in range(0, len(places), max(1, len(places) // 4)):
        source, volume = _open(tmp_path, name)
        source.left, source.asked = left, 0
        with pytest.raises(index.SourceGone, match=f"{GONE}.*The source is gone.*the index made before is kept"):
            index.build_index(volume, source, tmp_path / "ix", log=lambda m: None)
        assert source.asked == left + 1                     # nothing is asked for after it
        assert _kept(tmp_path / "ix") == whole
        source.left = 1 << 60                               # it is back: the same open volume gives all of it
        again, meta, missing = _build(volume, source, tmp_path / "again")
        assert (again, meta.get("problems"), missing) == (whole, problems, 0), left
    assert {p.name for p in tmp_path.iterdir()} == {"disk.img", "ix", "ix.lock", "again", "again.lock"}


@pytest.mark.parametrize("name", IMAGES)
def test_an_index_that_lacks_something_says_so(tmp_path, name):
    """Each read's place is not given, once and then for good, while the source answers."""
    whole, problems, places = _reads(tmp_path, name)
    for at in places[::max(1, len(places) // 6)]:
        if "ntfs" not in name:                              # (the index rests on the $MFT: no index, and no second try)
            source, volume = _open(tmp_path, name)
            source.bad, source.times = at, 1
            again, meta, missing = _build(volume, source, tmp_path / "once")
            assert again == whole and not missing and meta.get("unreadable_dirs", "0") == "0", at
        source, volume = _open(tmp_path, name)
        source.bad = at
        (tmp_path / "never").unlink(missing_ok=True)
        try:
            got, meta, missing = _build(volume, source, tmp_path / "never")
        except index.SourceGone as exc:
            assert "cannot be made without" in str(exc) and not (tmp_path / "never").exists()
        else:
            assert got == whole or missing and int(meta["unreadable_dirs"]) >= missing, at
        source.bad = None
        again, meta, missing = _build(volume, source, tmp_path / "again")
        assert (again, meta.get("problems"), missing) == (whole, problems, 0), at


def _walked(path, root):
    ix = index.Index(path)
    ix._reset()
    ix._finish(index._walk(root, ix, lambda m: None, kind_of=index._generic_kind))
    return ix


def test_a_folder_not_given_is_asked_for_once_more_when_the_others_are_listed(tmp_path):
    order = []

    class Noted(Node):
        def iterdir(self):
            order.append(self.name)
            return super().iterdir()
    deep = Noted("deep", [Node("x", inum=15)], fail=1, inum=14)
    late = Noted("late", [deep], fail=1, inum=11)
    ix = _walked(tmp_path / "ix", Node("", [Noted("other", [], inum=12), late], inum=10))
    assert order == ["late", "other", "late", "deep", "deep"]       # one under it has its own second time
    assert ix.lookup("/late/deep/x") is not None and ix.unreadable() == {} and ix.unanswered() == 0


def test_many_folders_not_given_are_not_each_waited_for(tmp_path):
    """While the source answers, a bad place is no outage: after a few in a row a patient job's long waits are left out."""
    waited, run = [], account.Account(build=True)

    class Lost(Node):
        def iterdir(self):
            waited.append(run.patient(sys._getframe()))
            exc = blob.RemoteError(GONE)
            unread.met(exc, SimpleNamespace(answers=lambda: True))
            raise exc
    folders = [Lost(f"d{n}", [], inum=20 + n) for n in range(40)]
    with account.use(run):
        ix = _walked(tmp_path / "ix", Node("", folders, inum=10))
    assert ix.unanswered() == 40 and len(waited) == 80 and sum(waited) <= 2 * account.PATIENT_FILES


def test_a_cancelled_build_leaves_the_index_that_was_there(tmp_path):
    whole = _reads(tmp_path, "ufs1.img.gz")[0]
    source, volume = _open(tmp_path, "ufs1.img.gz")

    class Cancelled(BaseException):
        pass

    def cancel(message):
        if message.startswith("indexed"):       # said when every entry is in
            raise Cancelled
    with pytest.raises(Cancelled):
        index.build_index(volume, source, tmp_path / "ix", log=cancel)
    assert _kept(tmp_path / "ix") == whole and {p.name for p in tmp_path.iterdir()} == {"disk.img", "ix", "ix.lock"}


def test_a_process_that_ends_in_the_middle_leaves_the_index_that_was_there(tmp_path):
    whole = _reads(tmp_path, "ufs1.img.gz")[0]
    code = ("import os, sys\nfrom pathlib import Path\nfrom cdexp import blob, disk, index\n"
            "source = blob.LocalDisk(sys.argv[1])\n"
            "index._before = lambda *a: os._exit(7)\n"      # the new index is finished, and not yet put in its place
            "index.build_index(disk.volumes(source)[0], source, Path(sys.argv[2]), log=lambda m: None)\n")
    done = subprocess.run([sys.executable, "-c", code, str(tmp_path / "disk.img"), str(tmp_path / "ix")],
                          env={**os.environ, "PYTHONPATH": str(Path(index.__file__).parents[1])})
    assert done.returncode == 7 and (tmp_path / "ix.new").exists() and _kept(tmp_path / "ix") == whole
    source, volume = _open(tmp_path, "ufs1.img.gz")
    assert _build(volume, source, tmp_path / "ix")[0] == whole      # what it left is used again, and goes
    assert not (tmp_path / "ix.new").exists()


def _short(tmp_path, at, log=lambda m: None):
    """The volume indexed at `ix` with the place `at` not given."""
    source, volume = _open(tmp_path, "ufs1.img.gz")
    source.bad = at
    return index.build_index(volume, source, tmp_path / "ix", log=log)


def _meta(path, **values):
    ix = index.Index(path)
    for key, value in values.items():
        ix.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))
    ix.db.commit()
    ix.db.close()


def test_a_less_complete_index_does_not_replace_a_better_one(tmp_path):
    whole, _, places = _reads(tmp_path, "ufs1.img.gz")
    said = []
    ix = _short(tmp_path, places[-1], said.append)
    assert _entries(ix) == whole and ix.unanswered() == 0 and "is kept, as it lacks less" in ix.kept_before
    assert any(m.startswith("warning: the index made before is kept") for m in said)
    ix.db.close()
    assert _kept(tmp_path / "ix") == whole
    (tmp_path / "ix").unlink()                          # with none before, the short one is made
    ix = _short(tmp_path, places[-1])
    assert ix.unanswered() == 1 and not ix.kept_before
    ix.db.close()
    ix = _short(tmp_path, places[0])                    # the root folder: anything can be missing
    assert ix.unanswered() == 1 and ix.kept_before and "/" not in ix.unreadable()
    ix.db.close()
    source, volume = _open(tmp_path, "ufs1.img.gz")     # a whole one takes its place
    assert _build(volume, source, tmp_path / "ix")[::2] == (whole, 0)


@pytest.mark.parametrize("change, reason", [
    ({"source_version": "another"}, "the disk's source has changed since"),
    ({"source_version": index.NOT_KNOWN}, "no strong version marker"),
    ({"source_rule": "0"}, "another version of cdexp's index"), ({"unix_reader": "0"}, "another version of cdexp's index")])
def test_indexes_that_cannot_be_compared_are_not(tmp_path, change, reason):
    whole, _, places = _reads(tmp_path, "ufs1.img.gz")
    _meta(tmp_path / "ix", **change)
    said = []
    ix = _short(tmp_path, places[-1], said.append)
    assert ix.unanswered() == 1 and _entries(ix) != whole and not ix.kept_before
    assert any("takes the place of the one made before" in m and reason in m for m in said)
    ix.db.close()


def test_an_index_of_another_version_of_the_source_is_not_used(tmp_path):
    _reads(tmp_path, "ufs1.img.gz")
    image = tmp_path / "disk.img"
    was = blob.source_version(blob.LocalDisk(image))
    assert was and index.other_source({"source_version": was}, blob.LocalDisk(image)) is False
    os.utime(image, ns=(1, 1))
    now = blob.LocalDisk(image)
    assert index.other_source({"source_version": was}, now) and not index.other_source({}, now)
    source, volume = _open(tmp_path, "ufs1.img.gz")
    source.left = 0
    with pytest.raises(index.SourceGone) as raised:
        index.build_index(volume, source, tmp_path / "ix", log=lambda m: None)
    assert "is kept" not in str(raised.value)


def test_a_source_with_no_strong_version_is_not_compared():
    weak = object.__new__(blob.RemoteDisk)
    weak.version, weak.identity, weak.store, weak.audit = blob.WEAK, "x", None, None
    assert blob.source_version(weak) is None
    weak.version = blob.STRONG
    assert blob.source_version(weak)
    assert blob.source_version(SimpleNamespace(cdexp_sources=[weak.opened_version, "b"])) != blob.source_version(weak)
    assert blob.source_version(SimpleNamespace(cdexp_sources=["a", None])) is None
    assert blob.source_version(SimpleNamespace(fh=weak)) is None        # not opened by cli.open_any: not guessed at


def test_the_command_ends_as_incomplete(tmp_path, monkeypatch, capsys):
    _, _, places = _reads(tmp_path, "ufs1.img.gz")
    real, read = index._build_optical, blob.LocalDisk.read

    def failing(self, n=-1):
        here = self.tell()
        if here <= places[-1] < here + n:
            exc = blob.RemoteError(GONE)
            unread.met(exc, self)
            raise exc
        return read(self, n)

    def build(*args):                       # from the build on: what is read to open the volume is given
        monkeypatch.setattr(blob.LocalDisk, "read", failing)
        return real(*args)
    monkeypatch.setattr(index, "_build_optical", build)
    with pytest.raises(SystemExit) as ended:
        cli.main(["index", str(tmp_path / "disk.img")])
    out = capsys.readouterr()
    assert ended.value.code == account.EXIT_STATUS and json.loads(out.out)["unanswered_dirs"] == "1"
    assert "1 folder of the volume was not read when its index was built" in out.err


def test_the_gui_job_says_what_is_missing_or_that_the_earlier_index_stays(server, env, fat_image, monkeypatch):  # noqa: F811
    real = index._children

    def flaky(node):
        if str(getattr(node, "name", "")).lower() == "system32":
            raise blob.RemoteError(GONE)
        return real(node)
    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    label = next(v for v in server.json("GET", "/api/disks/t")["volumes"] if v["fs_type"] == "fat")["label"]

    def job():
        started = server.json("POST", vol_url("t", label, "index"), {"rebuild": True}, expect=202)["job"]["id"]
        return server.wait_job(started)
    monkeypatch.setattr(index, "_children", flaky)
    first = job()
    assert first["incomplete"] is True and first["source_failures"]["index_folders"] == 1 and "kept_before" not in first
    monkeypatch.setattr(index, "_children", real)
    whole = job()
    assert "source_failures" not in whole and "incomplete" not in whole
    monkeypatch.setattr(index, "_children", flaky)
    last = job()
    assert last["status"] == "done" and last["kept_before"] is True and last["message"].startswith("Not replaced: ")
    assert "source_failures" not in last and "gaps" not in last["message"]
    assert not {"incomplete", "unreadable_dirs", "unreadable_paths", "unanswered_dirs"} & set(last)
    folder = next(r["path"] for r in server.json("GET", vol_url("t", label, "find", pattern="System32")))
    assert server.json("GET", vol_url("t", label, "ls", path=folder))


@pytest.mark.parametrize("answered", [False, True], ids=["not given", "damaged"])
def test_the_gui_job_gives_the_gaps_of_the_earlier_index_that_stays(server, env, fat_image, monkeypatch, answered):  # noqa: F811
    real, failing = index._children, {}

    def flaky(node):
        exc = failing.get(type(node).__name__) or failing.get(str(getattr(node, "name", "")).lower())
        if exc:
            raise exc
        return real(node)
    monkeypatch.setattr(index, "_children", flaky)
    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    label = next(v for v in server.json("GET", "/api/disks/t")["volumes"] if v["fs_type"] == "fat")["label"]

    def job():
        return server.wait_job(server.json("POST", vol_url("t", label, "index"), {"rebuild": True}, expect=202)["job"]["id"])
    gaps = ("incomplete", "unreadable_dirs", "unreadable_paths", "unanswered_dirs")
    failing["system32"] = ValueError("damaged") if answered else blob.RemoteError(GONE)
    first = job()
    assert [first[k] for k in gaps[:2]] == [True, 1] and first["unanswered_dirs"] == (0 if answered else 1)
    failing["RootDirectory"] = blob.RemoteError(GONE)   # the root folder now: anything can be missing
    last = job()
    assert last["kept_before"] is True and last["status"] == "done"
    assert {k: last[k] for k in gaps} == {k: first[k] for k in gaps}
    assert last["message"].startswith("Not replaced: ")
    assert last["message"].endswith("It has gaps of its own: " + first["message"].split("with gaps: ")[1])


@pytest.mark.parametrize("name, wanted", [("ufs1.img.gz", 1), ("vmfs5.bin.gz", 1), ("cramfs.img.xz", 1)])
def test_a_reader_names_what_was_not_given(tmp_path, name, wanted):
    """Not "anything can be missing", nor no index at all: the one entry, or the folder it is in."""
    _, _, places = _reads(tmp_path, name)
    source, volume = _open(tmp_path, name)
    source.bad = places[-1]
    ix = index.build_index(volume, source, tmp_path / "short", log=lambda m: None)
    named = json.loads(ix.meta()["unanswered_paths"])
    assert len(named) == wanted == ix.unanswered() and "/" not in named and ix.lookup(named[0]) is not None
    ix.db.close()
