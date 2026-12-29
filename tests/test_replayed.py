"""A volume with its journal replayed in memory, LABEL@replayed (cdexp/replayed.py).

kernel-ext4-cut is a volume Linux 6.8 was cut off from while it was mounted, with what Linux lists before and after its
replay. Journals with checksums and damage are written over it here by tests/linuxvm/given.py, which also gave such
volumes to that kernel in a VM: OUTCOMES is what it did."""

import collections
import hashlib
import io
import json
import lzma
import random
import sqlite3
import struct
import sys
from pathlib import Path

import pytest

from cdexp import cli, disk, jbd2, notreplayed, replayed as R
from cdexp.blob import RemoteError

from test_gui import env, server  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"
MAGIC = struct.pack(">I", jbd2.MAGIC)


def _raw(name="ext4-cut"):
    return bytearray(lzma.decompress((FIXTURES / f"kernel-{name}.img.xz").read_bytes()))


def _seen(name="ext4-cut"):
    return json.loads(lzma.decompress((FIXTURES / f"kernel-{name}.json.xz").read_bytes()))


@pytest.fixture
def tools(monkeypatch):
    monkeypatch.syspath_prepend(str(FIXTURES.parent / "linuxvm"))
    import compare
    import given

    monkeypatch.setattr(cli, "log", cli.log)            # compare.open_session puts its own there: undone with this
    yield collections.namedtuple("Tools", "compare given")(compare, given)
    for module in ("compare", "given", "filesystems"):
        sys.modules.pop(module, None)


def _volume(data):
    return disk.Volume("0", 0, len(data), "", io.BytesIO(bytes(data)), *disk.detect_filesystem(io.BytesIO(bytes(data))))


def _view(data):
    volume = _volume(data)
    volume.fs = disk.detect_filesystem(volume.fh)[1]
    return R.view_of(volume)


def _names(volume, folder="/d"):
    return {c.filename for c in volume.fs.get(folder).iterdir()} - {".", ".."}


class Journal:
    """The image with these transactions as its journal, and nothing else in it."""

    def __init__(self, given, data=None):
        self.given, self.data = given, _raw() if data is None else data
        self.own, runs = given.two_transactions(self.data)
        self.place = [b for start, count in runs for b in range(start, start + count)]

    def write(self, transactions=None, mode="none", start=1, sequence=9, **more):
        data = bytearray(self.data)
        for block in self.place:
            data[block * 1024:(block + 1) * 1024] = bytes(1024)
        sb, blocks = self.given.journal_blocks(self.own if transactions is None else transactions, mode, 1,
                                               len(self.place), start, sequence, **more)
        for number, raw in {0: sb, **blocks}.items():
            data[self.place[number] * 1024:(self.place[number] + 1) * 1024] = raw
        return data


# -- against Linux ---------------------------------------------------------------------------------------------------

def test_the_view_is_what_linux_shows_after_its_replay(tools, tmp_path, monkeypatch, env):
    monkeypatch.setattr(cli, "log", cli.log)
    image = tmp_path / "cut.img"
    image.write_bytes(bytes(_raw()))
    seen = _seen()
    for label, view in (("0", "view"), ("0@replayed", "replayed")):
        session, _ = tools.compare.open_session(image, label)
        report = tools.compare.Report()
        tools.compare.compare_live(session, report, seen[view])
        session.close()
        assert report.differences == [] and report.live["entries"] > 5
    assert hashlib.sha256(image.read_bytes()).hexdigest() == seen["sha256"]


BAD = "has a wrong checksum, so Linux would not mount the volume"
# (checksums, damage, in which of three transactions, async_commit) -> the transactions replayed, or why not
OUTCOMES = [
    *((mode, "", 0, False, 3) for mode in ("none", "v1", "v2", "v3")),
    *(("none", damage, 1, False, 3) for damage in ("descriptor", "copy", "commit", "revoke")),
    *((mode, damage, 1, False, BAD) for mode in ("v1", "v2", "v3") for damage in ("descriptor", "copy", "commit")),
    ("v2", "revoke", 1, False, BAD), ("v3", "revoke", 1, False, BAD), ("v1", "revoke", 1, False, 3),
    ("v2", "copy", 1, True, BAD), ("v3", "copy", 1, True, BAD), ("v3", "descriptor", 1, True, BAD),
    *((mode, "commit tail", 1, False, 3) for mode in ("v2", "v3")),
    ("v3", "commit pad", 1, False, BAD),
    *((mode, damage, 1, False, 1) for mode in ("v2", "v3") for damage in ("descriptor stale", "commit stale")),
    ("v1", "commit stale", 1, False, 1),
    ("v2", "commit stale", 0, False, BAD),
    *((mode, "no commit", 1, False, 1) for mode in ("none", "v1", "v2", "v3")),
    *((mode, "commit", 1, True, 1) for mode in ("v2", "v3")),
    ("v1", "commit", 1, True, BAD), ("v1", "commit", 2, True, 2),
    *((mode, "superblock", 0, False, "superblock's checksum is wrong") for mode in ("v2", "v3")),
    ("none", "no commit", 0, False, "no whole transaction"),
]


@pytest.mark.parametrize("mode,damage,hit,asynchronous,outcome", OUTCOMES)
def test_a_wrong_checksum_does_what_it_does_in_linux(tools, mode, damage, hit, asynchronous, outcome):
    journal = Journal(tools.given)
    first, second = journal.own
    data = journal.write([first, (second[0], [7000]), (first[0], [])], mode, start=1018, wide=mode == "v3",
                         damage=damage, hit=hit, asynchronous=asynchronous)
    if isinstance(outcome, str):
        with pytest.raises(R.NoReplay, match=outcome):
            _view(data)
        return
    view = _view(data)
    assert view.replay.transactions == outcome
    assert view.fs.get("/d/written.txt").open().read()[:4] == (b"once", b"over", b"once")[outcome - 1]


def test_of_two_bad_commit_blocks_the_last_ends_the_log_where_commits_are_asynchronous(tools):
    """Seed 670 of the VM's journals: Linux went on to the copies of the first."""
    journal = Journal(tools.given)
    data = journal.write(mode="v2", asynchronous=True)
    commits = [n for n in range(1, 40) if _block(data, journal.place[n])[:8] == MAGIC + bytes([0, 0, 0, 2])]
    for number in commits:
        data[journal.place[number] * 1024 + 41] ^= 1
    assert len(commits) == 2 and _view(data).replay.transactions == 1


def test_a_bad_commit_block_numbered_0(tools):
    """Linux 6.8 keeps a failed commit's number, and takes 0 for none: the volume mounts, with what was before it."""
    journal = Journal(tools.given)
    transactions = journal.own
    view = _view(journal.write(transactions, "v3", sequence=0xFFFFFFFF, damage="commit", hit=1))
    assert (view.replay.transactions, view.replay.last) == (1, 0xFFFFFFFF)
    with pytest.raises(R.NoReplay, match="that number"):
        _view(journal.write(transactions, "v3", sequence=0xFFFFFFFF, damage="commit", hit=1, asynchronous=True))


# -- the map ---------------------------------------------------------------------------------------------------------

def _block(data, number):
    return bytes(data[number * 1024:(number + 1) * 1024])


def _read(view, block):
    view.fh.seek(block * 1024)
    return view.fh.read(1024)


def test_the_last_copy_counts_and_a_revoked_one_does_not(tools):
    journal = Journal(tools.given)
    a, b, c, d, e = 7000, 7001, 7002, 7003, 7004
    view = _view(journal.write([({a: b"1" * 1024, b: b"1" * 1024, c: b"1" * 1024}, []),
                                ({a: b"2" * 1024, d: b"2" * 1024}, [b]), ({b: b"3" * 1024, e: b"3" * 1024}, [d, e])]))
    assert [_read(view, n)[:1] for n in (a, b)] == [b"2", b"3"]
    assert _read(view, c)[:1] == b"1" and _read(view, d) == _block(journal.data, d)
    assert _read(view, e) == _block(journal.data, e)        # revoked by the transaction that logged it
    assert (view.replay.transactions, view.replay.blocks, view.replay.differs) == (3, 3, 3)


def test_a_copy_that_began_with_the_magic_gets_it_back(tools):
    journal = Journal(tools.given)
    want = MAGIC + bytes(range(256)) * 3 + b"x" * 252
    view = _view(journal.write([({7000: want}, [])], "v2"))
    assert _read(view, 7000) == want
    for at, n in ((0, 1), (1, 2), (2, 10), (3, 1), (4, 4)):
        view.fh.seek(7000 * 1024 + at)
        assert view.fh.read(n) == want[at:at + n]


def test_reads_of_any_place_and_length_agree_with_a_replayed_copy(tools):
    journal, chance = Journal(tools.given), random.Random(5)
    blocks = {n: chance.randbytes(1024) for n in (6990, 7000, 7001, 7003, 8191)}
    data = journal.write([(blocks, [])], start=len(journal.place) - 3)
    view, want = _view(data), bytearray(data)
    for n, copy in blocks.items():
        want[n * 1024:(n + 1) * 1024] = copy
    view.fh.seek(0)
    assert view.fh.read() == want
    for _ in range(400):
        at, n = chance.randrange(6980 * 1024, len(want)), chance.choice([1, 3, 700, 1024, 5000, 40000])
        view.fh.seek(at)
        assert view.fh.read(n) == want[at:at + n]
        assert view.fh.tell() == min(at + n, len(want))
    assert [b for b, _ in view.fh.copies(7000 * 1024 + 1023, 2)] == [7000, 7001]
    assert view.fh.copies(7002 * 1024, 1024) == [] and view.fh.copies(7000 * 1024, 0) == []


def test_a_copy_no_longer_there_is_an_error_not_a_short_read():
    view = _view(_raw())
    block = view.fh.blocks[0]
    view.fh.base.truncate((view.fh.places[0] & ~1) + 100)
    view.fh.seek(block * 1024)
    with pytest.raises(OSError, match="copy in the journal is not there"):
        view.fh.read(1024)


@pytest.mark.parametrize("block,why", [(8192, "past the volume's end"), (1 << 40, "past the volume's end"),
                                       ("journal", "the journal's own")])
def test_a_journal_that_names_what_it_cannot_is_no_view(tools, block, why):
    journal = Journal(tools.given)
    block = journal.place[5] if block == "journal" else block
    with pytest.raises(R.NoReplay, match=why):
        _view(journal.write([({7000: b"1" * 1024, block: b"1" * 1024}, [])], "v3", wide=True))


def test_the_map_is_refused_past_its_bound_never_cut(tools, monkeypatch):
    journal = Journal(tools.given)
    data = journal.write([({7000 + n: b"1" * 1024 for n in range(20)}, [6000 + n for n in range(8)])])
    assert _view(data).replay.blocks == 20
    for name, most in (("MAX_BLOCKS", 19), ("MAX_BLOCKS", 7), ("MAX_LOGGED", 19)):
        with monkeypatch.context() as patch:
            patch.setattr(R, name, most)
            with pytest.raises(R.NoReplay, match="more than"):
                _view(data)


def test_a_log_that_goes_round_ends(tools):
    """A descriptor whose tags lead the walk back to itself."""
    journal = Journal(tools.given)
    data = journal.write([({7000: b"1" * 1024}, [])])
    sb = journal.place[0] * 1024
    struct.pack_into(">I", data, sb + 16, 4)                        # a ring of three blocks
    data[journal.place[3] * 1024:(journal.place[3] + 1) * 1024] = _block(data, journal.place[1])
    with pytest.raises(R.NoReplay, match="round the whole log"):
        _view(data)


def test_a_source_that_does_not_answer_is_an_error_not_no_view(tools):
    class Gone(io.BytesIO):
        left = None

        def read(self, n=-1):
            if self.left is not None:
                self.left -= 1
                if self.left < 0:
                    raise RemoteError("no answer")
            return super().read(n)
    fh = Gone(bytes(_raw()))
    volume = disk.Volume("0", 0, len(fh.getvalue()), "", fh, *disk.detect_filesystem(fh))
    fh.left = None
    R.view_of(volume)
    failed = 0
    for reads in range(400):
        fh = Gone(bytes(_raw()))
        volume = disk.Volume("0", 0, len(fh.getvalue()), "", fh, *disk.detect_filesystem(fh))
        fh.left = reads
        try:
            R.view_of(volume)
        except RemoteError:
            failed += 1
        else:
            break
    assert failed == reads > 20


def test_damage_never_crashes_and_never_leaves_a_hole(tools):
    """Bytes of the log changed at random: with checksums, no view or the sound one (or a shorter log's)."""
    chance = random.Random(11)
    for mode in ("none", "v1", "v3"):
        journal = Journal(tools.given)
        whole = journal.write(mode=mode, start=1016)
        used = [n for n in range(len(journal.place)) if any(_block(whole, journal.place[n]))]
        sound = _view(whole)
        want = {b: _read(sound, b) for b in sound.fh.blocks}
        for _ in range(120):
            data = bytearray(whole)
            for _ in range(chance.choice([1, 2, 6])):
                block = journal.place[chance.choice(used)]
                data[block * 1024 + chance.choice([chance.randrange(80), chance.randrange(1024)])] ^= chance.randrange(1, 256)
            try:
                view = _view(data)
            except R.NoReplay:
                continue
            for block in view.fh.blocks:
                copy = _read(view, block)
                assert len(copy) == 1024
                if mode == "v3":                    # where the log ends sooner, the first transaction's
                    assert copy == want[block] or view.replay.transactions == 1 and \
                        copy == want[block].replace(b"over", b"once")
            if mode == "v3":
                assert list(view.fh.blocks) == list(sound.fh.blocks)


# -- everywhere a volume is named --------------------------------------------------------------------------------------

SAID = "read with the journal replayed in memory by cdexp"


@pytest.fixture
def cut(env, tmp_path):
    path = tmp_path / "cut.img"
    path.write_bytes(bytes(_raw()))
    return path


def _run(capsys, *args):
    capsys.readouterr()
    cli.main([str(a) for a in args])
    return capsys.readouterr()


def _refused(capsys, *args):
    capsys.readouterr()
    with pytest.raises(SystemExit) as found:
        cli.main([str(a) for a in args])
    return str(found.value) + capsys.readouterr().err


def test_info_lists_it_and_nothing_picks_it(cut, capsys):
    line, = [x for x in _run(capsys, "info", cut).out.splitlines() if "[0@replayed]" in x]
    assert "as Linux would show it after its replay of the journal, computed by cdexp" in line and "13 blocks" in line
    opened = disk.open_source(str(cut))
    assert [v.label for v in disk.volumes(opened)] == ["0"]
    assert disk.get_volume(opened, "auto").label == "0"
    view = disk.get_volume(opened, "0@replayed")
    assert not view.is_contiguous and view.offset is None       # no reader may take its bytes from the disk itself
    assert view.fetch_at == 0
    said = _run(capsys, "ls", cut, "/d")
    assert "deleted.txt" in said.out and SAID not in said.err


def test_each_command_says_what_it_reads(cut, tmp_path, capsys):
    before = cut.read_bytes()
    said = _run(capsys, "ls", cut, "/d", "-v", "0@replayed")
    assert set(said.out.split("\n")) >= {"made.txt", "new name.txt"} and "deleted.txt" not in said.out
    assert f"volume 0@replayed is {SAID}: not as the bytes lie on the disk" in said.err
    said = _run(capsys, "cat", cut, "/d/written.txt", "-v", "0@replayed")
    assert said.out.startswith("over") and SAID in said.err
    assert "made.txt" in (said := _run(capsys, "find", cut, "*.txt", "-v", "0@replayed")).out and SAID in said.err
    out = tmp_path / "out"
    _run(capsys, "cp", "-r", cut, "/d", "-v", "0@replayed", "-o", out)
    import csv

    with open(out / "cdexp-manifest.csv", newline="", encoding="utf-8") as f:
        rows = {row["path"]: row for row in csv.DictReader(f)}
    assert {row["volume"] for row in rows.values()} == {"0@replayed"} and len(rows) == 4
    assert all(SAID in row["notes"] for row in rows.values())
    note = rows["/d/written.txt"]["notes"]
    data = cut.read_bytes()
    assert "3 blocks of its contents from the journal's copies at volume bytes " in note
    places = [int(n) for n in note.split("at volume bytes ")[1].split(")")[0].split(", ")]
    assert b"".join(data[at:at + 1024] for at in places)[:3000] == (out / "d" / "written.txt").read_bytes()
    assert "of its contents" not in rows["/d/kept.txt"]["notes"]
    meta = json.loads(_run(capsys, "volinfo", "--json", cut, "-v", "0@replayed").out)
    assert meta["fields"]["journal_replayed_in_memory"] is True and meta["fields"]["fast_commits_left_out"] == 0
    assert meta["fields"]["journal_blocks_different_in_place"] == 8 and "journal_clean" not in meta["fields"]
    assert cut.read_bytes() == before


def test_its_index_is_its_own(cut, capsys):
    _run(capsys, "index", cut)
    opened = disk.open_source(str(cut))
    first, second = (cli._index_path(str(cut), opened, label) for label in ("0", "0@replayed"))
    before = first.read_bytes()
    _run(capsys, "index", cut, "-v", "0@replayed")
    assert first != second and second.exists() and first.read_bytes() == before
    from cdexp import index

    built = index.open_index(second)
    assert built.complete
    built.db.execute("UPDATE meta SET value = '0' WHERE key = 'replay_reader'")
    built.db.commit()
    assert not built.complete               # made by another reading of the journal
    built.db.close()


def test_the_note_of_the_volume_names_the_view_or_says_why_there_is_none(cut, capsys, tools, tmp_path):
    _run(capsys, "index", cut)
    assert "0@replayed is the volume with its journal replayed" in _run(capsys, "info", cut).out
    assert "-v 0@replayed" in _run(capsys, "volinfo", cut).out
    bad = tmp_path / "bad.img"
    bad.write_bytes(bytes(Journal(tools.given).write(mode="v3", damage="descriptor", hit=1)))
    out = _run(capsys, "info", bad).out
    assert "no 0@replayed view: a descriptor block in transaction 10 has a wrong checksum" in out
    assert "[0@replayed]" not in out
    assert "There is no 0@replayed view of it: a descriptor block" in _run(capsys, "volinfo", bad).out
    assert "a descriptor block" in _refused(capsys, "ls", bad, "-v", "0@replayed")


def test_a_volume_with_nothing_to_replay_says_nothing_of_it(env, tmp_path, capsys):
    for name in ("ext4", "ext4-last-inode", "xfs-v5", "xfs-v4"):
        path = tmp_path / f"{name}.img"
        path.write_bytes(bytes(_raw(name)))
        assert "@replayed" not in _run(capsys, "info", path).out
        assert "no volume '0@replayed'" in _refused(capsys, "ls", path, "-v", "0@replayed")


def test_deleted_files_are_read_from_the_volume_as_it_lies(cut, tmp_path, capsys, monkeypatch):
    for command in (["ext-deleted"], ["ext-journal"]):
        assert "run it on volume 0, not on 0@replayed" in _refused(capsys, *command, cut, "-v", "0@replayed")
    from cdexp import freesearch

    view = disk.get_volume(disk.open_source(str(cut)), "0@replayed")
    with pytest.raises(SystemExit, match="run it on volume 0"):
        freesearch.free_space(view, [])
    assert "from the volume as it lies, 0" in _refused(capsys, "stat", cut, "@40", "-v", "0@replayed")
    listed = {"kind": "dir", "ref": 12, "deleted": 0, "path": "/d"}
    monkeypatch.setattr("cdexp.extdeleted.Layout", lambda *_: 1 / 0)        # not looked at
    assert cli.ext_slack_entries(view, listed) == ([], None)


def test_diff_tells_what_only_one_of_the_two_views_has(cut, capsys):
    """/d/deleted.txt was made in the same tick as /d/renamed.txt, which kept its inode: it was called moved to the new
    name, and the renamed file removed."""
    said = _run(capsys, "diff", cut, cut, "-a", "0", "-b", "0@replayed", "--json")
    rows = {(r["change"], r["path"]): r for r in json.loads(said.out)}
    assert set(rows) == {("added", "/d/made.txt"), ("removed", "/d/deleted.txt"), ("moved", "/d/new name.txt"),
                         ("modified", "/d/written.txt")}
    assert rows["moved", "/d/new name.txt"]["from"] == "/d/renamed.txt"
    before, after = rows["modified", "/d/written.txt"]["detail"].removeprefix("modified ").split(" -> ")
    assert before != after                  # less than a second apart
    sessions = [cli.Session(cli.argparse.Namespace(disk=str(cut), volume=v, rebuild=False)) for v in ("0@replayed", "0")]
    from cdexp import ops

    assert ops.diff_order(*sessions)["older"] == "B" and ops.diff_order(*sessions[::-1])["older"] == "A"
    for session in sessions:
        session.close()


def test_two_files_of_one_tick_that_went_are_not_one_that_came(cut, capsys, tmp_path):
    """Neither can be told to be the new one by its created time and size."""
    from types import SimpleNamespace

    from cdexp import index
    from cdexp.analyses import casework

    def side(names, label):
        path = tmp_path / f"{label}.db"
        built = index.Index(path)
        built._reset()
        built.db.row_factory = sqlite3.Row
        for number, name in names:
            built.db.execute("INSERT INTO entries (path, name, kind, size, ref, deleted, btime, mtime) VALUES "
                             "(?, ?, 'file', 5, ?, 0, 7, 7)", ("/" + name, name, number))
        return SimpleNamespace(index=built, volume=SimpleNamespace(fs_type="ext", label=label), case_insensitive=False,
                               source=label, disk=None)
    options = cli.argparse.Namespace(only=None)
    result = casework.run_diff(side([(20, "a"), (21, "b")], "one"), side([(22, "c")], "two"), options)
    assert sorted(r["change"] for r in result.rows) == ["added", "removed", "removed"]
    result = casework.run_diff(side([(20, "a")], "three"), side([(22, "c")], "four"), options)
    assert [r["change"] for r in result.rows] == ["moved"]


# -- the note ----------------------------------------------------------------------------------------------------------

def test_the_fast_commits_of_a_volume_that_was_cut_off(tools, env, tmp_path, capsys):
    data = _raw("ext4-cut-fast")
    (blocks, _), = [t for t in tools.given.logged(data)[0] if t[0]][-1:]
    at = next(b for b, copy in sorted(blocks.items()) if b"kept.txt" in copy) * 1024
    data[at + 1000] ^= 0xFF                 # something of the whole transactions not in place
    path = tmp_path / "fast.img"
    path.write_bytes(bytes(data))
    line, = [x for x in _run(capsys, "info", path).out.splitlines() if "[0@replayed]" in x]
    said = line.split("volume 0, ")[1]
    assert said.startswith("the volume as Linux would show it") and "then 3 fast commits, by which 2 blocks differ" in said
    assert "without" not in _run(capsys, "ls", path, "-v", "0@replayed").err
    assert notreplayed.for_index(_view(data)) == (_view(data).replay.note, False)
    path.write_bytes(bytes(_raw("ext4-cut-fast")))
    session, _ = tools.compare.open_session(path)
    seen, report = _seen("ext4-cut-fast"), tools.compare.Report()
    tools.compare.compare_replayed(session, report, {**seen, "cut": 1790000000100000000}, path)
    session.close()
    assert report.differences == [] and report.live["replayed views with fast commits"] == 1


def test_the_orphan_list_is_counted_as_the_replay_leaves_it(tools):
    journal = Journal(tools.given)
    table = next(b for b, c in journal.own[0][0].items() if b == 37)
    copy, superblock = (bytearray(journal.own[0][0][b]) for b in (table, 1))
    volume = _volume(journal.data)
    first = volume.fs._read_group_desc(0).bg_inode_table_lo
    size = volume.fs.sb.s_inode_size

    def view(links):
        blocks = {1: bytearray(superblock)}
        struct.pack_into("<I", blocks[1], 0xE8, links[0][0])
        for number, following in links:
            block, at = divmod((number - 1) * size, 1024)
            raw = blocks.setdefault(first + block, bytearray(journal.own[0][0].get(
                first + block, _block(journal.data, first + block))))
            struct.pack_into("<I", raw, at + 0x14, following)
        return _view(journal.write([journal.own[0], ({b: bytes(c) for b, c in blocks.items()}, [])])).replay
    assert copy and view([(14, 0)]).orphans == [14]
    found = view([(14, 13), (13, 0)])
    assert found.orphans == [14, 13] and "2 files on the orphan list" in found.note and "not done here" in found.note
    looped = view([(14, 13), (13, 14)])
    assert looped.orphans == [14, 13] and "at least 2 files" in looped.note
    assert "orphan" not in _view(journal.data).replay.note


# -- the GUI's API -----------------------------------------------------------------------------------------------------

def test_the_gui_lists_indexes_reads_and_exports_it(cut, tmp_path, server):
    import csv

    from test_gui import vol_url

    server.json("POST", "/api/disks", {"name": "x", "url": str(cut)}, expect=201)
    base, view = server.json("GET", "/api/disks/x")["volumes"]
    assert (base["label"], view["label"], view["offset"], view["fs_type"]) == ("0", "0@replayed", None, "ext")
    assert view["replayed"]["of"] == "0" and view["replayed"]["blocks"] == 13 and "replayed" not in base
    assert view["replayed"]["note"] in view["description"]
    job = server.json("POST", vol_url("x", "0@replayed", "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    base, view = server.json("GET", "/api/disks/x")["volumes"]
    assert view["indexed"] and not base["indexed"] and view["problems"] == [view["replayed"]["note"]]
    assert view["journal_not_replayed"] is False        # nothing was left out of it
    out = tmp_path / "exported"
    job = server.json("POST", vol_url("x", "0@replayed", "export"), {"paths": ["/d"], "output": str(out)}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    with open(out / "cdexp-manifest.csv", newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert {r["volume"] for r in rows} == {"0@replayed"} and all(SAID in r["notes"] for r in rows)


def test_the_view_of_a_volume_at_an_offset(tmp_path, server, capsys):
    from test_gui import vol_url

    path = tmp_path / "at.img"
    path.write_bytes(b"\xA5" * (1 << 20) + bytes(_raw()))
    label = f"at:{1 << 20}@replayed"
    assert "made.txt" in _run(capsys, "ls", path, "/d", "-v", label).out
    assert f"[{label}]" in _run(capsys, "info", path, "-v", f"at:{1 << 20}").out
    server.json("POST", "/api/disks", {"name": "at", "url": str(path)}, expect=201)
    job = server.json("POST", vol_url("at", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    # its metadata too (it was a TypeError: the view has no offset of its own)
    assert "ext" in _run(capsys, "volinfo", path, "-v", label).out
    assert server.json("GET", vol_url("at", label, "metadata"))["fs_type"] == "ext"


def test_a_view_at_an_offset_says_which_partitions_lie_over_it():
    from types import SimpleNamespace

    from cdexp import disk, volmeta

    listed = [disk.Volume("1", (1 << 20) + 4096, 8192, "", None)]
    for label in (f"at:{1 << 20}@replayed", f"at:{1 << 20}:65536@vss1", f"at:{1 << 20}"):
        result = {"fields": {}, "notes": []}
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(disk, "volumes", lambda d, detect: listed)
            volmeta._covered_by_partitions(SimpleNamespace(label=label, offset=None, size=65536), None, result)
        assert result["fields"]["listed_partitions_over_it"] == [{"partition": "1", "from": 4096, "bytes": 8192}]


def test_the_gui_says_why_there_is_no_view(tools, tmp_path, server):
    from test_gui import vol_url

    path = tmp_path / "bad.img"
    path.write_bytes(bytes(Journal(tools.given).write(mode="v3", damage="copy", hit=1)))
    server.json("POST", "/api/disks", {"name": "bad", "url": str(path)}, expect=201)
    base, = server.json("GET", "/api/disks/bad")["volumes"]
    assert "has a wrong checksum" in base["not_replayed"]
    job = server.json("POST", vol_url("bad", "0@replayed", "index"), {}, expect=202)["job"]
    ended = server.wait_job(job["id"])
    assert ended["status"] == "error" and "has a wrong checksum" in json.dumps(ended)


def test_a_source_that_fails_while_the_list_is_made_is_an_error(cut, monkeypatch, capsys):
    def fails(volume):
        raise RemoteError("no answer")
    monkeypatch.setattr(R, "_ext", fails)
    with pytest.raises((RemoteError, SystemExit)):
        cli.main(["info", str(cut)])
    said = capsys.readouterr()
    assert "no answer" in said.err and "view" not in said.out.replace(str(cut), "")     # (its folder can be "wt-review")


def test_what_it_reads_is_fetched_together_and_is_kept_as_the_source_has_it(cut, tmp_path, range_server):
    """A block of the map is a round trip each on a remote disk, unless they are fetched as one batch."""
    from cdexp import index
    from cdexp.blob import RemoteDisk

    remote = RemoteDisk(range_server(cut), cache_dir=tmp_path / "pages", page=4096, readahead=4096)
    batches = []
    fetch = remote.prefetch_ranges
    remote.prefetch_ranges = lambda ranges, *a, **k: (batches.append(list(ranges)), fetch(ranges, *a, **k))[1]
    view = disk.get_volume(remote, "0@replayed")
    assert [(b * 1024, 1024) for b in view.fh.blocks] in batches
    batches.clear()
    built = index.build_index(view, remote, tmp_path / "view.db", log=lambda *_: None)
    built.db.close()
    table = view.fs._read_group_desc(0).bg_inode_table_lo * 1024
    assert batches and batches[0][0][0] == table            # its volume's inode table, though the view is no range of it
    remote.seek(0)
    assert remote.read() == cut.read_bytes()
    remote.close()


def test_a_journal_in_too_many_pieces_is_refused(monkeypatch):
    runs = [(100, 1), (102, 1), (104, 2)]
    blocks = R._Blocks(io.BytesIO(bytes(200 * 1024)), runs, 1024, 200)
    assert [blocks.place(n) // 1024 for n in range(4)] == [100, 102, 104, 105] and blocks.holds(105)
    assert not blocks.holds(101) and not blocks.holds(106)
    with pytest.raises(R.NoReplay, match="which has 4"):
        blocks.read(4)
    monkeypatch.setattr(R, "MAX_RUNS", 2)
    with pytest.raises(R.NoReplay, match="more than 2 pieces"):
        R._Blocks(None, runs, 1024, 200)
    for damaged in ([(None, 3)], [(199, 2)], [(0, 1)]):
        with pytest.raises(R.NoReplay, match="list of blocks is damaged"):
            R._Blocks(None, damaged, 1024, 200)


def test_the_orphans_kept_are_bounded(tools, monkeypatch):
    journal = Journal(tools.given)
    superblock = bytearray(journal.own[0][0][1])
    struct.pack_into("<I", superblock, 0xE8, 14)
    monkeypatch.setattr(R, "MAX_ORPHANS", 0)
    replay = _view(journal.write([journal.own[0], ({1: bytes(superblock)}, [])])).replay
    assert replay.orphans == [] and replay.orphans_more and "is damaged: they are not counted" in replay.note
