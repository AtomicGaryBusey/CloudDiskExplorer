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
import struct
import sys
from pathlib import Path

import pytest

from cdexp import cli, disk, jbd2, replayed as R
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
    a, b, c, d = 7000, 7001, 7002, 7003
    view = _view(journal.write([({a: b"1" * 1024, b: b"1" * 1024, c: b"1" * 1024}, []),
                                ({a: b"2" * 1024, d: b"2" * 1024}, [b]), ({b: b"3" * 1024}, [d])]))
    assert [_read(view, n)[:1] for n in (a, b)] == [b"2", b"3"]
    assert _read(view, c)[:1] == b"1" and _read(view, d) == _block(journal.data, d)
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
