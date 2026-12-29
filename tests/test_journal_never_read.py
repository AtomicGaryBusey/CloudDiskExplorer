"""A journal on sectors that the image's acquisition could not read is not taken for one that ends there: such sectors
read as zeros, and the first block that is not the journal's own ends it. cdexp said that all was in place, and that the
files read as Linux would show them (2026-12-28)."""

import argparse
import json
import shutil

import pytest
from test_gui import env  # noqa: F401  (fixture)
from test_never_read import recorded  # noqa: F401  (fixture)
from test_not_replayed import _raw

from cdexp import cli, neverread, notreplayed, replayed
from cdexp.disk import get_volume

DESCRIPTOR, COMMIT, SECOND = 166, 194, 196         # ext4-cut's journal: sectors of its first transaction, and the next one's
IN_PLACE = "is in place already: the files read as Linux would show them"
LOST = "of what tells it, up to 512 of the bytes read for it lie on sectors the acquisition could not read"


@pytest.fixture
def image(env, recorded):  # noqa: F811
    def make(name, zeros=(), lost=None):
        data = _raw(name)
        for sector in zeros:
            data[sector * 512:(sector + 1) * 512] = bytes(512)
        path = env / f"{name}.img"
        path.write_bytes(data)
        recorded.lost[path.name] = list(zeros if lost is None else lost)
        shutil.rmtree(env / "cache", ignore_errors=True)
        return path
    return make


def _index(path, label="0"):
    session = cli.Session(argparse.Namespace(disk=str(path), volume=label))
    try:
        return session.index.problems(), json.loads(session.index.meta()["journal_not_replayed"])
    finally:
        session.close()


def _volume(path):
    disk = cli.Session(argparse.Namespace(disk=str(path), volume="0"), need_volume=False).disk
    return disk, get_volume(disk, "0")


@pytest.mark.parametrize("sector", [DESCRIPTOR, COMMIT])
def test_a_lost_sector_of_the_journal_is_not_its_end(image, sector, capsys):
    path = image("ext4-cut", [sector])
    problems, verdict = _index(path)
    assert verdict is None
    assert problems[0].startswith("the journal needs recovery: ") and "is not known: " + LOST in problems[0]
    assert f"disk bytes {sector * 512}-{sector * 512 + 511}" in problems[0] and IN_PLACE not in problems[0]
    assert problems[0].count("lie on sectors the acquisition could not read") == 2       # here, and why there is no view
    assert "There is no 0@replayed view of it: " in problems[0]
    capsys.readouterr()
    cli.main(["volinfo", "--json", str(path)])
    found = json.loads(capsys.readouterr().out)["fields"]
    assert found["journal_clean"] is None and found["journal_transactions_to_replay"] is None


def test_zeros_that_the_image_does_record_as_read_are_the_journals_end(image):
    """The control: what the disk itself held there."""
    disk, volume = _volume(image("ext4-cut", [DESCRIPTOR], lost=[]))
    try:
        found = notreplayed.read(volume)
        assert found.state == "pending" and not found.unread and IN_PLACE in notreplayed.describe(volume, found)[0]
        assert replayed.offered(volume) == (None, None)
    finally:
        disk.close()


def test_what_is_still_found_is_said_with_what_can_be_wrong_with_it(image):
    path = image("ext4-cut", [SECOND])
    problems, verdict = _index(path)
    assert verdict is True and ". This can be wrong: " + LOST in problems[0]
    problems, verdict = _index(path, "0@replayed")
    assert verdict is None
    assert ". Of what it was made from, up to 512 of the bytes" in problems[0]
    assert "transactions can be missing from it" in problems[0]


@pytest.mark.parametrize("name", ["ext4-cut", "xfs-cut"])
def test_every_view_says_what_of_its_journal_was_lost(image, name, capsys):
    """An XFS view has a note of its own, which did not (our commit security review of c6e38fe0)."""
    whole = image(name, lost=[])
    problems, verdict = _index(whole, "0@replayed")
    assert verdict is False and "the volume as Linux would show it after its replay" in problems[0]
    path = image(name, lost=range(whole.stat().st_size // 512))
    problems, verdict = _index(path, "0@replayed")
    assert verdict is None and ". Of what it was made from, up to " in problems[0]
    assert "as Linux would show it" not in problems[0] and "which can be less than Linux would: " in problems[0]
    capsys.readouterr()
    cli.main(["volinfo", "--json", str(path), "-v", "0@replayed"])
    assert ". Of what it was made from, up to " in capsys.readouterr().out
    cli.main(["ls", str(path), "/", "-v", "0@replayed"])
    assert ", some of which nobody read, replayed in memory by cdexp" in capsys.readouterr().err


def test_a_lost_sector_elsewhere_changes_nothing(image):
    sound = _index(image("ext4-cut", lost=[]))
    end = len(_raw("ext4-cut")) // 512 - 1
    assert _index(image("ext4-cut", lost=[end])) == sound and sound[1] is True
    assert _index(image("ext4-cut", lost=[end]), "0@replayed")[1] is False


def test_a_log_that_reads_as_clean_may_not_be(image, capsys):
    path = image("xfs-v5", lost=[])
    assert _index(path)[1] is False
    path = image("xfs-v5", lost=range(path.stat().st_size // 512))
    problems, verdict = _index(path)
    assert verdict is None
    assert problems[0].startswith("whether the log holds what is not in place on the volume is not known: it reads as clean, "
                                  "but of what tells it, up to ")
    assert "not unmounted cleanly" not in problems[0]
    capsys.readouterr()
    cli.main(["volinfo", "--json", str(path)])
    assert json.loads(capsys.readouterr().out)["fields"]["journal_clean"] is None


def test_a_journal_that_cannot_be_read_says_the_lost_sectors_too(image, monkeypatch):
    disk, volume = _volume(image("ext4-cut", [34]))         # its superblock
    try:
        found = notreplayed.read(volume)
        assert found.state == "unknown" and found.unread not in found.why
        assert notreplayed.describe(volume, found)[0].count(LOST) == 1

        def broken(base):
            base.fh.seek(34 * 512)
            base.fh.read(512)
            raise ValueError("broken")
        monkeypatch.setattr(replayed, "_ext", broken)
        assert "ValueError: broken). Of it, up to 512 of the bytes" in replayed.offered(volume)[1]
    finally:
        disk.close()


def test_the_disk_is_found_through_the_volume(image):
    disk, volume = _volume(image("ext4-cut", [DESCRIPTOR]))
    try:
        assert neverread.Aside(volume).pending
        volume.fs.fh.seek(0)
        look = neverread.Aside(volume)
        look.during(lambda: (volume.fh.seek(DESCRIPTOR * 512), volume.fh.read(512)))
        assert look.gap.bytes == 512 and look.gap.names == [""]
    finally:
        disk.close()
