"""ext-deleted: a deleted file's blocks that the journal's block bitmaps show to be used again since (the volume is one that Linux 6.8
wrote; every 512 bytes of its files say which file they are of, tests/fixtures/make-ext-given-again.py)."""

import lzma
import re
from pathlib import Path

import pytest

from cdexp import extdeleted, ops
from test_ext_journal import _run

VOLUME = Path(__file__).parent / "fixtures" / "ext4-given-again.img.xz"
STAMP = re.compile(rb"FILE(\d{8}):(\d{6});")
SAID = "150 of 150 blocks held other data since, though none is in use now (another file's, as the journal's block bitmaps show, by "


@pytest.fixture(scope="module")
def volume():
    return lzma.decompress(VOLUME.read_bytes())


def _is_whole(volume, row):
    """Whether what the row's runs hold is the file of its name, from its first sector to its last."""
    said = [STAMP.match(volume, at) for start, size in (map(int, run.split("+")) for run in re.split("[;, ]+", row["data_runs"]))
            for at in range(start, start + size, 512)]
    return [m and (f"f{int(m[1])}", int(m[2])) for m in said] == [(row["likely_name"], n) for n in range(len(said))]


def test_blocks_that_were_given_to_another_file(volume):
    """f60's blocks are free now, and no inode in the journal has them after it: only the bitmaps show the file between."""
    rows = [r for r in _run(volume, "ext-deleted")[0] if r["data_runs"] and r["likely_name"]]
    f60 = next(r for r in rows if r["likely_name"] == "f60")
    assert not _is_whole(volume, f60) and f60["recovery"].startswith("overwritten: " + SAID) and not f60["sha256"]
    whole = [r for r in rows if _is_whole(volume, r)]
    assert len(whole) >= 5 and all(r["recovery"].startswith("recoverable") for r in whole) and any(r["sha256"] for r in whole)


def test_with_room_for_no_group(volume, monkeypatch):
    monkeypatch.setattr(ops, "MAX_BLOCKS_GIVEN_AGAIN", 0)
    assert any(SAID in r["recovery"] for r in _run(volume, "ext-deleted")[0])


def test_used_again():
    def of(*copies):
        return extdeleted.used_again((order, bytes([bits, 0]), named[0] if named else 0) for order, bits, *named in reversed(copies))

    assert of((1, 0b01), (2, 0b00), (5, 0b01), (6, 0b00)) == {0: (2, 5)}            # free by 2, used by 5
    assert of((1, 0b11), (2, 0b10)) == {}                                           # freed, and not used since
    assert of((1, 0), (2, 0b10), (3, 0), (4, 0b11), (5, 0b11)) == {0: (3, 4), 1: (3, 4)}     # the last time counts
    assert of() == of((1, 0)) == {}
    assert extdeleted.used_again([(3, b"\0\x80", 0), (1, b"\0\0", 0)]) == {15: (1, 3)}
    # the journal has the block as metadata: as it was given, or later in the same time in use
    assert of((1, 0), (2, 1, 1), (3, 0)) == of((1, 0), (2, 1), (3, 1, 1), (4, 0)) == {}
    # that says nothing of another time in use, before it or after it
    assert of((1, 0), (2, 1), (3, 0), (4, 1, 1), (5, 0)) == {0: (1, 2)}
    assert of((1, 0), (2, 1, 1), (3, 0), (4, 1), (5, 0)) == {0: (3, 4)}
    assert of((1, 0, 1), (2, 1), (3, 0)) == {0: (1, 2)}                             # while the bitmap has it free
    assert of((1, 0), (2, 0b11, 0b10), (3, 0)) == {0: (1, 2)}                       # another block


def test_a_block_that_was_not_compared_is_never_called_the_files(volume, monkeypatch):
    """With room for any number of checks: the contents of another file get no hash, and what was not compared is said."""
    seen = set()
    for room in [*range(0, 700, 37), 1000, 2500, 5000, 20000]:
        monkeypatch.setattr(ops, "MAX_TOTAL_BITMAP_CHECKS", room)
        f60 = next(r for r in _run(volume, "ext-deleted")[0] if r["likely_name"] == "f60")
        assert not f60["sha256"] and re.search("held other data since|only the first [0-9]+ checked", f60["recovery"]), (room, f60)
        seen.add(f60["recovery"].split(":")[0])
    assert {"overwritten", "150 blocks"} <= seen
