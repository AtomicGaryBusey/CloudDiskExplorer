"""A symbolic link whose target lies in a block of its own (ext past 59 bytes, XFS past the inode's room), when that
block cannot be read: the index gave the link no target and said nothing. A source that does not answer is asked again,
then its error comes out; damage leaves the entry with a note, in the index's `problems`, in `ls -l`, `stat` and the GUI."""

import json
import lzma
import re
from pathlib import Path

import pytest

from cdexp import blob, cli, disk, index
from cdexp.gui import state

FIXTURES = Path(__file__).parent / "fixtures"
IMAGES = [("kernel-ext4.img.xz", "/links/700"), ("kernel-xfs-v5.img.xz", "/links/1023")]


class _Disk(blob.LocalDisk):
    """A disk whose reads of the longest links' target blocks fail, `times` times."""
    error, times, failed = None, 1 << 30, 0

    def read(self, n=-1):
        data = super().read(n)
        if self.error is not None and b"target " * 80 in data and self.failed < self.times:
            self.failed += 1
            raise self.error
        return data


@pytest.fixture
def build(tmp_path, monkeypatch):
    monkeypatch.setattr(index, "DIR_RETRY_WAITS", (0, 0))

    def run(image, error=None, times=1 << 30):
        path = tmp_path / "disk.img"
        path.write_bytes(lzma.decompress((FIXTURES / image).read_bytes()))
        source = _Disk(path)
        volume = disk.volumes(source)[0]
        source.error, source.times = error, times
        ix = index.build_index(volume, source, tmp_path / "ix", log=lambda m: None)
        assert error is None or source.failed
        return ix
    return run


@pytest.mark.parametrize("image, link", IMAGES)
def test_a_damaged_target_is_said(build, image, link):
    whole = build(image)
    good = {r["path"]: r["link"] for r in whole.db.execute("SELECT path, link FROM entries")}
    assert good[link].startswith("target target") and "problems" not in whole.meta()
    whole.db.close()

    ix = build(image, OSError(5, "Input/output error"))
    rows = {r["path"]: r for r in ix.db.execute("SELECT * FROM entries")}
    assert rows.keys() == good.keys()
    row = rows[link]
    assert row["kind"] == "symlink" and row["link"] is None
    note = json.loads(row["ntfs"])["recovery_note"]
    assert note == "its link target could not be read ([Errno 5] Input/output error)"
    assert "uid" in json.loads(row["ntfs"])                 # what its inode says is kept
    assert f"{link}: {note}" in json.loads(ix.meta()["problems"])
    assert cli._link_unread(row) == " -> (its target could not be read)"
    short = next(r for r in rows.values() if r["link"])
    assert good[short["path"]] == short["link"] and cli._link_unread(short) == ""
    fs_type = "ext" if "ext4" in image else "xfs"
    assert state.entry_json(row, fs_type)["entry_note"] == note
    assert "entry_note" not in state.entry_json(short, fs_type)
    ix.db.close()


@pytest.mark.parametrize("image, link", IMAGES)
def test_a_target_of_only_zeros_is_none(build, monkeypatch, image, link):
    """A volume cut off before Linux wrote the target's block: the index gave as many NULs as the link is long."""
    zeroed = []

    class Zeros(_Disk):
        def read(self, n=-1):
            data = super(_Disk, self).read(n)
            if b"target " * 5 in data:              # XFS: a target in several blocks, begun anywhere in the word
                zeroed.append(1)
                data = re.sub(rb"[targe ]{35,}", lambda m: bytes(len(m[0])), data)
            return data
    monkeypatch.setitem(globals(), "_Disk", Zeros)
    ix = build(image)
    row = ix.lookup(link)
    assert zeroed and row["kind"] == "symlink" and row["size"] == int(link.rsplit("/", 1)[1])
    assert row["link"] is None
    assert json.loads(row["ntfs"])["recovery_note"] == "its link target could not be read (its block holds only zeros)"
    ix.db.close()


def test_a_short_target_of_only_zeros_is_none():
    class Link:
        size, link, inum = 5, "\0" * 5, 12

    facts = index._Facts(Link(), lambda child: "symlink", None, False)
    assert facts.link is None and str(facts.link_error) == "its inode holds only zeros"
    Link.link = "\0a\0"                                         # not only zeros: as it is
    assert index._Facts(Link(), lambda child: "symlink", None, False).link == "\0a\0"


@pytest.mark.parametrize("image, link", IMAGES)
def test_a_source_that_does_not_answer_is_asked_again_and_then_said(build, image, link):
    ix = build(image, blob.RemoteError("the source did not answer"), times=1)
    assert ix.lookup(link)["link"].startswith("target target") and "problems" not in ix.meta()
    ix.db.close()
    for error in (blob.RemoteError("the source did not answer"), ConnectionResetError("connection reset")):
        ix = build(image, error)
        assert ix.lookup(link)["link"] is None and str(error) in ix.meta()["problems"]
        assert ix.unanswered(link) == 1 == ix.unanswered() and link in ix.unreadable()
        ix.db.close()
