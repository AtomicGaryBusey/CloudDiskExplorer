"""What a Btrfs log tree holds that is not in place (cdexp/btrfslog.py), against what Linux 6.8 lists before and after it
replayed the same volume's (fixtures/make-btrfs-log.sh)."""

import io
import json
import lzma
import struct
from pathlib import Path

import pytest

from cdexp import btrfs, btrfslog, cli, disk, index, notreplayed, volmeta

FIXTURES = Path(__file__).parent / "fixtures"
START = "the log tree was not replayed: the volume was not unmounted cleanly (or was in use when imaged)"


def _image(name="btrfs-log") -> bytes:
    return lzma.decompress((FIXTURES / f"{name}.img.xz").read_bytes())


def _open(tmp_path, data: bytes):
    path = tmp_path / "v.img"
    path.write_bytes(data)
    opened = cli.open_any(str(path))
    return opened, disk.get_volume(opened, "0")


def _sealed(data: bytearray, at: int, size: int) -> None:
    data[at:at + 4] = btrfs._checksum(0, bytes(data[at + 32:at + size]))[:4]


def test_it_is_what_linux_changes_at_its_next_mount(tmp_path):
    linux = json.loads((FIXTURES / "btrfs-log.json").read_text())
    before, after = ({row[0]: row for row in linux[k]} for k in ("before", "after"))
    opened, volume = _open(tmp_path, _image())
    assert {e.path.strip("/") for e in volume.fs.entries()} == set(before)      # as it lies
    found = notreplayed.read(volume)
    assert sorted(found.added) == sorted(p.rsplit("/")[-1].encode() for p in set(after) - set(before))
    assert sorted(found.removed) == sorted(p.rsplit("/")[-1].encode() for p in set(before) - set(after))
    assert found.inodes == 6 and found.changed == 3 and not found.damaged and not found.at_least
    note, problem = notreplayed.describe(volume, found)
    assert problem and note.startswith(START) and "write 6 files and folders from it" in note
    assert "Not listed here: 4 names (drafts, first.txt, new.txt, third.txt)" in note
    assert "renamed or moved since: 2 names (three.txt, two.txt)" in note
    assert "3 files and folders listed here can have an older size" in note
    opened.close()


def test_volinfo_and_the_index_say_it(tmp_path):
    opened, volume = _open(tmp_path, _image())
    meta = volmeta.read(volume)
    assert meta["fields"]["journal_clean"] is False and meta["fields"]["journal_inodes_not_in_place"] == 6
    assert "journal_blocks_not_in_place" not in meta["fields"]
    assert any(n.startswith(START) for n in meta["notes"])
    built = index.build_index(volume, opened, tmp_path / "i.sqlite", lambda _line: None)
    assert built.problems()[0].startswith(START) and json.loads(built.meta()["journal_not_replayed"]) is True
    built.db.close()
    opened.close()


def test_a_volume_without_a_log_tree_says_nothing(tmp_path):
    data = bytearray(_image())
    struct.pack_into("<Q", data, btrfs.SB_OFFSET + 96, 0)
    _sealed(data, btrfs.SB_OFFSET, 4096)
    opened, volume = _open(tmp_path, bytes(data))
    meta = volmeta.read(volume)
    assert meta["fields"]["journal_clean"] is True and not any("log tree" in n for n in meta["notes"])
    assert notreplayed.for_index(volume) == (None, False)
    opened.close()


def _log_blocks(volume) -> list[int]:
    """Where on the disk the log's own blocks are: its root's, then each subvolume's."""
    reader = btrfslog._Reader(volume.fs)
    sb = volume.fs.fs.sb
    tree = reader.tree(sb.log_root, sb.generation + 1)
    found = [sb.log_root] + [struct.unpack_from("<Q", data, 176)[0] for _, data in reader.items(tree)]
    chunks = volume.fs.fs._logical_fh.chunks
    out = []
    for address in found:
        chunk = next(c for c in chunks if c.offset <= address < c.offset + c.length)
        out.append([stripe.offset + address - chunk.offset for stripe in chunk.stripes])
    return out


@pytest.mark.parametrize("which,said", [(0, "its root was not read"), (2, "the log of subvolume 256 was not read to its end")])
def test_a_damaged_log_is_said_to_be(which, said, tmp_path):
    data = bytearray(_image())
    opened, volume = _open(tmp_path, bytes(data))
    for at in _log_blocks(volume)[which]:
        data[at:at + 4096] = bytes(4096)
    opened.close()
    opened, volume = _open(tmp_path, bytes(data))
    found = notreplayed.read(volume)
    assert said in found.damaged[0] and notreplayed.verdict(found) is True
    assert "The figures can be too low: " + said in notreplayed.describe(volume, found)[0]
    assert found.inodes == (1 if which else 0)                  # the other subvolume's log is still counted
    opened.close()


def test_a_renamed_files_old_name_is_known_from_the_file_too(tmp_path, monkeypatch):
    """Where only the file was synced, and not its folder, the log has no range of the folder's index."""
    monkeypatch.setattr(btrfslog, "DIR_LOG_INDEX", -1)
    opened, volume = _open(tmp_path, _image())
    assert notreplayed.read(volume).removed == [b"three.txt"]
    opened.close()


def test_the_work_has_a_bound(tmp_path, monkeypatch):
    monkeypatch.setattr(btrfslog, "MAX_ITEMS", 12)
    opened, volume = _open(tmp_path, _image())
    found = notreplayed.read(volume)
    assert found.at_least and 0 < found.inodes < 6
    assert "Linux would write at least " in notreplayed.describe(volume, found)[0]
    opened.close()


def test_every_name_of_an_item_is_read():
    ref = struct.pack("<QH", 5, 2) + b"ab" + struct.pack("<QH", 6, 1) + b"c"
    assert list(btrfslog._names(btrfslog.INODE_REF, 257, ref)) == [(257, b"ab"), (257, b"c")]
    ext = struct.pack("<QQH", 300, 5, 2) + b"ab" + struct.pack("<QQH", 301, 6, 1) + b"c"
    assert list(btrfslog._names(btrfslog.INODE_EXTREF, 99, ext)) == [(300, b"ab"), (301, b"c")]


def test_names_are_shown_safely_and_not_without_end():
    said = btrfslog._some([b"n%d" % n for n in range(8)])
    assert said == "n0, n1, n2, n3, n4, and 3 more"
    assert "\n" not in btrfslog._some([b"a\nb"]) and "\u202e" not in btrfslog._some(["\u202ex".encode()])
    assert len(btrfslog._some([b"x" * 255])) == btrfslog.MAX_NAME + 3


def test_a_source_that_does_not_answer_is_no_damaged_log(tmp_path, monkeypatch):
    from cdexp.blob import RemoteError

    opened, volume = _open(tmp_path, _image())

    def gone(*_a):
        raise RemoteError("no answer")
    monkeypatch.setattr(btrfslog._Reader, "tree", gone)
    with pytest.raises(RemoteError):
        notreplayed.read(volume)
    opened.close()
