"""An APFS container whose block 0 is damaged, opened by the superblock of a checkpoint (apple.apfs_superblock_copy)."""

import argparse
import tarfile
from pathlib import Path

import pytest

from cdexp import apple, cli, disk, files
from cdexp.blob import RemoteError
from test_ntfs_damage import BadDisk

FIXTURES = Path(__file__).parent / "fixtures"
START = 20480                       # of the container's partition in each image


@pytest.fixture(scope="module")
def images() -> dict:
    out = {}
    for name in ("apfs-times", "apfs-snapshots"):
        with tarfile.open(FIXTURES / f"{name}.tar.xz") as tar:
            out[name] = max((tar.extractfile(m).read() for m in tar if m.isfile()), key=len)
        assert out[name][START + 32:START + 36] == b"NXSB"
    return out


def _damaged(raw: bytes, how: str) -> BadDisk:
    if how == "unreadable":
        return BadDisk(raw, range(START, START + 4096))
    return BadDisk(raw[:START] + (b"\0" if how == "zeros" else b"\xa5") * 4096 + raw[START + 4096:])


def _listed(source) -> dict:
    found = {}
    for vol in disk.volumes(source):
        if vol.fs_type == "apfs":
            found[vol.label] = {e.path: (e.kind, e.size, e.mtime, vol.fs.open(e).read() if e.kind == "file" else None)
                                for e in vol.fs.entries()}
    return found


@pytest.mark.parametrize("how", ["zeros", "other", "unreadable"])
@pytest.mark.parametrize("name", ["apfs-times", "apfs-snapshots"])
def test_its_volumes_are_listed_as_before(images, name, how):
    want = _listed(BadDisk(images[name]))
    assert want and all(want.values())
    source = _damaged(images[name], how)
    assert _listed(source) == want
    vols = {vol.label: vol for vol in disk.volumes(source)}
    for label in want:
        assert "opened by the one of a checkpoint" in vols[label].trouble and "formatted again" in vols[label].trouble
        assert disk.less_sure(vols[label].fh)
    assert "(APFS container) (block 0, the superblock" in vols["0"].description


def test_its_snapshots_and_the_index(images, tmp_path, monkeypatch):
    monkeypatch.setenv("CDEXP_CACHE", str(tmp_path / "cache"))
    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "config"))
    whole, damaged = tmp_path / "whole.img", tmp_path / "damaged.img"
    whole.write_bytes(images["apfs-snapshots"])
    damaged.write_bytes(_damaged(images["apfs-snapshots"], "zeros").getvalue())
    seen = []
    for path in (whole, damaged):
        vol = next(v for v in disk.volumes(BadDisk(path.read_bytes())) if v.fs_type == "apfs")
        snaps = apple.apfs_snapshots(vol.fh, 0)
        session = cli.Session(argparse.Namespace(disk=str(path), volume=vol.label))
        row = next(r for r in session.index.walk() if r["kind"] == "file" and r["size"])
        seen.append((snaps, row["path"], b"".join(files.stream(session.volume, session.disk, row))))
        said = str(session.index.meta())
        session.close()
        assert ("opened by the one of a checkpoint" in said) == (path is damaged)
    assert seen[0] == seen[1] and seen[0][0]


def test_checkpoints_left_under_something_else_are_not_opened(images, monkeypatch):
    raw = bytearray(images["apfs-times"])
    raw[START:START + 4096] = bytes(4086) + b"SWAPSPACE2"
    assert not _listed(BadDisk(bytes(raw)))
    source = _damaged(images["apfs-times"], "zeros")
    monkeypatch.setattr(disk, "detect_filesystem", lambda fh, tree=None: ("fat", None))
    assert not [v for v in disk.volumes(source) if "apfs" in v.label]


def test_a_checkpoint_of_a_partition_is_not_the_disks(images):
    """With the start of the disk damaged, its partition is found by the partition table's copy at the disk's end."""
    raw = images["apfs-snapshots"]
    source = BadDisk(b"\xa5" * 4096 + raw[4096:])
    assert _listed(source) == _listed(BadDisk(raw)) != {}
    assert not any("checkpoint" in (vol.trouble or "") for vol in disk.volumes(source))


def test_a_container_that_cannot_be_opened_says_why(images):
    raw = bytearray(images["apfs-snapshots"])
    raw[316 * 4096:317 * 4096] = b"\xa5" * 4096                          # its volumes' object map
    said = next(vol.trouble for vol in disk.volumes(BadDisk(bytes(raw))) if vol.trouble)
    assert said == "APFS container, its volumes not listed: what is there ends too early"


def test_the_newest_checkpoint_is_taken(images):
    """An older one would list the container as it was before. Block 0 has the newest one's transaction number."""
    for name, raw in images.items():
        _, block = apple.apfs_superblock_copy(BadDisk(raw[START:]))
        assert block[16:24] == raw[START + 16:START + 24], name


def test_a_superblock_whose_checksum_or_place_does_not_hold_is_not_taken(images):
    raw = bytearray(images["apfs-times"][START:])
    raw[:4096] = bytes(4096)
    at, block = apple.apfs_superblock_copy(BadDisk(bytes(raw)))
    assert raw[at:at + 4096] == block and apple.apfs_superblock_copy(BadDisk(bytes(raw[4096 * 400:]))) is None
    moved = bytes(4096 * 9) + block                                     # past the end of its own checkpoints
    assert apple.apfs_superblock_copy(BadDisk(moved)) is None
    assert apple.apfs_superblock_copy(BadDisk(bytes(at) + block)) == (at, block)
    for place in range(4096, 1 << 17, 4096):
        raw[place + 200] ^= 1
    assert apple.apfs_superblock_copy(BadDisk(bytes(raw))) is None


def test_a_source_that_does_not_answer_is_raised(images):
    raw = images["apfs-times"][START:]
    with pytest.raises(RemoteError):
        apple.apfs_superblock_copy(BadDisk(raw, range(4096, 8192), lambda at: RemoteError("no answer")))
    whole = apple.apfs_superblock_copy(BadDisk(raw))
    assert whole and apple.apfs_superblock_copy(BadDisk(raw, range(4096, 8192))) == whole       # damage beside it
    at = whole[0]
    older = apple.apfs_superblock_copy(BadDisk(raw, range(at, at + 4096)))                      # and of the newest
    assert older and older[0] != at


def test_a_volume_that_starts_as_another_is_not_read_for_checkpoints():
    """A source that does not give a sector the volume does not need kept a floppy from being listed."""
    raw = b"XFSB" + bytes((1 << 20) - 4)
    listed = disk.volumes(BadDisk(raw, range(8192, 12288), lambda at: RemoteError("no answer")), detect=False)
    assert [vol.label for vol in listed] == ["0"] and not listed[0].trouble


def test_a_listing_the_source_does_not_answer_is_raised(images):
    """Past the superblocks, in what the listing of the volumes reads: never "no volumes" for a source that is away."""
    raw = _damaged(images["apfs-snapshots"], "zeros").getvalue()
    source = BadDisk(raw, range(316 * 4096, 317 * 4096), lambda at: RemoteError("no answer"))
    with pytest.raises(RemoteError):
        disk.volumes(source)
    container = disk.Volume("0", START, len(raw) - START, "", disk.SubFile(source, START, len(raw) - START))
    with pytest.raises(RemoteError):                    # by itself too: what calls it need not watch for that
        disk._apfs_volumes(container)
