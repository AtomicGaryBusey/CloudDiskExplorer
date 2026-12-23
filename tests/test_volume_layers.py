"""LVM, md RAID and LUKS as Linux itself reads them: small member images Linux's own tools made in a throwaway VM
(tests/linuxvm/volumes.py; its cases are in volcases.py by the names used here) with the size and SHA-256 Linux read
from each assembled device (fixtures/volumes/linux.json). Every sector of the pattern names itself and who wrote it."""

import hashlib
import io
import json
import lzma
from pathlib import Path

import pytest

from cdexp import cli
from cdexp.disk import volumes

FIXTURES = Path(__file__).parent / "fixtures" / "volumes"
LINUX = json.loads((FIXTURES / "linux.json").read_text())


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def members(folder: Path, case: str) -> list[str]:
    """The case's disks, unpacked."""
    paths = []
    with lzma.open(FIXTURES / f"{case}.xz") as f:
        for n, size in enumerate(LINUX[case]["disks"]):
            path = folder / f"{case}-{n}.img"
            path.write_bytes(f.read(size))
            paths.append(str(path))
    return paths


def linux(case: str, n: int = 0) -> tuple[int, str]:
    volume = LINUX[case]["volumes"][n]
    return volume["size"], volume["sha256"]


def digest(stream) -> tuple[int, str]:
    """(size, SHA-256) read in pieces that cross chunks, extents and thin blocks at odd places."""
    stream.seek(0)
    sha, size = hashlib.sha256(), 0
    while data := stream.read(700_001):
        sha.update(data)
        size += len(data)
    return size, sha.hexdigest()


def opened(source: str) -> tuple[tuple[int, str], str]:
    disk = cli.open_any(source)
    try:
        assert disk.size == digest(disk)[0]
        return digest(disk), disk.describe()
    finally:
        disk.close()


# ---------------------------------------------------------------- md

@pytest.mark.parametrize("case, said", [
    ("md-stale-raid5-1.2", "disk 2 (member 1) is stale"),
    ("md-stale-raid1-first-1.2", "disk 1 (member 0) is stale"),
    ("md-recovering-raid1", "disk 3 (member 0) was still being rebuilt"),
    ("md-journal", "disk 4 is the write journal"),
])
def test_an_array_is_read_from_its_current_members_only(env, case, said):
    """A member that failed or was unplugged, one still being rebuilt, and a write journal: dissect.volume read them
    all as members, so the array gave old, foreign or zero bytes with no word."""
    paths = members(env, case)
    for order in (paths, paths[::-1]):
        got, described = opened("md:" + "+".join(order))
        assert got == linux(case)
    assert said in opened("md:" + "+".join(paths))[1]


def test_a_member_given_twice_is_refused(env):
    paths = members(env, "md-journal")
    with pytest.raises(SystemExit, match="two of the disks are member 0"):
        cli.open_any("md:" + "+".join([paths[0], paths[0], paths[1]]))
