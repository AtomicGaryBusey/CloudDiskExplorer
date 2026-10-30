"""SquashFS (cdexp/squashfs.py, read through dissect.squashfs), on images mksquashfs (squashfs-tools 4.7) built from
one tree with gzip and xz compression (tests/fixtures/make-squashfs.sh). The tree holds a small text file, a
1 MiB file over several blocks, an empty file, nested folders and a symlink; every inode's mtime is pinned to
1700000000."""

import functools
import gzip
import hashlib
import io
from pathlib import Path

import pytest

from cdexp import cli
from cdexp.disk import volumes
from cdexp.squashfs import SquashfsError, SquashFsFS, is_squashfs

FIXTURES = Path(__file__).parent / "fixtures"
KINDS = ["gzip", "xz"]
WHEN_NS = 1700000000 * 10**9


@functools.cache
def _image(comp: str) -> bytes:
    return gzip.open(FIXTURES / f"squashfs-{comp}.img.gz").read()


def _manifest() -> dict:
    want = {}
    for line in (FIXTURES / "squashfs-files.txt").read_text().splitlines():
        if line.startswith("#"):
            continue
        if " -> " in line:
            path = line.split(" -> ")[0]
            want[path] = ("symlink", line.split(" -> ")[1].split(" ")[0])
        else:
            path, size, digest = (p.strip() for p in line.split("|"))
            want[path] = ("file", int(size), digest)
    return want


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


@pytest.mark.parametrize("comp", KINDS)
def test_images_read_back(comp):
    fs = SquashFsFS(io.BytesIO(_image(comp)))
    got = {e.path: e for e in fs.entries()}
    assert not fs.problems
    # the directories and the one symlink are present with the right kinds
    assert got["/dir"].kind == "dir" and got["/dir/sub"].kind == "dir"
    assert got["/link"].kind == "symlink" and got["/link"].link == "hello.txt"
    want = _manifest()
    files = {p: v for p, v in want.items() if v[0] == "file"}
    assert {p for p, e in got.items() if e.kind == "file"} == set(files)
    for path, (_, size, digest) in files.items():
        entry = got[path]
        assert entry.kind == "file" and entry.size == size
        assert hashlib.sha256(fs.open(entry).read()).hexdigest() == digest, path
    # mtime pinned by the fixture builder, carried through as nanoseconds
    assert got["/hello.txt"].mtime == WHEN_NS
    # the symlink reads as its target text
    assert fs.open(got["/link"]).read() == b"hello.txt"


def test_reading_the_big_file_in_pieces():
    fs = SquashFsFS(io.BytesIO(_image("gzip")))
    big = fs.entry(next(e.ref for e in fs.entries() if e.path == "/big.bin"))
    whole = fs.open(big).read()
    assert len(whole) == 1048576
    stream = fs.open(big)
    stream.seek(600_001)
    assert stream.read(5000) == whole[600_001:605_001] and big.runs == []


def test_through_the_index_and_the_commands(env, capsys):
    path = env / "squashfs.img"
    path.write_bytes(_image("gzip"))
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type == "squashfs" and vol.fs.describe() == "SquashFS file system"
    cli.main(["ls", str(path), "/dir"])
    assert sorted(capsys.readouterr().out.split()) == ["nested.txt", "sub/"]
    cli.main(["cat", str(path), "/hello.txt"])
    assert capsys.readouterr().out == "hello squashfs\n"


def test_detect_and_unread_promotion():
    # the SquashFS magic is recognised, and a volume that carries it now opens instead of being named unread
    assert is_squashfs(io.BytesIO(_image("xz")))
    from cdexp.disk import UNREAD_FILESYSTEMS

    assert all(magic != b"hsqs" for _, magic, _ in UNREAD_FILESYSTEMS)


def test_a_bad_superblock_is_named_not_read(env):
    data = bytearray(_image("gzip"))
    data[20] = 99                       # the compression id: not one dissect.squashfs knows
    path = env / "bad.img"
    path.write_bytes(bytes(data))
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type is None and "SquashFS, recognised by its superblock but not read" in vol.description


@pytest.mark.parametrize("seed", range(16))
def test_damaged_images_do_not_crash(seed, env):
    import random

    rnd = random.Random(seed)
    data = bytearray(_image(KINDS[seed % 2]))
    for _ in range(rnd.randrange(1, 40)):
        data[rnd.randrange(4, len(data))] = rnd.randrange(256)
    path = env / "fuzz.img"
    path.write_bytes(bytes(data))
    vol, = volumes(cli.open_any(str(path)))        # must not raise
    if vol.fs_type == "squashfs":
        try:
            for e in vol.fs.entries():             # listing must not raise either
                if e.kind == "file":
                    vol.fs.open(e).read(4096)
        except SquashfsError:
            pass
