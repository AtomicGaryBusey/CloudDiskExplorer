"""F2FS (cdexp/f2fs.py), on images Linux 6.1 wrote (tests/fixtures/make-f2fs.sh): mkfs.f2fs's defaults, and the
features Android's userdata uses (extra attributes, creation times, flexible inline xattrs, checksums). Each holds an
inline file, a file over its inode's direct addresses and both direct nodes into an indirect node, a sparse file whose
tail is past a 100 MiB hole, a symlink, a deep folder, a folder of 300 files (dentry blocks, and NAT entries in the
table as well as the checkpoint's journal), and a deleted file. The listing is what Linux read back."""

import functools
import gzip
import hashlib
import io
import random
import struct
from pathlib import Path

import pytest

from cdexp import cli
from cdexp.disk import volumes
from cdexp.f2fs import F2fsError, F2fsFS

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


@functools.cache
def _image(name: str) -> bytes:
    return gzip.open(FIXTURES / f"f2fs-{name}.img.gz").read()


def _listing(name: str) -> dict:
    want = {}
    for line in (FIXTURES / f"f2fs-{name}-files.txt").read_text().splitlines():
        if line.startswith("link "):
            path, target = line[5:].split(" -> ")
            want[path[1:]] = ("symlink", target)
        else:
            digest, path = line.split(" ", 1)
            want[path[1:]] = ("file", digest)
    return want


@pytest.mark.parametrize("name", ["default", "android"])
def test_images_linux_wrote(name):
    fs = F2fsFS(io.BytesIO(_image(name)))
    got = {e.path: e for e in fs.entries()}
    want = _listing(name)
    assert len(want) == 306 and not fs.problems
    for path, (kind, value) in want.items():
        entry = got[path]
        assert entry.kind == kind
        assert (entry.link if kind == "symlink" else hashlib.sha256(fs.open(entry).read()).hexdigest()) == value, path
    assert {p for p, e in got.items() if e.kind != "dir"} == set(want)          # gone.txt, deleted, is not listed
    a = got["/a.txt"]
    assert a.mtime == 1462383899 * 10**9 and a.size == 17 and not a.runs        # inline: no blocks of its own
    assert (a.btime is not None) == (name == "android")                         # i_crtime, an extra attribute
    sparse = got["/docs/sparse.bin"]
    assert sparse.size == 100 * 2**20 + 15 and len(sparse.runs) == 1            # one block after the hole
    assert sum(n for _, n in got["/docs/large.bin"].runs) == 16 * 2**20


def test_through_the_index_and_the_commands(env, capsys):
    path = env / "f2fs.img"
    path.write_bytes(_image("default"))
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type == "f2fs" and vol.fs.describe().startswith("F2FS 1.15")
    cli.main(["ls", str(path), "/docs/deep"])
    assert capsys.readouterr().out.split() == ["er/"]
    cli.main(["cat", str(path), "/a.txt"])
    assert capsys.readouterr().out == "hello from a.txt\n"


def test_a_bad_checkpoint_is_named_not_read(env):
    data = bytearray(_image("default"))
    cp = struct.unpack_from("<I", data, 0x400 + 76)[0]
    for pack in (cp, cp + 512):
        data[pack * 4096 + 8] ^= 0xFF                                          # both packs' checksums fail
    path = env / "bad.img"
    path.write_bytes(bytes(data))
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type is None and "F2FS, recognised by its superblock but not read" in vol.description
    with pytest.raises(F2fsError):
        F2fsFS(io.BytesIO(bytes(data)))


@functools.cache
def _metadata_blocks() -> list[int]:
    """The checkpoint, NAT and node blocks a clean read uses: where damage is tried."""
    fs = F2fsFS(io.BytesIO(_image("default")))
    nodes = {fs.node_address(e.ref) for e in fs.entries()} | {fs.node_address(fs.root_entry.ref)}
    cp, nat = fs.sb["cp_blkaddr"], fs.sb["nat_blkaddr"]
    return sorted(nodes | set(range(cp, cp + 8)) | set(range(nat, nat + 4)))


@pytest.mark.parametrize("seed", range(24))
def test_damaged_metadata_does_not_raise(seed):
    rnd = random.Random(seed)
    data = bytearray(_image("default"))
    blocks = _metadata_blocks()
    for _ in range(rnd.randrange(1, 200)):
        data[rnd.choice(blocks) * 4096 + rnd.randrange(4096)] = rnd.randrange(256)
    try:
        fs = F2fsFS(io.BytesIO(bytes(data)))
    except F2fsError:
        return
    for entry in fs.entries():
        if entry.kind == "file":
            try:
                fs.open(entry).read(1 << 16)
            except F2fsError:
                pass


def _large_bin_tree_named_by_itself() -> bytes:
    """The commit security review: large.bin's double-indirect node is its own indirect node, every entry of which
    names that node again. Read without a check, one 4 KiB block stands for 1018 ** 3 addresses."""
    data = bytearray(_image("default"))
    fs = F2fsFS(io.BytesIO(bytes(data)))
    large = next(e for e in fs.entries() if e.path == "/docs/large.bin")
    inode_at = fs.node_address(large.ref) * 4096
    indirect = struct.unpack_from("<I", data, inode_at + 4052 + 8)[0]          # i_nid[2]
    assert indirect
    struct.pack_into("<Q", data, inode_at + 16, (923 + 2 * 1018 + 2 * 1018 ** 2 + 1018 ** 3) * 4096)
    struct.pack_into("<I", data, inode_at + 4052 + 16, indirect)               # i_nid[4], the double-indirect
    node_at = fs.node_address(indirect) * 4096
    struct.pack_into("<1018I", data, node_at, *[indirect] * 1018)
    return bytes(data)


def test_a_node_named_again_in_a_files_tree_is_read_once():
    import time

    start = time.perf_counter()
    fs = F2fsFS(io.BytesIO(_large_bin_tree_named_by_itself()))
    large = next(e for e in fs.entries() if e.path == "/docs/large.bin")
    assert any("named twice in its tree" in p for p in fs.problems)
    assert fs.open(large).read(4096)
    assert time.perf_counter() - start < 10


def test_a_segment_size_other_than_512_blocks_is_refused():
    """The commit security review: log_blocks_per_seg is a shift count; 0xFFFFFFFF would build a 4-gigabit number."""
    data = bytearray(_image("default"))
    struct.pack_into("<I", data, 0x400 + 20, 0xFFFFFFFF)
    with pytest.raises(F2fsError, match="segments are 512 blocks"):
        F2fsFS(io.BytesIO(bytes(data)))
