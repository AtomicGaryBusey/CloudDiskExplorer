"""VMFS (cdexp/vmfs.py, read through dissect.vmfs), on the VMFS5 and VMFS6 test images from Fox-IT's dissect.vmfs
project (AGPL; see tests/fixtures/vmfs-SOURCE.txt). VMFS cannot be built without an ESXi host, so these are reused
to test cdexp's integration. Each datastore holds known files (small, big), a symlink, a directory and VMDKs.

The images are ~2.1 GiB logical (mostly zeros), so they are gunzipped once to a file per module and opened from a
file handle — dissect.vmfs reads only the metadata, not the whole volume."""

import functools
import gzip
import hashlib
from pathlib import Path

import pytest

from cdexp import cli
from cdexp.disk import volumes
from cdexp.vmfs import Entry, VmfsError, VmfsFS, is_vmfs
import fixturecopy

FIXTURES = Path(__file__).parent / "fixtures"
BIG = b"Kusjes van SRT<3" * (1024 * 64) + b"\n"


@functools.cache
def _image_path(comp: str, _dir: str) -> str:
    out = Path(_dir) / f"{comp}.img"
    with gzip.open(FIXTURES / f"{comp}.bin.gz", "rb") as src, open(out, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)   # sparse: the images are mostly zeros
    return str(out)


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    d = tmp_path_factory.mktemp("vmfs")
    paths = {c: _image_path(c, str(d)) for c in ("vmfs5", "vmfs6")}
    yield paths
    fixturecopy.remove(d, "vmfs")   # tmp_path_factory's folders stay otherwise


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


@pytest.mark.parametrize("comp", ["vmfs5", "vmfs6"])
def test_images_read_back(comp, images):
    with open(images[comp], "rb") as fh:
        assert is_vmfs(fh)
        fs = VmfsFS(fh)
        assert fs.describe().startswith("VMFS6" if comp == "vmfs6" else "VMFS5")
        got = {e.path: e for e in fs.entries()}
        assert not fs.problems
        assert got["/small"].kind == "file" and got["/small"].size == 5
        assert fs.open(fs.entry(got["/small"].ref)).read() == b"tiny\n"
        big = got["/big"]
        assert big.size == len(BIG) and fs.open(fs.entry(big.ref)).read() == BIG
        assert got["/directory"].kind == "dir"
        assert got["/symlink"].kind == "symlink" and got["/symlink"].link.endswith("/small")
        # a datastore holds VMDKs: the descriptor and its flat data file are both listed
        assert got["/normal.vmdk"].kind == "file"
        assert got["/normal-flat.vmdk"].kind == "file" and got["/normal-flat.vmdk"].size > 0
        assert got["/small"].mtime and got["/small"].ctime


def test_through_the_index_and_the_commands(images, env, capsys):
    vol, = volumes(cli.open_any(images["vmfs5"]))
    assert vol.fs_type == "vmfs" and vol.fs.describe().startswith("VMFS5")
    cli.main(["cat", images["vmfs5"], "/small"])
    assert capsys.readouterr().out == "tiny\n"


def test_a_bad_header_is_named_not_read(env):
    # the VMware LVM magic is present (so it is recognised) but there is no real volume behind it
    data = bytearray(0x200000)
    data[0x100000:0x100004] = (0xC001D00D).to_bytes(4, "little")
    path = env / "bad.img"
    path.write_bytes(bytes(data))
    vol, = volumes(cli.open_any(str(path)))
    assert vol.fs_type is None and "VMFS, recognised by its VMware LVM header but not read" in vol.description


# -- hardening for untrusted/crafted images (same guards as the SquashFS/Btrfs readers) --------------------------

class _FakeFd:
    def __init__(self, address, kind="file", children=None, data=b""):
        self.address, self._kind, self._children, self._data, self.mode = address, kind, children or {}, data, 0o644
        self.mtime = self.ctime = self.atime = 0
        self.link = None

    def is_dir(self):
        return self._kind == "dir"

    def is_symlink(self):
        return self._kind == "symlink"

    def is_file(self):
        return self._kind == "file"

    @property
    def size(self):
        return len(self._data)

    def listdir(self):
        out = {".": _DirEnt(self), "..": _DirEnt(self)}
        out.update(self._children)
        return out

    def open(self):
        import io
        return io.BytesIO(self._data)


class _DirEnt:
    def __init__(self, fd):
        self.fd = fd


def _fs_over(root):
    fs = VmfsFS.__new__(VmfsFS)
    fs.problems, fs.unreadable = [], {}
    fs._root_fd = root
    fs.root_entry = Entry("/", "", "dir", 0, root.address)
    fs._by_ref = {root.address: fs.root_entry}
    fs._fds = {root.address: root}
    fs._entries = None
    return fs


def test_directory_cycle_is_listed_once_not_followed():
    child = _FakeFd(300, kind="dir")
    root = _FakeFd(256, kind="dir", children={"loop": _DirEnt(child)})
    child._children = {"back": _DirEnt(root)}
    fs = _fs_over(root)
    fs.entries()
    assert any("cycle in the image" in p for p in fs.problems)
    assert len(fs._entries) < 10


def test_contents_not_swapped_across_descriptors():
    a = _FakeFd(500, data=b"contents of A")
    b = _FakeFd(600, data=b"contents of B")
    root = _FakeFd(256, kind="dir", children={"a": _DirEnt(a), "b": _DirEnt(b)})
    fs = _fs_over(root)
    got = {e.path: e for e in fs.entries()}
    assert got["/a"].ref == 500 and got["/b"].ref == 600
    assert fs.open(fs.entry(500)).read() == b"contents of A"
    assert fs.open(fs.entry(600)).read() == b"contents of B"


def test_depth_cap_stops_a_very_deep_chain():
    from cdexp.vmfs import MAX_DEPTH

    root = _FakeFd(256, kind="dir")
    node = root
    for i in range(MAX_DEPTH + 50):
        child = _FakeFd(1000 + i, kind="dir")
        node._children = {"d": _DirEnt(child)}
        node = child
    fs = _fs_over(root)
    fs.entries()
    assert any(f"deeper than {MAX_DEPTH}" in p for p in fs.problems)


# -- commit security review 2026-10-29 -------------------------------------------------------------------------

def test_symlink_target_is_capped():
    fs = VmfsFS.__new__(VmfsFS)
    fs.problems = []

    class Big:
        size = 50_000
        link = "x" * 50_000

    class Small:
        size = 11
        link = "/vmfs/volumes/x"

    assert fs._link(Big(), "/s") is None
    assert any("symlink target is 50000 bytes" in p for p in fs.problems)
    assert fs._link(Small(), "/s2") == "/vmfs/volumes/x"


class _BadDirEnt:
    @property
    def fd(self):
        raise ValueError("corrupt descriptor")


def test_unreadable_entry_gets_a_safe_ref_not_another_files_bytes():
    good = _FakeFd(1, data=b"the good file")      # a real, small descriptor address
    root = _FakeFd(256, kind="dir", children={"good": _DirEnt(good), "bad": _BadDirEnt()})
    fs = _fs_over(root)
    got = {e.path: e for e in fs.entries()}
    assert got["/bad"].ref < 0                     # negative: cannot collide with a real address
    assert got["/good"].ref == 1
    assert fs.open(fs.entry(got["/good"].ref)).read() == b"the good file"
    with pytest.raises(VmfsError):                 # the stand-in has no descriptor, so open refuses
        fs.open(fs.entry(got["/bad"].ref))
    assert any("not read" in p for p in fs.problems)


@pytest.mark.parametrize("comp", ["vmfs5", "vmfs6"])
def test_files_have_their_place_on_the_volume(comp, images, env, capsys):
    """VMFS files had no runs (allocated null, no owner, nonzero-map --live left them out; found 2026-11-20). Each
    block is resolved as dissect.vmfs reads it and mapped through the LVM's extents to this volume. Files kept in
    their descriptor (resident) have none, nor a flat VMDK of more than MAX_RUN_BLOCKS blocks."""
    import runscheck

    from cdexp import files

    found = runscheck.check(images[comp], "0", capsys, {"/big"})
    assert found["/big"] >= len(BIG)
    import types

    session = cli.Session(types.SimpleNamespace(disk=images[comp], volume="0", rebuild=False))
    for path in ("/small", "/large-flat.vmdk"):
        assert files.open_entry(session.volume, session.index.lookup(path))[1] == [], path
    session.close()


@pytest.mark.parametrize("comp", ["vmfs5", "vmfs6"])
def test_a_vm_disk_in_the_datastore_opens_by_its_descriptor(images, env, comp):
    """The datastore's VMDKs were listed but a VM's disk could not be opened: its descriptor's extent is a file
    beside it in the datastore, and inner: sources had no folder to look in (2026-12-03). The extent is now found
    in the same folder of the same volume, and the disk reads as its flat file does. An RDM is still refused."""
    source = images[comp]
    disk = cli.open_any(f"inner:{source}#/normal.vmdk")
    flat = cli.open_any(f"inner:{source}#/normal-flat.vmdk")
    try:
        assert disk.size == flat.size == 69 << 30
        assert "VMDK, vmfs" in disk.describe()
        for offset in (0, 512, 1 << 20, flat.size - 4096):
            disk.seek(offset)
            flat.seek(offset)
            assert disk.read(4096) == flat.read(4096)
    finally:
        disk.close()
        flat.close()
    with pytest.raises(SystemExit, match="VMFSRDM extents"):
        cli.open_any(f"inner:{source}#/rdm.vmdk")
