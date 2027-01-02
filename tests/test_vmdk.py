"""VMware VMDK sparse extents (cdexp/vmdk.py).

Files come from tests/vmdkwriter.py; libvmdk (pyvmdk 20260714) read the same files byte for byte as cdexp, and on NGDC
2012 Tracy's VMware-made VM.vmdk (12 GiB) 203 sampled MiB were the same through both (docs/research-log.md).
"""

import gzip
import io
import random
import struct
from pathlib import Path

import pytest

import vmdkwriter as vw
from cdexp import cli, vmdk

FIX = Path(__file__).parent / "fixtures"


def _disk(size=8 << 20) -> bytes:
    assert size >= 4 << 20     # the writes below are inside the first 4 MiB
    rng = random.Random(3)
    disk = bytearray(size)
    disk[1 << 20:(1 << 20) + 200_000] = rng.randbytes(200_000)
    disk[(3 << 20) + 100:(3 << 20) + 70_000] = rng.randbytes(69_900)    # crosses a grain boundary
    disk[-512:] = b"LAST" * 128
    return bytes(disk)


@pytest.mark.parametrize("make", [vw.monolithic_sparse, vw.stream_optimized])
def test_a_sparse_extent_reads_as_the_disk(make):
    disk = _disk()
    image = vmdk.VmdkDisk(io.BytesIO(make(disk, gtes=16)))
    assert image.size == len(disk) and image.read() == disk
    for offset, length in ((0, 10), ((1 << 20) - 7, 5000), ((3 << 20) + 65_000, 70_000), (len(disk) - 600, 600)):
        image.seek(offset)
        assert image.read(length) == disk[offset:offset + length]
    image.seek(len(disk) + 100)
    assert image.read(10) == b""


def test_stream_optimized_with_a_short_last_grain():
    disk = random.Random(5).randbytes(3 * 65536 + 4096)       # the last grain is only 4 KiB of the disk
    image = vmdk.VmdkDisk(io.BytesIO(vw.stream_optimized(disk)))
    assert image.read() == disk and "streamOptimized" in image.describe()


def test_a_file_system_inside_a_vmdk(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    floppy = gzip.decompress((FIX / "floppy-1440.img.gz").read_bytes())
    path = tmp_path / "floppy.vmdk"
    path.write_bytes(vw.monolithic_sparse(floppy))
    cli.main(["info", str(path)])
    assert "VMDK, monolithicSparse" in capsys.readouterr().out
    cli.main(["ls", str(path), "/"])
    assert "README.TXT" in capsys.readouterr().out


def test_a_snapshot_disk_is_refused_not_read_as_zeros():
    """A delta disk's unwritten grains are its parent's: reading them as zeros would be wrong evidence."""
    with pytest.raises(vmdk.VmdkError, match="snapshot"):
        vmdk.VmdkDisk(io.BytesIO(vw.monolithic_sparse(_disk(), parent_cid="1a2b3c4d")))


def test_a_last_grain_cut_short_is_refused_not_zero_filled():
    """The zlib truncation audit (2026-10-24): a grain whose stream was cut short (or lost its Adler-32) decompressed
    to what it had without an error, and the last grain was zero-filled to a whole grain: other bytes, silently."""
    disk = random.Random(5).randbytes(3 * 65536 + 4096)
    good = vw.stream_optimized(disk)
    image = vmdk.VmdkDisk(io.BytesIO(good))
    last = image.grains - 1
    at = image.grain_sector(last) * 512
    size = struct.unpack_from("<I", good, at + 8)[0]
    for cut in (4, size // 2):                                          # its Adler-32 only; half its stream
        short = bytearray(good)
        struct.pack_into("<I", short, at + 8, size - cut)
        bad = vmdk.VmdkDisk(io.BytesIO(bytes(short)))
        bad.seek(last * 65536)
        with pytest.raises(vmdk.VmdkReadError, match="cut short"):
            bad.read(10)


def test_damaged_extents_are_errors_not_wrong_data():
    disk = _disk()
    good = vw.stream_optimized(disk)
    image = vmdk.VmdkDisk(io.BytesIO(good))
    first = next(g for g in range(image.grains) if image.grain_sector(g) > 1)
    at = image.grain_sector(first) * 512
    wrong_lba = bytearray(good)
    wrong_lba[at:at + 8] = struct.pack("<Q", 999_999)                     # a marker naming another grain
    with pytest.raises(vmdk.VmdkReadError, match="marker"):
        bad = vmdk.VmdkDisk(io.BytesIO(bytes(wrong_lba)))
        bad.seek(first * 65536)
        bad.read(10)
    huge = bytearray(good)
    huge[at + 8:at + 12] = struct.pack("<I", 1 << 30)                     # an impossible compressed size
    with pytest.raises(vmdk.VmdkReadError, match="impossible"):
        bad = vmdk.VmdkDisk(io.BytesIO(bytes(huge)))
        bad.seek(first * 65536)
        bad.read(10)
    sparse = bytearray(vw.monolithic_sparse(disk))
    struct.pack_into("<Q", sparse, 56, 10 ** 9)                            # the grain directory past the end
    with pytest.raises(vmdk.VmdkError, match="grain directory"):
        vmdk.VmdkDisk(io.BytesIO(bytes(sparse)))
    odd = bytearray(vw.monolithic_sparse(disk))
    struct.pack_into("<Q", odd, 20, 100)                                   # a grain size that is not a power of two
    with pytest.raises(vmdk.VmdkError, match="power of two"):
        vmdk.VmdkDisk(io.BytesIO(bytes(odd)))
    with pytest.raises(OSError):
        vmdk.VmdkDisk(io.BytesIO(vw.monolithic_sparse(disk))).seek(-1)


def test_crafted_descriptors_and_directories_stay_cheap():
    """A descriptor line built to make a regex backtrack, and a grain directory whose entries all name one table,
    neither take long nor make one copy of the table per entry (automated security review)."""
    import time

    disk = _disk()
    sparse = bytearray(vw.monolithic_sparse(disk, gtes=16))
    header = vmdk._header(bytes(sparse[:512]))
    line = b"a" + b" " * 60_000 + b"=" + b" " * 60_000 + b'"x'                    # no closing quote
    at = header["desc_off"] * 512
    sparse[at:at + header["desc_size"] * 512] = line[:header["desc_size"] * 512].ljust(header["desc_size"] * 512, b"\0")
    image = vmdk.VmdkDisk(io.BytesIO(bytes(sparse)))
    assert image.descriptor == {}
    # the line above is cut off before its "=" by the descriptor's size, and any pattern fails on it at once. This one
    # fits: the regex the settings were once read with takes about 7 s to give up on it (cubic in the spaces), the
    # reading now none. A clock, since backtracking is inside one match
    line = b"a=" + b" " * 2_000 + b'x"y'
    again = bytearray(sparse)
    again[at:at + header["desc_size"] * 512] = line.ljust(header["desc_size"] * 512, b"\0")
    start = time.perf_counter()
    vmdk.VmdkDisk(io.BytesIO(bytes(again)))
    assert time.perf_counter() - start < 2
    one = image.gd[0]
    for i in range(len(image.gd)):
        image.gd[i] = one                                                        # every entry names table 0
    for g in range(0, image.grains, image.gtes):
        image.grain_sector(g)
    assert len(image._tables) == 1
    assert image._table_limit * image.gtes * 4 <= vmdk.TABLE_CACHE_BYTES or image._table_limit == 1


def test_descriptor_settings_are_read():
    image = vmdk.VmdkDisk(io.BytesIO(vw.monolithic_sparse(_disk())))
    assert image.descriptor["createType"] == "monolithicSparse" and image.descriptor["parentCID"] == "ffffffff"



def _sets(tmp_path) -> dict:
    """tests/fixtures/vmdk-sets.tar.gz (make-vmdk.sh: qemu-img and qemu-io 7.2) unpacked, and each disk's SHA-256 and
    size as qemu-img convert -O raw read them."""
    import tarfile

    with tarfile.open(Path(__file__).parent / "fixtures" / "vmdk-sets.tar.gz") as t:
        t.extractall(tmp_path, filter="data")
    want = {}
    for line in (Path(__file__).parent / "fixtures" / "vmdk-sets.txt").read_text(encoding="utf-8").splitlines():
        digest, size, name = line.split()
        want[name] = (digest, int(size))
    return want


def _sha(disk) -> str:
    import hashlib

    h = hashlib.sha256()
    disk.seek(0)
    while chunk := disk.read(1 << 24):
        h.update(chunk)
    return h.hexdigest()


@pytest.mark.parametrize("name", ["flat.vmdk", "split.vmdk", "base.vmdk", "child.vmdk", "grandchild.vmdk"])
def test_descriptors_extents_and_snapshot_chains_read_as_qemu_reads_them(tmp_path, monkeypatch, name):
    """A descriptor with a flat extent, one with three sparse extents (4.2 GiB), and a two-level snapshot chain whose
    children wrote patterns and zeros over their parents: each read byte for byte as qemu-img reads it."""
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    digest, size = _sets(tmp_path)[name]
    disk = cli.open_any(str(tmp_path / name))
    assert disk.size == size and _sha(disk) == digest
    disk.close()


def test_a_snapshot_chain_is_checked_not_assumed(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    _sets(tmp_path)
    child = (tmp_path / "child.vmdk").read_bytes()
    (tmp_path / "base.vmdk").rename(tmp_path / "moved.vmdk")
    with pytest.raises(SystemExit, match="parent could not be opened"):           # missing: refused, not zeros
        cli.open_any(str(tmp_path / "child.vmdk"))
    (tmp_path / "moved.vmdk").rename(tmp_path / "base.vmdk")
    at = child.index(b"parentCID=") + len(b"parentCID=")
    (tmp_path / "wrong.vmdk").write_bytes(child[:at] + b"00000000" + child[at + 8:])   # names another parent
    with pytest.raises(SystemExit, match="not the 00000000 this snapshot names"):
        cli.open_any(str(tmp_path / "wrong.vmdk"))
    at = child.index(b'parentFileNameHint="') + len(b'parentFileNameHint="')
    (tmp_path / "loop.vmdk").write_bytes(child[:at] + b"loop.vmdk\"" + child[at + len(b'base.vmdk"'):])
    with pytest.raises(SystemExit):                                                # its own parent: a loop
        cli.open_any(str(tmp_path / "loop.vmdk"))


def test_an_extent_is_opened_by_its_file_name_beside_the_descriptor(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    want = _sets(tmp_path)
    text = (tmp_path / "flat.vmdk").read_text(encoding="utf-8")
    (tmp_path / "far.vmdk").write_text(text.replace('"flat-flat.vmdk"', '"/somewhere/else/../../flat-flat.vmdk"'), encoding="utf-8")
    assert _sha(cli.open_any(str(tmp_path / "far.vmdk"))) == want["flat.vmdk"][0]     # only the name is used
    (tmp_path / "gone.vmdk").write_text(text.replace('"flat-flat.vmdk"', '"missing-flat.vmdk"'), encoding="utf-8")
    with pytest.raises(SystemExit, match="missing-flat.vmdk"):
        cli.open_any(str(tmp_path / "gone.vmdk"))


def test_a_parent_search_from_a_signed_url_does_not_show_the_signature():
    """The commit security review: a failed candidate's error showed the end of its URL, where a SAS query sits."""
    def opener(candidate):
        raise OSError(f"cannot open {candidate}")
    settings = {"parentCID": "1a2b3c4d", "parentFileNameHint": "base.vmdk"}
    with pytest.raises(vmdk.VmdkError) as raised:
        vmdk._find_parent(settings, "https://host.example/c/child.vmdk?sv=1&sig=SECRETSIG", opener)
    assert "SECRETSIG" not in str(raised.value) and "base.vmdk" in str(raised.value)


def test_an_extent_named_many_times_is_opened_once():
    """The commit security review: each extent line opened its file again, with its own caches (up to 4096)."""
    sparse = vw.monolithic_sparse(_disk())
    sectors = vmdk.VmdkDisk(io.BytesIO(sparse)).size // 512
    text = "# Disk DescriptorFile\nCID=12345678\nparentCID=ffffffff\n" + \
        "".join(f'RW {sectors} SPARSE "s.vmdk"\n' for _ in range(100))
    calls = []

    def open_file(name):
        calls.append(name)
        return io.BytesIO(sparse)
    disk = vmdk.VmdkComposite(text, "/x/d.vmdk", open_file)
    assert calls == ["s.vmdk"] and disk.size == 100 * sectors * 512
    assert disk.extents[0][3]._table_limit < vmdk.VmdkDisk(io.BytesIO(sparse))._table_limit



def test_a_descriptor_inside_an_archive_never_looks_on_this_computer(tmp_path, monkeypatch):
    """The cdexp MCP server asked: can an image from evidence (inner:) reach files on the host? A descriptor's
    extents were looked up beside "inner:ARCHIVE#/disk.vmdk" as a host path; they were refused, and from 2026-12-03
    they are read from beside the descriptor inside the same source (a VM's disk in a VMFS datastore). Never from
    this computer: here a file of the extent's name with other bytes sits beside the archive, and the archive's
    copy is what is read; with none in the archive, nothing is. (Parents and backing files are refused there:
    inner: opens images without a parent opener.)"""
    import zipfile

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    _sets(tmp_path)
    inside = bytearray((tmp_path / "flat-flat.vmdk").read_bytes())
    inside[:16] = b"FROM THE ARCHIVE"
    archive = tmp_path / "ev.zip"
    with zipfile.ZipFile(archive, "w") as z:
        for name in ("flat.vmdk", "child.vmdk", "base.vmdk"):
            z.write(tmp_path / name, name)
        z.writestr("flat-flat.vmdk", bytes(inside))
    disk = cli.open_any(f"inner:{archive}#/flat.vmdk")       # the host's flat-flat.vmdk is beside the archive
    try:
        assert disk.read(16) == b"FROM THE ARCHIVE"
    finally:
        disk.close()
    alone = tmp_path / "alone.zip"
    with zipfile.ZipFile(alone, "w") as z:
        z.write(tmp_path / "flat.vmdk", "flat.vmdk")
    with pytest.raises(SystemExit, match="beside the descriptor"):
        cli.open_any(f"inner:{alone}#/flat.vmdk")
    # a snapshot's parent is looked for the same way, from 2026-12-03 (an ESXi snapshot in its datastore): read from
    # the archive as qemu-img reads the chain; with the parent not in the archive, refused, though a base.vmdk is
    # beside the archive on this computer
    digest, size = _sets(tmp_path)["child.vmdk"]
    child = cli.open_any(f"inner:{archive}#/child.vmdk")
    try:
        assert child.size == size and _sha(child) == digest
    finally:
        child.close()
    orphan = tmp_path / "orphan.zip"
    with zipfile.ZipFile(orphan, "w") as z:
        z.write(tmp_path / "child.vmdk", "child.vmdk")
    assert (tmp_path / "base.vmdk").is_file()
    with pytest.raises(SystemExit, match="parent could not be opened"):
        cli.open_any(f"inner:{orphan}#/child.vmdk")
