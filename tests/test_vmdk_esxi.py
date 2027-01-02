"""ESXi snapshot extents in VMDK descriptors (cdexp/vmdk.py: CowdDisk, SeSparseDisk): a -delta.vmdk (COWD,
VMFSSPARSE) and a -sesparse.vmdk (SEsparse, SESPARSE) over a flat base. Neither format is published; both are
written here from qemu's reader of them (block/vmdk.c), with grains written, left to the parent, and written as zeros
or unmapped. Each disk reads as the bytes it was made from, and, where qemu-img is installed, as qemu-img reads it."""

import hashlib
import random
import shutil
import struct
import subprocess

import pytest

from cdexp import cli, vmdk

SECTOR = 512
MIB = 1 << 20


def _descriptor(cid: str, parent_cid: str, create: str, extent: str, hint: str | None = None) -> str:
    lines = ["# Disk DescriptorFile", "version=1", f"CID={cid}", f"parentCID={parent_cid}", f'createType="{create}"']
    if hint:
        lines.append(f'parentFileNameHint="{hint}"')
    return "\n".join(lines + ["", "# Extent description", extent, ""])


def _base(folder, size: int, seed: int) -> bytes:
    data = random.Random(seed).randbytes(size)
    (folder / "base-flat.vmdk").write_bytes(data)
    (folder / "base.vmdk").write_text(_descriptor("aaaa0001", "ffffffff", "vmfs",
                                                  f'RW {size // SECTOR} VMFS "base-flat.vmdk"'), encoding="utf-8")
    return data


def _cowd(folder, base: bytes, grain_sectors: int, writes: dict[int, bytes]) -> bytes:
    """A vmfsSparse snapshot over base.vmdk: `writes` maps grain numbers to their new contents."""
    size, grain = len(base), grain_sectors * SECTOR
    grains = size // grain
    tables = -(-grains // 4096)
    gd_at = 4
    gt_at = gd_at + -(-tables * 4 // SECTOR)
    data_at = gt_at + tables * 4096 * 4 // SECTOR
    header = b"COWD" + struct.pack("<10I", 1, 3, size // SECTOR, grain_sectors, gd_at, tables, 0, 0, 0, 0)
    image = bytearray(header.ljust(gd_at * SECTOR, b"\0"))
    image += b"".join(struct.pack("<I", gt_at + t * 4096 * 4 // SECTOR) for t in range(tables)).ljust(
        (gt_at - gd_at) * SECTOR, b"\0")
    gts = [[0] * 4096 for _ in range(tables)]
    body, at = bytearray(), data_at
    for number in sorted(writes, reverse=True):                        # stored out of order
        gts[number // 4096][number % 4096] = at
        body += writes[number]
        at += grain_sectors
    for gt in gts:
        image += struct.pack("<4096I", *gt)
    image += body
    (folder / "snap-delta.vmdk").write_bytes(bytes(image))
    (folder / "snap.vmdk").write_text(_descriptor("bbbb0002", "aaaa0001", "vmfsSparse",
                                                  f'RW {size // SECTOR} VMFSSPARSE "snap-delta.vmdk"', "base.vmdk"), encoding="utf-8")
    want = bytearray(base)
    for number, contents in writes.items():
        want[number * grain:(number + 1) * grain] = contents
    return bytes(want)


def _sesparse(folder, base: bytes, writes: dict[int, bytes | int], replay: int = 0) -> bytes:
    """A seSparse snapshot over base.vmdk: `writes` maps 4 KiB grain numbers to contents, or to 1 (unmapped) or
    2 (written as zeros). The directory lists its tables out of order, and grains are stored out of order."""
    size = len(base)
    grains = size // 4096
    tables = -(-grains // 4096)
    gd_at, gd_size = 2, 1                                              # one sector: 64 directory entries
    gt_at = gd_at + gd_size
    grains_at = gt_at + tables * 64
    order = list(reversed(range(tables)))                              # directory entry i -> table order[i]
    gts = [[0] * 4096 for _ in range(tables)]
    body, cluster = bytearray(), 0
    for number in sorted(writes, reverse=True):
        value = writes[number]
        if isinstance(value, int):
            entry = value << 60
        else:
            entry = (3 << 60) | ((cluster & 0xFFF) << 48) | (cluster >> 12)
            body += value
            cluster += 1
        gts[order[number // 4096]][number % 4096] = entry
    fields = [0xCAFEBABE, 0x0000000200000001, size // SECTOR, 8, 64, 0, 0, 0, 0, 0,
              1, 1, 0, 0, 0, 0, gd_at, gd_size, gt_at, tables * 64, 0, 0, 0, 0, grains_at, len(body) // SECTOR]
    image = bytearray(struct.pack("<26Q", *fields).ljust(SECTOR, b"\0"))
    image += struct.pack("<4Q", 0xCAFECAFE, 0, 1, replay).ljust(SECTOR, b"\0")
    image += struct.pack(f"<{tables}Q", *[0x1000000000000000 | order[i] for i in range(tables)]).ljust(SECTOR, b"\0")
    for gt in gts:
        image += struct.pack("<4096Q", *gt)
    image += body
    (folder / "snap-sesparse.vmdk").write_bytes(bytes(image))
    (folder / "snap.vmdk").write_text(_descriptor("cccc0003", "aaaa0001", "seSparse",
                                                  f'RW {size // SECTOR} SESPARSE "snap-sesparse.vmdk"', "base.vmdk"), encoding="utf-8")
    want = bytearray(base)
    for number, value in writes.items():
        want[number * 4096:(number + 1) * 4096] = bytes(4096) if isinstance(value, int) else value
    return bytes(want)


def _read(path) -> bytes:
    disk = cli.open_any(str(path))
    try:
        disk.seek(0)
        return disk.read()
    finally:
        disk.close()


def _qemu(path, tmp_path) -> bytes | None:
    if shutil.which("qemu-img") is None:
        return None
    out = tmp_path / "qemu.raw"
    subprocess.run(["qemu-img", "convert", "-O", "raw", str(path), str(out)], check=True, capture_output=True)
    return out.read_bytes()


def test_a_vmfs_sparse_snapshot_reads_as_written_and_as_qemu_reads_it(tmp_path):
    rng = random.Random(5)
    base = _base(tmp_path, 3 * MIB, 1)
    grain = 2 * SECTOR
    writes = {n: rng.randbytes(grain) for n in (0, 1, 7, 1500, 3071)}
    want = _cowd(tmp_path, base, 2, writes)
    got = _read(tmp_path / "snap.vmdk")
    assert got == want and got != base
    qemu = _qemu(tmp_path / "snap.vmdk", tmp_path)
    if qemu is not None:
        assert hashlib.sha256(qemu).hexdigest() == hashlib.sha256(got).hexdigest()


def test_a_sesparse_snapshot_reads_as_written_and_as_qemu_reads_it(tmp_path):
    """Two grain tables (24 MiB), listed in the directory out of order; stored grains, a zeroed one and an unmapped
    one (both read as zeros, as qemu reads them), and grains past the 4,096th, so a cluster number's swizzled high
    bits are used."""
    rng = random.Random(6)
    base = _base(tmp_path, 24 * MIB, 2)
    writes = {n: rng.randbytes(4096) for n in (0, 5, 4095, 4096, 4097, 6000)}
    writes.update({9: 2, 10: 1})
    for n in range(100, 100 + 4200):                                   # over 4,096 grains stored
        writes[n] = bytes([n % 251]) * 4096
    want = _sesparse(tmp_path, base, writes)
    got = _read(tmp_path / "snap.vmdk")
    assert got == want
    qemu = _qemu(tmp_path / "snap.vmdk", tmp_path)
    if qemu is not None:
        assert hashlib.sha256(qemu).hexdigest() == hashlib.sha256(got).hexdigest()


def test_an_sesparse_snapshot_with_a_journal_to_replay_or_a_bad_entry_is_refused(tmp_path):
    base = _base(tmp_path, 8 * MIB, 3)
    _sesparse(tmp_path, base, {1: b"x" * 4096}, replay=1)
    with pytest.raises((SystemExit, vmdk.VmdkError), match="journal"):
        _read(tmp_path / "snap.vmdk")
    _sesparse(tmp_path, base, {1: b"x" * 4096})
    image = bytearray((tmp_path / "snap-sesparse.vmdk").read_bytes())
    entry_at = 3 * SECTOR + 1 * 8                                       # the first table's entry for grain 1
    struct.pack_into("<Q", image, entry_at, (5 << 60) | 7)
    (tmp_path / "snap-sesparse.vmdk").write_bytes(bytes(image))
    with pytest.raises((OSError, vmdk.VmdkError), match="unknown kind"):
        _read(tmp_path / "snap.vmdk")


def test_a_cowd_grain_inside_its_header_is_refused(tmp_path):
    base = _base(tmp_path, MIB, 4)
    _cowd(tmp_path, base, 2, {3: b"y" * 1024})
    image = bytearray((tmp_path / "snap-delta.vmdk").read_bytes())
    struct.pack_into("<I", image, 5 * SECTOR + 3 * 4, 1)               # grain 3 at sector 1
    (tmp_path / "snap-delta.vmdk").write_bytes(bytes(image))
    with pytest.raises((OSError, vmdk.VmdkError), match="inside the COWD header"):
        _read(tmp_path / "snap.vmdk")


@pytest.mark.parametrize("kind", ["COWD", "SEsparse"])
def test_an_extent_opened_by_itself_is_read_as_it_is_with_a_warning(tmp_path, capsys, kind):
    """Opened directly, a -delta or -sesparse file was read as a raw disk without a word: its own tables and changed
    grains shown as the disk. A first fix refused it, on a header anyone can write; a commit security review
    (2026-12-03): what a file's header says must never hide its bytes. It is read as it is, and a header that
    parses as such an extent brings a warning naming the descriptor. Four bytes of magic alone bring none."""
    base = _base(tmp_path, 8 * MIB, 7)
    if kind == "COWD":
        _cowd(tmp_path, base, 2, {3: b"y" * 1024})
        extent = tmp_path / "snap-delta.vmdk"
    else:
        _sesparse(tmp_path, base, {1: b"x" * 4096})
        extent = tmp_path / "snap-sesparse.vmdk"
    assert _read(extent) == extent.read_bytes()
    assert f"ESXi snapshot's {kind} extent" in capsys.readouterr().err
    lookalike = tmp_path / "raw.img"
    lookalike.write_bytes(extent.read_bytes()[:8] + bytes(1 << 16))       # the magic, nothing that parses after it
    assert _read(lookalike) == lookalike.read_bytes()
    assert "ESXi snapshot" not in capsys.readouterr().err


@pytest.mark.parametrize("field", [10, 16, 18, 24])          # volatile, directory, tables, grains offsets
def test_an_sesparse_header_with_an_offset_far_past_the_file_is_an_error_and_never_hides_the_file(tmp_path, capsys,
                                                                                                   field):
    """A commit security review, 2026-12-03: an offset in the header far past the file made the seek raise, outside
    the errors the header check caught, so the file could not be opened at all. Through its descriptor it is now a
    VMDK error; opened alone it is read as it is, without the warning."""
    base = _base(tmp_path, 8 * MIB, 8)
    _sesparse(tmp_path, base, {1: b"x" * 4096})
    extent = tmp_path / "snap-sesparse.vmdk"
    image = bytearray(extent.read_bytes())
    struct.pack_into("<Q", image, field * 8, 1 << 62)
    extent.write_bytes(bytes(image))
    with pytest.raises(SystemExit, match="past the end of the file"):
        _read(tmp_path / "snap.vmdk")
    assert _read(extent) == bytes(image)
    assert "ESXi snapshot" not in capsys.readouterr().err
