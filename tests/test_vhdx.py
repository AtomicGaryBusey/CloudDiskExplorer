"""VHDX images (cdexp/vhdx.py, from Microsoft's open specification [MS-VHDX]) and dynamic and differencing VHDs
(cdexp/vhd.py, from Microsoft's VHD Image Format Specification).

qemu-made fixtures (tests/fixtures/make-vhdx.sh), each holding the ReFS 2019 fixture disk: a dynamic VHD, a
dynamic VHDX with 1 MiB blocks, a fixed one, and a dynamic one whose header names an unreplayed log entry (a BAT update qemu wrote)
with that BAT sector put back as it was: read without the log, a 64 KiB write at 1536 MiB is missing.
"""

import hashlib
import io
import json
import os
import lzma
import struct
import sys
import tarfile
import types

import pytest

from cdexp import cli, vhd, vhdx
from cdexp.disk import volumes
from cdexp.refs.minstore import crc32c

from test_floppy import FIXTURES
from test_gui import env, server  # noqa: F401 (fixtures)
from test_refs_reader import PARTITION
import fixturecopy


def _unpack(name: str, out):
    with lzma.open(FIXTURES / name) as src, open(out, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return out


@pytest.fixture(scope="module")
def images(tmp_path_factory):
    d = tmp_path_factory.mktemp("vhdx")
    raw = _unpack("refs-2019.vhd.xz", d / "refs.vhd")
    with open(raw, "r+b") as f:  # the fixed VHD minus its footer: what each VHDX holds
        f.truncate(2 << 30)
    out = {"raw": raw}
    for name in ("dynamic", "fixed", "dirty"):
        out[name] = _unpack(f"vhdx-{name}.vhdx.xz", d / f"{name}.vhdx")
    out["vhd"] = _unpack("vhd-dynamic.vhd.xz", d / "dynamic.vhd")
    yield out
    fixturecopy.remove(d, "vhdx")   # tmp_path_factory's folders stay otherwise


def _differences(disk, raw_path) -> list[int]:
    """4 KiB blocks where the disk and the raw image differ."""
    out = []
    with open(raw_path, "rb") as raw:
        pos = 0
        while pos < disk.size:
            disk.seek(pos)
            a, b = disk.read(4 << 20), raw.read(4 << 20)
            if a != b:
                out += [pos + i for i in range(0, len(a), 4096) if a[i:i + 4096] != b[i:i + 4096]]
            pos += len(a)
    return out


@pytest.mark.parametrize("name,kind,block", [("dynamic", "dynamic", 1 << 20), ("fixed", "fixed", 16 << 20)])
def test_reads_the_disk_inside_byte_for_byte(images, name, kind, block):
    disk = cli.open_any(str(images[name]))
    assert isinstance(disk, vhdx.VhdxDisk)
    assert (disk.size, disk.kind(), disk.block_size, disk.logical_sector) == (2 << 30, kind, block, 512)
    assert disk.creator.startswith("QEMU") and not disk.log_replayed
    assert _differences(disk, images["raw"]) == []
    refs = [v for v in volumes(disk) if v.fs_type == "refs"]
    assert [v.offset for v in refs] == [PARTITION]


def test_dynamic_vhd_reads_the_disk_inside(images):
    disk = cli.open_any(str(images["vhd"]))
    assert isinstance(disk, vhd.VhdDisk)
    assert (disk.size, disk.kind(), disk.block_size) == (2 << 30, "dynamic", 2 << 20)
    assert disk.footer_checksum_ok and disk.header_checksum_ok
    assert disk.describe() == "VHD, dynamic, 2.00 GiB, 2048 KiB blocks"
    assert _differences(disk, images["raw"]) == []
    assert [v.offset for v in volumes(disk) if v.fs_type == "refs"] == [PARTITION]


def test_replays_the_log_in_memory(images):
    path = images["dirty"]
    before = path.read_bytes()
    disk = cli.open_any(str(path))
    assert disk.log_replayed == 1 and "1 log entry replayed" in disk.describe()
    assert _differences(disk, images["raw"]) == [(1536 << 20) + i for i in range(0, 64 << 10, 4096)]
    disk.seek(1536 << 20)
    assert disk.read(64 << 10) == b"\x5a" * (64 << 10)
    assert path.read_bytes() == before  # the evidence is not written to
    # Without the log, the BAT in the file says those blocks are not there.
    raw_bat = disk.fh
    regions = {}
    raw_bat.seek(192 << 10)
    table = raw_bat.read(64 << 10)
    for i in range(struct.unpack_from("<I", table, 8)[0]):
        guid, off, length, _ = struct.unpack_from("<16sQII", table, 16 + 32 * i)
        regions[guid] = off
    raw_bat.seek(regions[vhdx.BAT_GUID] + 8 * (1536 + 1536 // disk.chunk_ratio))
    assert struct.unpack("<Q", raw_bat.read(8))[0] & 7 in (vhdx.NOT_PRESENT, vhdx.ZERO)
    assert disk._entry_for(1536)[0] == vhdx.FULLY_PRESENT


def _patched(path, edits) -> io.BytesIO:
    data = bytearray(path.read_bytes()[:4 << 20])
    for offset, value in edits:
        data[offset:offset + len(value)] = value
    return io.BytesIO(bytes(data))


def _fix_crc(data: bytearray, at: int, length: int):
    data[at + 4:at + 8] = b"\0\0\0\0"
    data[at + 4:at + 8] = struct.pack("<I", crc32c(bytes(data[at:at + length])))


def test_refuses_what_the_specification_says_to_refuse(images):
    head = images["dynamic"].read_bytes()[:1 << 20]
    with pytest.raises(vhdx.VhdxError, match="no vhdxfile signature"):
        vhdx.VhdxDisk(io.BytesIO(b"x" * 8 + head[8:]))
    broken = bytearray(head)
    broken[(64 << 10) + 100] ^= 1
    broken[(128 << 10) + 100] ^= 1
    with pytest.raises(vhdx.VhdxError, match="no valid header"):
        vhdx.VhdxDisk(io.BytesIO(bytes(broken)))
    # A required region this reader does not know.
    unknown = bytearray(head)
    for table in (192 << 10, 256 << 10):
        count, = struct.unpack_from("<I", unknown, table + 8)
        struct.pack_into("<16sQII", unknown, table + 16 + 32 * count, b"\x11" * 16, 64 << 20, 1 << 20, 1)
        struct.pack_into("<I", unknown, table + 8, count + 1)
        _fix_crc(unknown, table, 64 << 10)
    with pytest.raises(vhdx.VhdxError, match="required region"):
        vhdx.VhdxDisk(io.BytesIO(bytes(unknown)))
    # The older header is used when the newer one is damaged.
    one = bytearray(head)
    seqs = [struct.unpack_from("<Q", one, at + 8)[0] for at in (64 << 10, 128 << 10)]
    newer = (64 << 10) if seqs[0] > seqs[1] else (128 << 10)
    one[newer + 100] ^= 1
    data = bytearray(images["dynamic"].read_bytes())
    data[:1 << 20] = one
    disk = vhdx.VhdxDisk(io.BytesIO(bytes(data)))
    assert disk.header["sequence"] == min(seqs)



def test_a_size_of_zero_and_a_log_of_no_length_are_refused(images):
    """The engineering review's D-520 (2026-12-15): a virtual size of 0 gave a BAT of -1 entries and a read of -8
    bytes, which reads to the end of the file (a whole remote blob); a header naming a log to replay with a log of no
    length divided by zero in the log walk. Both are VhdxError."""
    data = bytearray(images["dynamic"].read_bytes())
    disk = vhdx.VhdxDisk(io.BytesIO(bytes(data)))
    at = next(o for o in range(0, len(data) - 16, 8) if data[o:o + 16] == vhdx.VIRTUAL_DISK_SIZE)
    item_offset, = struct.unpack_from("<I", data, at + 16)
    table = at - (at % (64 << 10))                                   # the metadata table starts its region
    struct.pack_into("<Q", data, table + item_offset, 0)
    assert disk.size > 0
    with pytest.raises(vhdx.VhdxError, match="implausible geometry: size 0"):
        vhdx.VhdxDisk(io.BytesIO(bytes(data)))
    logged = bytearray(images["dynamic"].read_bytes())
    for header in (64 << 10, 128 << 10):
        logged[header + 0x30:header + 0x40] = b"\x5a" * 16          # a log to replay
        struct.pack_into("<I", logged, header + 0x44, 0)            # of no length
        _fix_crc(logged, header, 4096)
    with pytest.raises(vhdx.VhdxError, match="names a log to replay, but its log is 0 bytes"):
        vhdx.VhdxDisk(io.BytesIO(bytes(logged)))


GUID = b"\x5a" * 16


def _log_entry(seq: int, tail: int, writes, length: int = 0) -> bytes:
    """One log entry of [MS-VHDX] 2.3.1: `writes` are ("data", offset, the 4 KiB) and ("zero", offset, length)."""
    count = len(writes)
    data_at = 4096 * (1 if count <= 126 else 1 + -(-(count - 126) // 128))
    out = bytearray(length or data_at + 4096 * sum(kind == "data" for kind, _, _ in writes))
    for i, (kind, offset, value) in enumerate(writes):
        d = 64 + 32 * i if i < 126 else 4096 + 32 * (i - 126)
        if kind == "zero":
            struct.pack_into("<4sIQQQ", out, d, b"zero", 0, value, offset, seq)
            continue
        struct.pack_into("<4s4s8sQQ", out, d, b"desc", value[4092:], value[:8], offset, seq)
        struct.pack_into("<4sI4084sI", out, data_at, b"data", seq >> 32, value[8:4092], seq & 0xFFFFFFFF)
        data_at += 4096
    struct.pack_into("<4sIIIQI", out, 0, b"loge", 0, len(out), tail, seq, count)
    out[32:48] = GUID
    _fix_crc(out, 0, len(out))
    return bytes(out)


def _replayed(log: bytes, evidence: bytes = b"", length: int = 0):
    """The overlay cdexp makes of this log, and how many entries it replayed."""
    disk = types.SimpleNamespace(
        fh=io.BytesIO(evidence), header={"log_guid": GUID, "log_offset": 0, "log_length": length or len(log)},
        _read=lambda offset, size: log[offset:offset + size], _entry=lambda *a: vhdx.VhdxDisk._entry(None, *a))
    return vhdx.VhdxDisk._replay_log(disk), disk.log_replayed


def test_a_logs_writes_are_applied_in_their_order():
    """Random writes and zeroed ranges over each other, against the same applied page by page."""
    import random

    for seed in range(40):
        rng, pages = random.Random(seed), 24
        evidence = bytes(rng.randrange(1, 256) for _ in range(pages)) * 4096
        evidence = b"".join(evidence[i:i + 1] * 4096 for i in range(pages))
        expected, log = bytearray(evidence), b""
        for seq in range(5, 5 + rng.randrange(1, 9)):
            writes = []
            for _ in range(rng.randrange(1, 12)):
                at = rng.randrange(pages)
                if rng.random() < 0.5:
                    size = 4096 * rng.randrange(0, pages - at + 1)
                    writes.append(("zero", at * 4096, size))
                    expected[at * 4096:at * 4096 + size] = bytes(size)
                else:
                    page = rng.randbytes(4096)
                    writes.append(("data", at * 4096, page))
                    expected[at * 4096:at * 4096 + 4096] = page
            log += _log_entry(seq, 0, writes)
        overlay, count = _replayed(log.ljust(1 << 20, b"\0"), evidence)
        assert count == seq - 4 and overlay.read_at(0, len(evidence)) == bytes(expected), seed
        assert all(a[1] < b[0] for a, b in zip(overlay.zeros, overlay.zeros[1:]))
        for _ in range(20):
            at = rng.randrange(len(evidence) - 1)
            size = rng.randrange(1, len(evidence) - at)
            assert overlay.read_at(at, size) == bytes(expected[at:at + size]), seed
        short, _ = _replayed(log.ljust(1 << 20, b"\0"), evidence[:4096 * 3])   # a file that ends early
        for page in range(3, pages):
            written = page * 4096 in short.sectors or any(a <= page * 4096 < b for a, b in short.zeros)
            if written:
                assert short.read_at(page * 4096, 4096) == bytes(expected[page * 4096:page * 4096 + 4096]), seed
            else:
                with pytest.raises(vhdx.VhdxReadError, match="short read"):
                    short.read_at(page * 4096, 4096)


def test_the_newest_of_two_log_sequences_is_replayed_round_the_end():
    """An older sequence whose tail was overwritten, and the active one, which wraps round the log's end."""
    page = [bytes([n]) * 4096 for n in range(8)]
    old = _log_entry(3, 0, [("data", 0, page[1])]) + _log_entry(4, 0, [("data", 0, page[2])])
    first, last = _log_entry(9, 6 * 8192, [("data", 0, page[3])]), _log_entry(10, 6 * 8192, [("data", 4096, page[4])])
    log = bytearray(8 * 8192)
    log[8192:8192 + len(old)] = old
    log[6 * 8192:7 * 8192] = first
    log[7 * 8192:] = last
    log[:8192] = _log_entry(11, 6 * 8192, [("data", 8192, page[5])])
    overlay, count = _replayed(bytes(log), bytes(12288))
    assert count == 3 and overlay.read_at(0, 12288) == page[3] + page[4] + page[5]


def test_a_crafted_logs_checksums_are_bounded(monkeypatch):
    """Every 4 KiB of a log could claim an entry as long as the log, each checksummed whole, and valid entries were
    checksummed again from every start: a crafted 64 MiB log took about a day (by calculation). Counted in bytes."""
    size, summed, real = 1 << 20, [], vhdx.crc32c

    def counting(data):
        summed.append(len(data))
        return real(data) if len(data) <= 8192 else 0
    monkeypatch.setattr(vhdx, "crc32c", counting)
    whole = bytearray(size)                                         # each entry claims the whole log
    for at in range(0, size, 4096):
        struct.pack_into("<4sIIIQI", whole, at, b"loge", 1, size, 0, 1, 0)
        whole[at + 32:at + 48] = GUID
    with pytest.raises(vhdx.VhdxError, match="claim over 8 times the log's 1048576 bytes"):
        _replayed(bytes(whole))
    assert sum(summed) <= vhdx.LOG_CLAIMS * size
    chain = b"".join(_log_entry(n + 1, size, [], 4096) for n in range(size // 4096))    # valid, their tail nowhere
    summed.clear()
    with pytest.raises(vhdx.VhdxError, match="no valid log sequence"):
        _replayed(chain)
    assert sum(summed) == size                                      # each entry once
    with pytest.raises(vhdx.VhdxError, match="names a log of 67112960 bytes"):     # refused before it is read
        _replayed(b"", length=vhdx.MAX_LOG + 4096)


def test_a_log_walk_that_joins_a_failed_one_ends_there():
    """The commit security review of fdf0ef1e: starts beside a sequence that fails each walked it again to its end. And a
    start whose own entry is the tail that the shared sequence names is still the valid one."""
    size = 1 << 20
    # entries at even places, 8 KiB each, one sequence; one of 4 KiB at each odd place, which leads into it
    log = bytearray(size)
    for n in range(size // 8192):
        log[8192 * n:8192 * (n + 1)] = _log_entry(n + 1, size, [], 8192)
        log[8192 * n + 4096:8192 * (n + 1)] = _log_entry(n + 1, size, [], 4096)
        body = bytearray(log[8192 * n:8192 * (n + 1)])      # (inside the longer one, whose checksum covers it)
        _fix_crc(body, 0, 8192)
        log[8192 * n:8192 * n + 4096] = body[:4096]
    assert [vhdx.VhdxDisk._entry(None, bytes(log), at, GUID)[2] for at in (0, 4096)] == [8192, 4096]
    steps = []
    sys.setprofile(lambda frame, event, _: steps.append(1) if event == "call" and frame.f_code.co_name == "entry_at"
                   else None)
    try:
        with pytest.raises(vhdx.VhdxError, match="no valid log sequence"):
            _replayed(bytes(log))
    finally:
        sys.setprofile(None)
    assert size // 4096 <= len(steps) < 4 * size // 4096                # 16,000 and more when each start walked to the end

    page = [bytes([n]) * 4096 for n in range(8)]
    log = bytearray(1 << 20)
    log[0:4096] = _log_entry(4, size, [], 4096)                                     # leads to 4096, fails
    shared = _log_entry(5, 12 * 4096, [("data", 0, page[1])]) + _log_entry(6, 12 * 4096, [("data", 4096, page[2])])
    log[4096:4096 + len(shared)] = shared
    log[12 * 4096:14 * 4096] = _log_entry(3, 12 * 4096, [("data", 0, page[3])])     # alone, valid and older
    overlay, count = _replayed(bytes(log), bytes(8192))
    assert count == 1 and overlay.read_at(0, 4096) == page[3]
    log[12 * 4096:] = bytes(size - 12 * 4096)
    log[-8192:] = _log_entry(4, size - 8192, [("data", 8192, page[4])])             # wraps to 0, not the next: alone
    log[0:len(shared)] = (_log_entry(5, size - 8192, [("data", 0, page[1])]) +
                          _log_entry(6, size - 8192, [("data", 4096, page[2])]))
    log[len(shared):6 * 4096] = bytes(6 * 4096 - len(shared))
    overlay, count = _replayed(bytes(log), bytes(12288))    # 0 fails first; the walk from the end goes into it
    assert count == 3 and overlay.read_at(0, 12288) == page[1] + page[2] + page[4]


def test_many_separate_zeroed_ranges_are_put_in_order_once():
    """The same review: each range was put into a sorted list on its own, which moves the list for each."""
    writes = [("zero", 8192 * n, 4096) for n in range(30000)] + [("data", 8192 * 7, b"x" * 4096)]
    overlay, _ = _replayed(_log_entry(1, 0, writes).ljust(2 << 20, b"\0"), bytes(8192 * 30000))
    assert len(overlay.zeros) == 30000 and list(overlay.sectors) == [8192 * 7]
    assert overlay.read_at(8192 * 7, 4096) == b"x" * 4096


def test_a_dynamic_disk_has_no_parent(images):
    data = bytearray(images["dynamic"].read_bytes())
    disk = vhdx.VhdxDisk(io.BytesIO(bytes(data)))
    assert not disk.has_parent and disk.parent_candidates() == []


def test_cli_info_and_gui_name_the_format(images, env, server, capsys):  # noqa: F811
    cli.main(["info", str(images["dynamic"])])
    out = capsys.readouterr().out
    assert "image:    VHDX, dynamic, 2.00 GiB, 1 MiB blocks, 512-byte sectors" in out
    assert "refs" in out
    server.json("POST", "/api/disks", {"name": "vx", "url": str(images["dynamic"])}, expect=201)
    layout = server.json("GET", "/api/disks/vx")
    assert layout["image"].startswith("VHDX, dynamic") and layout["size"] == 2 << 30
    assert [v["fs_type"] for v in layout["volumes"] if v["fs_type"] == "refs"] == ["refs"]


def test_prefetch_maps_virtual_ranges_to_file_ranges(images):
    disk = cli.open_any(str(images["dynamic"]))
    calls = []

    class Recorder:
        def prefetch_ranges(self, ranges, progress=None):
            calls.extend(ranges)
            return len(ranges)

    real = disk.fh
    disk.fh = Recorder()
    try:
        disk.prefetch_ranges([(PARTITION, 8192), (1 << 30, 4096)])
    finally:
        disk.fh = real
    state, file_offset = disk._entry_for(PARTITION >> 20)
    assert state == vhdx.FULLY_PRESENT and calls[0] == (file_offset, 8192)
    assert len(calls) == 1 or disk._entry_for(1 << 10)[0] == vhdx.FULLY_PRESENT


# -- Windows-made images ---------------------------------------------------------------------------------------
# tests/fixtures/vhdx-windows.tar.xz, from tests/azure/seed-vhdx.ps1 on Windows Server 2022 (diskpart and the VirtDisk
# API): a dynamic VHDX with 32 MiB blocks and a two-deep differencing chain on it, a fixed VHDX, a 4096-byte-sector
# VHDX with 1 MiB blocks and a child, a dynamic VHD and a differencing VHD on it, and a copy of the grandchild taken
# while Windows had it attached. manifest.json holds each layer's files as Windows saw them with that layer attached.

LAYERS = {"base": "base.vhdx", "child": "child.vhdx", "grand": "grand.vhdx", "fixed": "fixed.vhdx",
          "small": "small.vhdx", "small-child": "small-child.vhdx", "vhd-base": "vhd-base.vhd",
          "vhd-child": "vhd-child.vhd"}


@pytest.fixture(scope="module")
def windows(tmp_path_factory):
    import json
    import tarfile

    d = tmp_path_factory.mktemp("vhdx-windows")
    with tarfile.open(FIXTURES / "vhdx-windows.tar.xz") as tar:
        for member in tar:
            assert member.isfile() and "/" not in member.name
            src = tar.extractfile(member)
            with open(d / member.name, "wb") as dst:   # sparse: the images are mostly zeros
                fixturecopy.copyfileobj(src, dst)
    manifest = json.loads((d / "manifest.json").read_text(encoding="utf-8-sig"))
    yield d, manifest
    fixturecopy.remove(d, "vhdx-windows")   # tmp_path_factory's folders stay otherwise


def _ntfs_files(disk) -> dict[str, str]:
    """path -> SHA-256 of every file on the disk's NTFS volume, as cdexp reads it."""
    import hashlib
    import tempfile
    from pathlib import Path

    from cdexp import files, index
    from cdexp.disk import get_volume

    label = next(v.label for v in volumes(disk) if v.fs_type == "ntfs")
    volume = get_volume(disk, label)
    out = {}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as work:     # mkdtemp's folder was never removed
        db = Path(work) / "index.db"
        index.build_index(volume, disk, db, log=lambda *_: None).db.close()
        idx = index.open_index(db)
        try:
            for row in idx.db.execute("SELECT path FROM entries WHERE kind = 'file' AND deleted = 0"):
                path = row[0]
                if path.startswith("/$") or path.startswith("/System Volume Information"):
                    continue
                out[path] = hashlib.sha256(b"".join(files.stream(volume, disk, idx.lookup(path)))).hexdigest()
        finally:
            idx.db.close()
    return out


@pytest.mark.parametrize("layer", list(LAYERS))
def test_what_a_layer_did_not_store_reads_as_zeros(windows, layer):
    """sparse.data_ranges through each Windows-made layer, its parents included: every byte left out reads as zero,
    and the blocks never written are left out (a whole-volume scan need not read them)."""
    from cdexp import sparse

    d, _ = windows
    disk = cli.open_any(str(d / LAYERS[layer]))
    try:
        ranges = sparse.data_ranges(disk, 0, disk.size)
        assert all(0 <= at and n > 0 and at + n <= disk.size for at, n in ranges)
        assert sparse.holds_data(sparse.data_ranges(disk, disk.size - 4096, 8192), disk.size, disk.size + 4096)
        if layer != "fixed":
            assert sum(n for _, n in ranges) < disk.size // 2, ranges
        pos = 0
        for at, n in ranges + [(disk.size, 0)]:
            while pos < at:                                   # a gap: what the image never stored
                disk.seek(pos)
                data = disk.read(min(4 << 20, at - pos))
                assert data and data.count(0) == len(data), (layer, pos)
                pos += len(data)
            pos = at + n
    finally:
        disk.close()


@pytest.mark.parametrize("layer", list(LAYERS))
def test_every_windows_layer_reads_as_windows_saw_it(windows, layer):
    d, manifest = windows
    disk = cli.open_any(str(d / LAYERS[layer]))       # parents found from their locators' relative paths
    want = {f["path"]: f["sha256"] for f in manifest["layers"][layer]}
    assert _ntfs_files(disk) == want
    expected = {"base": ("VHDX", "dynamic", 0, 512), "child": ("VHDX", "differencing", 1, 512),
                "grand": ("VHDX", "differencing", 2, 512), "fixed": ("VHDX", "fixed", 0, 512),
                "small": ("VHDX", "dynamic", 0, 4096), "small-child": ("VHDX", "differencing", 1, 4096),
                "vhd-base": ("VHD", "dynamic", 0, 512), "vhd-child": ("VHD", "differencing", 1, 512)}[layer]
    depth, parent = 0, disk.parent
    while parent is not None:
        depth, parent = depth + 1, parent.parent
    assert (type(disk).__name__[:-4].upper(), disk.kind(), depth, getattr(disk, "logical_sector", 512)) == expected


def test_partially_present_blocks_take_sectors_from_the_parent(windows):
    d, manifest = windows
    child = cli.open_any(str(d / "child.vhdx"))
    states = {v & 7 for i, v in enumerate(child.bat) if (i + 1) % (child.chunk_ratio + 1)}
    assert vhdx.PARTIALLY_PRESENT in states and child._bitmap(0) is not None
    # The child's 4 KiB overwrite straddles the virtual 32 MiB mark (a block boundary). NTFS wrote the two whole
    # 4 KiB clusters it touches: their sectors come from the child, the sectors on either side from the base.
    at = manifest["child_overwrite"]["disk_offset"]
    assert at < 32 << 20 < at + 4096
    start, end = at // 4096 * 4096, -(-(at + 4096) // 4096) * 4096
    runs = list(child.block_runs(start - 512, end - start + 1024))
    assert runs[0][:3] == (start - 512, 512, "parent") and runs[-1][:3] == (end, 512, "parent")
    inside = runs[1:-1]
    assert all(isinstance(where, int) for _, _, where in inside) and sum(n for _, n, _ in inside) == end - start
    assert any(off == 32 << 20 for off, _, _ in inside)       # split at the block boundary


def test_a_copy_taken_while_attached_needs_its_log(windows):
    d, manifest = windows
    live = cli.open_any(str(d / "live.vhdx"))
    grand = cli.open_any(str(d / "grand.vhdx"))
    assert live.header["log_guid"] != bytes(16) and live.log_replayed == 7
    # Replayed, its BAT is the detached grandchild's except one block whose allocation Windows had not logged yet
    # (its data was not in the copy either): a copy of an attached disk is crash-consistent at best.
    differ = [i for i in range(len(grand.bat)) if grand.bat[i] != live.bat[i]]
    assert differ == [9] and live.bat[9] & 7 == vhdx.NOT_PRESENT
    # Without the log, nothing the grandchild wrote is there at all.
    import struct as _struct
    live.fh.seek(192 << 10)
    table = live.fh.read(64 << 10)
    bat_at = next(off for guid, off, _, _ in (_struct.unpack_from("<16sQII", table, 16 + 32 * i)
                                              for i in range(_struct.unpack_from("<I", table, 8)[0]))
                  if guid == vhdx.BAT_GUID)
    live.fh.seek(bat_at)
    assert not any(v & 7 for v in _struct.unpack(f"<{len(live.bat)}Q", live.fh.read(8 * len(live.bat))))
    seen = _ntfs_files(live)
    child = {f["path"]: f["sha256"] for f in manifest["layers"]["child"]}
    assert seen["/big.txt"] == child["/big.txt"] and seen["/child.txt"] == child["/child.txt"]


def test_explicit_chains_and_wrong_parents(windows, images, tmp_path):
    d, _ = windows
    disk = cli.open_any(f"chain:{d / 'grand.vhdx'}+{d / 'child.vhdx'}+{d / 'base.vhdx'}")
    assert disk.parent.parent.parent is None and disk.describe().endswith("2 parents")
    with pytest.raises(SystemExit, match="DataWriteGuid .* does not match"):
        cli.open_any(f"chain:{d / 'grand.vhdx'}+{d / 'base.vhdx'}")       # skips a generation
    with pytest.raises(SystemExit, match="unique ID .* is not the"):
        cli.open_any(f"chain:{d / 'vhd-child.vhd'}+{images['vhd']}")              # another dynamic VHD
    with pytest.raises(SystemExit, match="must be a VHDX"):
        cli.open_any(f"chain:{d / 'child.vhdx'}+{d / 'vhd-base.vhd'}")
    with pytest.raises(SystemExit, match="its parent is needed"):
        cli.open_any(f"chain:{d / 'child.vhdx'}")
    lonely = tmp_path / "child.vhdx"
    lonely.write_bytes((d / "child.vhdx").read_bytes())
    with pytest.raises(SystemExit, match=r"parent could not be opened .*parents:DIR#CHILD, or the parent itself as "
                                         r"chain:CHILD\+PARENT"):
        cli.open_any(str(lonely))


def test_parent_found_next_to_a_url_keeps_the_query(windows, env):  # noqa: F811
    import http.server
    import threading
    from urllib.parse import urlsplit

    from rangehttp import RangeHandler

    d, manifest = windows
    seen = []

    class Directory(RangeHandler):
        @property
        def path_on_disk(self):
            parts = urlsplit(self.path)
            seen.append((parts.path, parts.query))
            return d / parts.path.rsplit("/", 1)[-1]

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Directory)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/disks/vhd-child.vhd?sv=test&sig=SECRET"
        disk = cli.open_any(url)
        assert disk.parent is not None
        assert _ntfs_files(disk) == {f["path"]: f["sha256"] for f in manifest["layers"]["vhd-child"]}
        assert {p for p, _ in seen} == {"/disks/vhd-child.vhd", "/disks/vhd-base.vhd"}
        assert all(q == "sv=test&sig=SECRET" for _, q in seen)
    finally:
        server.shutdown()
        server.server_close()
    # a signed URL's query runs to the end of the source as shown: what follows it (+x) goes with it, as a signature
    # can hold + and / (the engineering review's D-304, 7a05232a; this line, older, was missed then)
    assert cli._describe(f"chain:{url}+x") == f"chain:http://127.0.0.1:{server.server_port}/disks/vhd-child.vhd"


def test_gui_opens_a_chain(windows, env, server):  # noqa: F811
    d, manifest = windows
    server.json("POST", "/api/disks", {"name": "wchain", "url": f"chain:{d / 'small-child.vhdx'}+{d / 'small.vhdx'}"},
                expect=201)
    layout = server.json("GET", "/api/disks/wchain")
    assert layout["image"] == "VHDX, differencing, 0.25 GiB, 2 MiB blocks, 4096-byte sectors, 1 parent"
    label = next(v["label"] for v in layout["volumes"] if v["fs_type"] == "ntfs")
    job = server.json("POST", f"/api/disks/wchain/volumes/{label}/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    from test_gui import vol_url

    names = {row["name"] for row in server.json("GET", vol_url("wchain", label, "ls", path="/"))}
    assert {"small.txt", "small-child.txt"} <= names
    server.json("POST", "/api/disks", {"name": "bad", "url": "chain:onlyone"}, expect=400)


# -- Checkpoints made by Hyper-V itself ------------------------------------------------------------------------
#
# tests/fixtures/avhdx-win11.tar.xz (tests/azure/seed-hyperv-checkpoints.ps1, on the owner's Windows 11 ARM64
# Parallels VM with Hyper-V enabled): base.vhdx (NTFS: a.txt, keep.bin, gone.txt), then two .avhdx files from
# Checkpoint-VM, each written to through Mount-VHD (a.txt rewritten, b.txt added, gone.txt deleted; then c.bin added,
# 4 KiB of keep.bin overwritten). avhdx-win11.json has Windows' SHA-256 of every file at each step, and each disk's.

AVHDX = json.loads((FIXTURES / "avhdx-win11.json").read_text(encoding="utf-8-sig"))


@pytest.fixture(scope="module")
def checkpoints(tmp_path_factory):
    out = tmp_path_factory.mktemp("avhdx")
    with lzma.open(FIXTURES / "avhdx-win11.tar.xz") as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(out, filter="data")
    yield out
    fixturecopy.remove(out, out.name)   # tmp_path_factory's folders stay otherwise


@pytest.mark.parametrize("step", ["base", "first", "second"])
def test_hyperv_checkpoints_read_as_windows_saw_each_step(checkpoints, step):
    """Each disk of the chain, its parents found beside it from the relative locator (the absolute ones name the
    VM's C:\\cdexp-scratch), gives the files Windows listed at that step, with their hashes."""
    want = AVHDX["steps"][step]
    path = checkpoints / want["disk"]["file"]
    assert hashlib.sha256(path.read_bytes()).hexdigest() == want["disk"]["sha256"]
    disk = cli.open_any(str(path))
    [volume] = [v for v in volumes(disk) if v.fs_type == "ntfs"]
    root = volume.fs.mft.get("/")
    names = sorted(n for n in root.listdir() if not n.startswith("$") and n not in (".", "System Volume Information"))
    assert names == sorted(f["path"].lstrip("/") for f in want["files"])
    for f in want["files"]:
        data = volume.fs.mft.get(f["path"]).open().read()
        assert (len(data), hashlib.sha256(data).hexdigest()) == (f["size"], f["sha256"]), f["path"]
    parents, layer = 0, disk
    while getattr(layer, "locator", None):
        assert layer.locator["relative_path"].startswith(".\\") and layer.locator["absolute_win32_path"].startswith("C:")
        layer, parents = layer.parent, parents + 1
    assert parents == {"base": 0, "first": 1, "second": 2}[step]


def test_hyperv_checkpoint_refused_when_its_parent_changed(checkpoints, tmp_path):
    """Writing to the parent after a checkpoint (what broke the seed's first run: Hyper-V then refused the chain,
    0xC03A000E) gives the parent a new DataWriteGuid; the reader refuses the child as Hyper-V does."""
    for f in checkpoints.iterdir():
        (tmp_path / f.name).write_bytes(f.read_bytes())
    base = bytearray((tmp_path / "base.vhdx").read_bytes())
    for header in (64 << 10, 128 << 10):   # both header copies: a new DataWriteGuid, the CRC-32C made again
        base[header + 0x20] ^= 0xFF
        struct.pack_into("<I", base, header + 4, 0)
        struct.pack_into("<I", base, header + 4, crc32c(bytes(base[header:header + (4 << 10)])))
    (tmp_path / "base.vhdx").write_bytes(base)
    child = tmp_path / AVHDX["steps"]["first"]["disk"]["file"]
    with pytest.raises(SystemExit, match="DataWriteGuid .* does not match the child's parent_linkage"):
        cli.open_any(str(child))
    # A parent whose DataWriteGuid is zero matches nothing (Hyper-V writes parent_linkage2 as the zero GUID).
    for header in (64 << 10, 128 << 10):
        base[header + 0x20:header + 0x30] = bytes(16)
        struct.pack_into("<I", base, header + 4, 0)
        struct.pack_into("<I", base, header + 4, crc32c(bytes(base[header:header + (4 << 10)])))
    (tmp_path / "base.vhdx").write_bytes(base)
    with pytest.raises(SystemExit, match=r"DataWriteGuid \{00000000-0000-0000-0000-000000000000\} does not match"):
        cli.open_any(str(child))


# -- Hyper-V VHD Sets (.vhds) ----------------------------------------------------------------------------------
#
# tests/fixtures/vhds-win11.tar.xz (tests/azure/seed-vhd-set.ps1, the same Windows 11 VM): set.vhds as New-VHD made it,
# and the .avhdx it names, written to through Mount-VHD of the set (NTFS: a.txt, keep.bin, gone.txt). Checkpoints of a
# set need storage that can share a disk, which Windows 11 has not (vhds-win11.json, "checkpoints"), so a set with
# checkpoints is made here by pointing a set's header at Hyper-V's own checkpoint chain (avhdx-win11.tar.xz).

VHDS = json.loads((FIXTURES / "vhds-win11.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def vhd_set(tmp_path_factory):
    out = tmp_path_factory.mktemp("vhds")
    with lzma.open(FIXTURES / "vhds-win11.tar.xz") as src, tarfile.open(fileobj=src) as tar:
        tar.extractall(out, filter="data")
    yield out
    fixturecopy.remove(out, out.name)   # tmp_path_factory's folders stay otherwise


def _files_with_sizes(disk) -> dict:
    [volume] = [v for v in volumes(disk) if v.fs_type == "ntfs"]
    root = volume.fs.mft.get("/")
    out = {}
    for name in root.listdir():
        if name.startswith("$") or name in (".", "System Volume Information"):
            continue
        data = volume.fs.mft.get("/" + name).open().read()
        out["/" + name] = (len(data), hashlib.sha256(data).hexdigest())
    return out


def test_vhd_set_reads_as_windows_wrote_it(vhd_set):
    want = VHDS["steps"]["base"]
    for f in want["folder"]:   # the files are Windows' own
        assert hashlib.sha256((vhd_set / f["file"]).read_bytes()).hexdigest() == f["sha256"]
    disk = cli.open_any(str(vhd_set / "set.vhds"))
    current = next(f["file"] for f in want["folder"] if f["file"].endswith(".avhdx"))
    assert disk.describe().startswith(f"Hyper-V VHD Set, current file {current}, 0 snapshots; VHDX, dynamic")
    assert disk.size == want["set"]["size"]
    assert _files_with_sizes(disk) == {f["path"]: (f["size"], f["sha256"]) for f in want["files"]}
    assert "does not support virtual hard disk sharing" in VHDS["checkpoints"]


def _set_header(data: bytearray, at: int, name: str, sequence: int, offset: int = 0x40000) -> None:
    """Point the set header at `at` to `name` (written at `offset`), with `sequence` and a good CRC-32C."""
    raw = name.encode("utf-16-le")
    data[offset:offset + 1024] = bytes(1024)
    data[offset:offset + len(raw)] = raw
    struct.pack_into("<Q", data, at + 8, sequence)
    struct.pack_into("<II", data, at + 0x1C, offset, len(raw))
    struct.pack_into("<I", data, at + 0x14, 0)
    struct.pack_into("<I", data, at + 0x14, crc32c(bytes(data[at:at + 4096])))


def test_vhd_set_takes_the_newer_valid_header_and_reads_a_checkpoint_chain(vhd_set, checkpoints, tmp_path):
    """A set whose current file is a differencing .avhdx reads through its parents, as after Hyper-V checkpoints.
    The newer header (by sequence) wins; one that fails its checksum is passed over for the other."""
    for f in checkpoints.iterdir():
        (tmp_path / f.name).write_bytes(f.read_bytes())
    second = AVHDX["steps"]["second"]
    data = bytearray((vhd_set / "set.vhds").read_bytes())
    _set_header(data, 0x10000, "missing.avhdx", 1, offset=0x41000)
    _set_header(data, 0x20000, second["disk"]["file"], 7)
    (tmp_path / "set.vhds").write_bytes(data)
    assert _files_with_sizes(cli.open_any(str(tmp_path / "set.vhds"))) == {f["path"]: (f["size"], f["sha256"]) for f in second["files"]}
    data[0x20000 + 0x30] ^= 1   # the newer header damaged: the older one names a file that is not there
    (tmp_path / "set.vhds").write_bytes(data)
    with pytest.raises(SystemExit, match="VHD Set: its current file missing.avhdx: .*(No such file|cannot find the file)"):
        cli.open_any(str(tmp_path / "set.vhds"))
    data[0x10000 + 0x30] ^= 1
    (tmp_path / "set.vhds").write_bytes(data)
    with pytest.raises(SystemExit, match="fails its checksum.*fails its checksum"):
        cli.open_any(str(tmp_path / "set.vhds"))


@pytest.mark.parametrize("name", ["..\\set.avhdx", "../set.avhdx", "/etc/hosts.avhdx", "sub\\x.avhdx", "x.vhds",
                                  "notes.txt", "..avhdx", "C:x.avhdx"])
def test_vhd_set_names_only_a_plain_vhdx_file_beside_it(vhd_set, tmp_path, name):
    """The name comes from the evidence: a path, "..", another kind of file or a drive is refused, not followed."""
    data = bytearray((vhd_set / "set.vhds").read_bytes())
    for at in (0x10000, 0x20000):
        _set_header(data, at, name, at >> 16)
    (tmp_path / "set.vhds").write_bytes(data)
    with pytest.raises(SystemExit, match="not a plain .avhdx or .vhdx file name"):
        cli.open_any(str(tmp_path / "set.vhds"))


# tests/fixtures/vhds-server2022/2025.tar.xz (tests/azure/seed-vhd-set.ps1 on Azure VMs, nested Hyper-V, the shared
# VHDX filter attached): sets with checkpoints, which Hyper-V takes of a VM sharing the set only as recovery
# checkpoints of a VM group. Two steps of each: just after the first checkpoint ("checkpoint1": the current file named
# in the header's fourth slot), and after the second and more writes ("second": two snapshots, slots reused, a record
# no slot names). vhds-serverNNNN.json is Windows' view after every step.

SERVER_SETS = ("server2022", "server2025")
SERVER = {tag: json.loads((FIXTURES / f"vhds-{tag}.json").read_text(encoding="utf-8")) for tag in SERVER_SETS}


@pytest.fixture(scope="module")
def server_sets(tmp_path_factory):
    out = tmp_path_factory.mktemp("vhds-server")
    for tag in SERVER_SETS:
        with lzma.open(FIXTURES / f"vhds-{tag}.tar.xz") as src, tarfile.open(fileobj=src) as tar:
            tar.extractall(out, filter="data")
    yield out
    fixturecopy.remove(out, out.name)   # tmp_path_factory's folders stay otherwise


def _steps_files(tag, step):
    return {f["path"]: (f["size"], f["sha256"]) for f in SERVER[tag]["steps"][step]["files"]}


@pytest.mark.parametrize("tag", SERVER_SETS)
def test_vhd_set_with_checkpoints_reads_as_windows_saw_it(server_sets, tag):
    """After each checkpoint the set reads as Windows saw it then; its snapshots are those Windows lists, and each
    one's .avhdx (read with its parents) is the disk as it was when that checkpoint was taken."""
    from cdexp.vhdset import snapshots

    for folder, step, state in (("checkpoint1", "after-first-checkpoint", "base"), ("second", "second", "second")):
        where = server_sets / f"vhds-{tag}-{folder}"
        for f in SERVER[tag]["steps"][step]["folder"]:   # the files are Windows' own
            assert hashlib.sha256((where / f["file"]).read_bytes()).hexdigest() == f["sha256"]
        disk = cli.open_any(str(where / "set.vhds"))
        windows = SERVER[tag]["steps"][step]["set"]["snapshots"]
        assert disk.describe().startswith(f"Hyper-V VHD Set, current file ") and f", {len(windows)} snapshot" in disk.describe()
        assert _files_with_sizes(disk) == _steps_files(tag, state)
        with open(where / "set.vhds", "rb") as fh:
            found = snapshots(fh)
        assert sorted(s.id for s in found) == sorted(s["id"] for s in windows)
    earlier = sorted(found, key=lambda s: s.created)
    assert [_files_with_sizes(cli.open_any(str(where / s.file))) for s in earlier] == \
        [_steps_files(tag, "base"), _steps_files(tag, "first")]
    assert all(s.rct_id and s.rct_id.startswith("rctX:") for s in found)


@pytest.mark.parametrize("tag", SERVER_SETS)
def test_vhd_set_snapshots_in_info(server_sets, tag, capsys):
    where = server_sets / f"vhds-{tag}-second"
    lines = [k for k, v in cli.evidence_lines(cli.open_any(str(where / "set.vhds")))]
    assert lines == ["snapshot", "snapshot"]


def _server_set(server_sets, tag="server2022", folder="second") -> bytearray:
    return bytearray((server_sets / f"vhds-{tag}-{folder}" / "set.vhds").read_bytes())


def _rewrite(data: bytearray, path, header_edit=None) -> None:
    """Write `data` with both set headers' checksums made to hold (after `header_edit(data, at)` on each)."""
    for at in (0x10000, 0x20000):
        if header_edit:
            header_edit(data, at)
        struct.pack_into("<I", data, at + 0x14, 0)
        struct.pack_into("<I", data, at + 0x14, crc32c(bytes(data[at:at + 4096])))
    path.write_bytes(data)


def _snapshot_slots(data: bytearray, at: int = 0x20000) -> list[int]:
    return [s for s in range(0x18, 4096 - 27, 28) if struct.unpack_from("<I", data, at + s)[0] == 0x2003]


@pytest.mark.parametrize("damage, message", [
    ("count", "items in a 4096-byte record"),
    ("item", "outside its record"),
    ("id", "its record is of another snapshot"),
    ("name", "not a plain .avhdx or .vhdx file name"),
    ("signature", "no snapshot record"),
    ("length", "a record of"),
])
def test_vhd_set_damaged_snapshot_record_is_reported_not_followed(server_sets, tmp_path, damage, message):
    """A snapshot record comes from the evidence: one that is damaged is reported (info) and its file not named, and
    the set's disk is still read (its current file does not depend on it)."""
    from cdexp.vhdset import VhdSetError, snapshots

    for f in (server_sets / "vhds-server2022-second").iterdir():
        (tmp_path / f.name).write_bytes(f.read_bytes())
    data = _server_set(server_sets)
    slot = _snapshot_slots(data)[0]
    record, = struct.unpack_from("<I", data, 0x20000 + slot + 4)
    if damage == "count":
        struct.pack_into("<H", data, record + 0x0A, 200)
    elif damage == "item":
        struct.pack_into("<I", data, record + 0x20 + 3 * 32 + 16, 4090)   # the file name's value at 4090
    elif damage == "id":
        data[record + 0xC0] ^= 1
    elif damage == "name":
        name_at, = struct.unpack_from("<I", data, record + 0x20 + 3 * 32 + 16)
        data[record + name_at:record + name_at + 6] = "..\\".encode("utf-16-le")
    elif damage == "signature":
        data[record:record + 8] = b"snapshoT"
    elif damage == "length":
        _rewrite(data, tmp_path / "set.vhds", lambda d, at: struct.pack_into("<I", d, at + slot + 8, 1 << 20))
    if damage != "length":
        _rewrite(data, tmp_path / "set.vhds")
    with open(tmp_path / "set.vhds", "rb") as fh, pytest.raises(VhdSetError, match=message):
        snapshots(fh)
    disk = cli.open_any(str(tmp_path / "set.vhds"))
    assert "snapshots unreadable" in disk.describe()
    assert cli.evidence_lines(disk)[0][0] == "snapshots"
    assert _files_with_sizes(disk) == _steps_files("server2022", "second")


def test_vhd_set_with_no_or_two_current_files_is_refused(server_sets, tmp_path):
    from cdexp.vhdset import CURRENT

    data = _server_set(server_sets)
    current = [s for s in range(0x18, 4096 - 27, 28) if struct.unpack_from("<I", data, 0x20000 + s)[0] == CURRENT]
    assert current and current[0] != 0x18   # the slot table is used out of order: not always the first slot
    _rewrite(data, tmp_path / "set.vhds", lambda d, at: struct.pack_into("<I", d, at + current[0], 0))
    with pytest.raises(SystemExit, match="names 0 current files"):
        cli.open_any(str(tmp_path / "set.vhds"))
    data = _server_set(server_sets)
    def second_name(d, at):   # the same name in a free slot too
        d[at + 0x18:at + 0x18 + 28] = d[at + current[0]:at + current[0] + 28]
    _rewrite(data, tmp_path / "set.vhds", second_name)
    with pytest.raises(SystemExit, match="names 2 current files"):
        cli.open_any(str(tmp_path / "set.vhds"))


# -- Parents looked for by file name and in given folders (parents:DIR#CHILD) -----------------------------------


def _split_chain(checkpoints, tmp_path):
    """Hyper-V's checkpoint chain with the newest .avhdx in child/ and the rest in vms/."""
    child, vms = tmp_path / "child", tmp_path / "vms"
    child.mkdir()
    vms.mkdir()
    newest = AVHDX["steps"]["second"]["disk"]["file"]
    for f in checkpoints.iterdir():
        ((child if f.name == newest else vms) / f.name).write_bytes(f.read_bytes())
    return child / newest, vms


def test_parents_folder_finds_a_chain_kept_elsewhere(checkpoints, tmp_path, env):  # noqa: F811
    child, vms = _split_chain(checkpoints, tmp_path)
    with pytest.raises(SystemExit, match=r"give a folder to look in as parents:DIR#CHILD"):
        cli.open_any(str(child))
    disk = cli.open_any(f"parents:{tmp_path / 'nothing-here'}+{vms}#{child}")   # folders tried in order
    assert disk.describe().endswith("2 parents")   # the grandparent too, from the same folder
    want = AVHDX["steps"]["second"]["files"]
    [volume] = [v for v in volumes(disk) if v.fs_type == "ntfs"]
    for f in want:
        data = volume.fs.mft.get(f["path"]).open().read()
        assert hashlib.sha256(data).hexdigest() == f["sha256"], f["path"]
    cli.main(["add", "split", f"parents:{vms}#{child}"])   # saved, and named in any command
    cli.main(["info", "split"])
    for bad in ("parents:#x.avhdx", f"parents:{vms}", f"parents:{vms}#chain:{child}+{child}"):
        with pytest.raises(SystemExit, match="parents:DIR"):
            cli.open_any(bad)


def test_parent_found_by_its_file_name_beside_the_child(checkpoints, tmp_path):
    """A relative locator that misses (here ".\\" made "x\\", as when a chain is copied flat into one folder) is
    followed by the locators' file name beside the child; the parent is still checked (DataWriteGuid)."""
    for f in checkpoints.iterdir():
        (tmp_path / f.name).write_bytes(f.read_bytes())
    first = AVHDX["steps"]["first"]["disk"]["file"]
    data = bytearray((tmp_path / first).read_bytes())
    relative = ".\\base.vhdx".encode("utf-16-le")
    assert data.count(relative) == 1
    data[data.index(relative):data.index(relative) + 2] = "x".encode("utf-16-le")
    (tmp_path / first).write_bytes(data)
    disk = cli.open_any(str(tmp_path / first))
    assert disk.locator["relative_path"] == "x\\base.vhdx" and disk.describe().endswith("1 parent")


def test_parent_search_takes_only_file_names_from_locator_paths():
    assert vhd.file_name("C:\\VMs\\Disks\\base.vhdx") == "base.vhdx"
    assert vhd.file_name("\\\\server\\share\\p.vhdx") == "p.vhdx"
    assert [vhd.file_name(p) for p in ("..", "C:", "C:\\", "a/..", "", "x\0y")] == [None] * 6
    found = vhd.parent_search("/cases/child.avhdx", "..\\..\\etc\\x.vhdx",
                              ["C:\\Windows\\..\\..\\etc\\passwd", "/etc/shadow", "\\\\?\\Volume{1}\\p.vhdx"],
                              ["/cases/vms", "https://acct.blob.core.windows.net/c/sub/?sv=1&sig=S"])
    here, there = (lambda n: os.path.normpath("/cases/" + n)), (lambda n: os.path.join("/cases/vms", n))   # local paths
    assert found == [os.path.normpath("/etc/x.vhdx"),   # a relative locator is resolved as before (two folders up)
                     here("passwd"), there("passwd"), "https://acct.blob.core.windows.net/c/sub/passwd?sv=1&sig=S",
                     here("shadow"), there("shadow"), "https://acct.blob.core.windows.net/c/sub/shadow?sv=1&sig=S",
                     here("p.vhdx"), there("p.vhdx"), "https://acct.blob.core.windows.net/c/sub/p.vhdx?sv=1&sig=S"]
    assert vhd.parent_search("ebs://snap-1", None, ["C:\\x\\p.vhdx"]) == []   # no folder of files to look in


def test_parents_source_hides_sas_tokens_and_is_checked_in_the_gui(env, server):  # noqa: F811
    shown = cli._describe("parents:https://a.blob.core.windows.net/c/?sig=SECRET+/vms#https://a.blob.core.windows.net/c/x.avhdx?sig=SECRET")
    assert "SECRET" not in shown and shown.startswith("parents:https://a.blob.core.windows.net/c/") and "#https://" in shown
    for bad in ("parents:#x.avhdx", "parents:/vms", "parents:/a++/b#x.avhdx", "parents:/my\tvms#x.avhdx",
                "parents:/my vms #x.avhdx"):
        server.json("POST", "/api/disks", {"name": "bad", "url": bad}, expect=400)
    server.json("POST", "/api/disks", {"name": "good", "url": "parents:/vms+/more#/cases/x.avhdx"}, expect=201)
    # a folder named with a space is a folder's name (2026-12-14: every space was refused, so the GUI could not open a
    # chain whose parents were in such a folder); a tab, or a name ending in a space, is still refused
    server.json("POST", "/api/disks", {"name": "spaced", "url": "parents:/my vms#/cases/x.avhdx"}, expect=201)


def test_a_local_index_is_not_reused_once_a_parent_or_the_child_changes(checkpoints, tmp_path, env):  # noqa: F811
    """The local cache folder (and so the index) is keyed on the child and on every parent opened, wherever found:
    here in a parents: folder. Before, a parents: source was keyed on its text alone, and a chain on its child."""
    import os

    from cdexp.gui.state import index_path

    child, vms = _split_chain(checkpoints, tmp_path)
    source = f"parents:{vms}#{child}"

    def where():
        disk = cli.open_any(source)
        try:
            return index_path(source, disk, "0")
        finally:
            disk.close()

    first = where()
    assert where() == first                                   # stable while nothing changes
    base = vms / "base.vhdx"
    os.utime(base, ns=(base.stat().st_atime_ns, base.stat().st_mtime_ns + 10**9))   # the grandparent replaced
    second = where()
    assert second != first
    os.utime(child, ns=(child.stat().st_atime_ns, child.stat().st_mtime_ns + 10**9))  # the child replaced
    assert where() not in (first, second)

