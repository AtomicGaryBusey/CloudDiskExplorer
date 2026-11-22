"""VHD and VHDX images, differencing chains and Hyper-V checkpoints (requirements vhdx-1 to vhdx-5; cli.md "VHD
and VHDX", "read").

Ground truth: tests/fixtures/make-vhdx.sh (the qemu-made images are conversions of refs-2019.vhd with its
512-byte footer dropped; the dirty one had 64 KiB of 0x5a written at 1536 MiB and needs its log replayed), the
Windows-made vhdx-windows.tar.xz (its manifest.json: every layer's files as Windows read them) and
avhdx-win11.tar.xz with avhdx-win11.json (each checkpoint step's files). Header edits follow MS-VHDX: two headers
at 64 KiB and 128 KiB, signature `head`, a CRC-32C over the 4 KiB with the checksum field zeroed, DataWriteGuid
at offset 0x20.
"""

import hashlib
import json
import lzma
import shutil
import struct

import pytest

import bb_builders as b
from conftest import FIXTURES, sha256_file, unpack, untar

SIZE = 2 << 30
DIRTY_AT, DIRTY_LEN = 1536 << 20, 64 << 10


@pytest.fixture(scope="module")
def raw_disk_hashes():
    """SHA-256 of the raw 2 GiB disk (refs-2019.vhd without its footer), and of that disk with the dirty image's
    64 KiB of 0x5a at 1536 MiB, computed while decompressing."""
    h, hd, n = hashlib.sha256(), hashlib.sha256(), 0
    with lzma.open(FIXTURES / "refs-2019.vhd.xz") as f:
        while n < SIZE:
            blk = f.read(min(1 << 22, SIZE - n))
            assert blk
            h.update(blk)
            lo, hi = max(n, DIRTY_AT), min(n + len(blk), DIRTY_AT + DIRTY_LEN)
            if lo < hi:
                blk = blk[:lo - n] + b"\x5a" * (hi - lo) + blk[hi - n:]
            hd.update(blk)
            n += len(blk)
        assert f.read(8) == b"conectix"
    return h.hexdigest(), hd.hexdigest()


@pytest.fixture(scope="module")
def qemu_images(tmp_path_factory):
    d = tmp_path_factory.mktemp("vhdx")
    return {n: unpack(FIXTURES / f"{n}.xz", d / n) for n in
            ("vhdx-dynamic.vhdx", "vhdx-fixed.vhdx", "vhd-dynamic.vhd", "vhdx-dirty.vhdx")}


@pytest.mark.parametrize("name", ["vhdx-dynamic.vhdx", "vhdx-fixed.vhdx", "vhd-dynamic.vhd"])
def test_reads_the_disk_byte_for_byte(cdexp, raw_disk_hashes, qemu_images, name):
    """vhdx-1: "no byte differs from the raw disk the file was made from" (the whole 2 GiB read with `read`)."""
    sha, n, rc = cdexp.stream_sha256("read", qemu_images[name], 0, SIZE)
    assert rc == 0 and n == SIZE
    assert sha == raw_disk_hashes[0]


def test_info_says_what_the_container_is(cdexp, qemu_images):
    """cli.md "info" and "VHD and VHDX": the `image` line says what the container is (dynamic/fixed VHDX with
    its block size, a dynamic VHD); the size is the virtual disk's."""
    dyn = cdexp("info", qemu_images["vhdx-dynamic.vhdx"])
    assert dyn.returncode == 0, dyn
    img = [ln for ln in dyn.out.splitlines() if ln.startswith("image:")][0]
    assert "VHDX" in img and "dynamic" in img and "1 MiB blocks" in img and "2.00 GiB" in img
    fix = [ln for ln in cdexp("info", qemu_images["vhdx-fixed.vhdx"]).out.splitlines() if ln.startswith("image:")]
    assert fix and "VHDX" in fix[0] and "fixed" in fix[0]
    vhd = [ln for ln in cdexp("info", qemu_images["vhd-dynamic.vhd"]).out.splitlines() if ln.startswith("image:")]
    assert vhd and "VHD" in vhd[0] and "dynamic" in vhd[0]


def test_replays_the_log_in_memory_without_writing(cdexp, raw_disk_hashes, qemu_images):
    """vhdx-2: "the 64 KiB the log holds read as written; the file's bytes unchanged". cli.md: cdexp replays the
    log in memory and never writes to the image (`info` says `N log entries replayed in memory`)."""
    dirty = qemu_images["vhdx-dirty.vhdx"]
    before = sha256_file(dirty)
    r = cdexp("read", dirty, DIRTY_AT, DIRTY_LEN)
    assert r.returncode == 0 and r.stdout == b"\x5a" * DIRTY_LEN, r.err
    info = cdexp("info", dirty)
    assert "replayed in memory" in info.out + info.err
    sha, n, rc = cdexp.stream_sha256("read", dirty, 0, SIZE)
    assert rc == 0 and sha == raw_disk_hashes[1]
    assert sha256_file(dirty) == before


def edit_headers(path, fn):
    """Apply fn(bytearray of a 4 KiB header) to both headers, recomputing their CRC-32C."""
    with open(path, "r+b") as f:
        for at in (64 << 10, 128 << 10):
            f.seek(at)
            h = bytearray(f.read(4096))
            assert h[:4] == b"head"
            fn(h)
            h[4:8] = b"\0\0\0\0"
            h[4:8] = struct.pack("<I", b.crc32c(bytes(h)))
            f.seek(at)
            f.write(h)


@pytest.mark.parametrize("damage", ["checksums", "signatures", "file-signature"])
def test_refuses_what_the_specification_says_to_refuse(cdexp, qemu_images, copy_of, damage):
    """vhdx-3: "no signature, no valid header: refused with the reason". Both headers' checksums broken; both
    headers' `head` signatures removed; the file's `vhdxfile` identifier removed. Whatever cdexp does, it must not
    read the disk as if nothing were wrong: a refusal is status 1 with a message; a file no longer recognised as
    a VHDX may only be read as a raw image, and then not as the virtual disk."""
    img = copy_of(qemu_images["vhdx-dynamic.vhdx"], f"{damage}.vhdx")
    with open(img, "r+b") as f:
        if damage == "checksums":
            for at in (64 << 10, 128 << 10):
                f.seek(at + 4)
                c = f.read(4)
                f.seek(at + 4)
                f.write(bytes(x ^ 0xFF for x in c))
        elif damage == "signatures":
            for at in (64 << 10, 128 << 10):
                f.seek(at)
                f.write(b"XXXX")
        else:
            f.seek(0)
            f.write(b"XXXXXXXX")
    r = cdexp("info", img)
    if damage == "file-signature":
        # Not a VHDX any more: either refused, or a raw file of the container's own size.
        assert r.returncode == 1 or "2.00 GiB" not in r.out, r
        return
    assert r.returncode == 1, r
    assert r.err.strip() and "Traceback" not in r.err
    assert "header" in r.err.lower(), r.err


@pytest.fixture(scope="module")
def windows_chain(tmp_path_factory):
    d = untar(FIXTURES / "vhdx-windows.tar.xz", tmp_path_factory.mktemp("vhdxwin"))
    manifest = json.loads((d / "manifest.json").read_text(encoding="utf-8-sig"))
    return d, manifest


def test_windows_files_are_the_ones_windows_wrote(windows_chain):
    """The disk files themselves are the ones the manifest names (size and SHA-256), so the next test reads what
    Windows made."""
    d, m = windows_chain
    for name, fact in m["files"].items():
        assert (d / name).stat().st_size == fact["size"]
        assert sha256_file(d / name) == fact["sha256"], name


@pytest.mark.parametrize("layer", ["base", "child", "grand", "live", "fixed", "small", "small-child", "vhd-base",
                                   "vhd-child"])
def test_every_windows_layer_reads_as_windows_saw_it(cdexp, windows_chain, tmp_path, layer):
    """vhdx-4: "every file's SHA-256 in every layer is the one Windows recorded". Each layer is opened by its own
    file, its parents beside it (cli.md: the parent is looked for where the child's relative locator points, or by
    file name beside the child); its files are exported with `cp` and hashed here."""
    d, m = windows_chain
    disk = d / (f"{layer}.vhd" if layer.startswith("vhd-") else f"{layer}.vhdx")
    before = sha256_file(disk)
    out = tmp_path / "out"
    paths = [f["path"] for f in m["layers"][layer]]
    r = cdexp("cp", "-o", out, disk, *paths)
    assert r.returncode == 0, r
    for f in m["layers"][layer]:
        p = out / f["path"].lstrip("/")
        assert p.stat().st_size == f["size"], f
        assert sha256_file(p) == f["sha256"], f
    assert sha256_file(disk) == before


@pytest.fixture(scope="module")
def checkpoints(tmp_path_factory):
    d = untar(FIXTURES / "avhdx-win11.tar.xz", tmp_path_factory.mktemp("avhdx"))
    m = json.loads((FIXTURES / "avhdx-win11.json").read_text(encoding="utf-8-sig"))
    return d, m


@pytest.mark.parametrize("step", ["base", "first", "second"])
def test_hyperv_checkpoints_read_as_windows_saw_each_step(cdexp, checkpoints, tmp_path, step):
    """vhdx-4: Hyper-V checkpoints (`.avhdx`) read as Windows saw each step (avhdx-win11.json: each step's disk
    file, its SHA-256, and its files' SHA-256). A file the step does not list (gone.txt after the base) is not
    there as a live file."""
    d, m = checkpoints
    s = m["steps"][step]
    disk = d / s["disk"]["file"]
    assert sha256_file(disk) == s["disk"]["sha256"]
    out = tmp_path / "out"
    r = cdexp("cp", "-o", out, disk, *[f["path"] for f in s["files"]])
    assert r.returncode == 0, r
    for f in s["files"]:
        p = out / f["path"].lstrip("/")
        assert p.stat().st_size == f["size"] and sha256_file(p) == f["sha256"], f
    listed = cdexp("ls", "--no-deleted", disk, "/")
    names = {"/" + ln.strip().rstrip("/") for ln in listed.out.splitlines() if ln.strip()}
    for gone in {f["path"] for st in m["steps"].values() for f in st["files"]} - {f["path"] for f in s["files"]}:
        assert gone not in names, (gone, names)


def test_a_checkpoint_whose_parent_changed_is_refused(cdexp, checkpoints, tmp_path):
    """vhdx-5: "a checkpoint whose parent no longer matches is refused". cli.md: a parent whose identity does not
    match the child's record of it (the VHDX DataWriteGuid) is refused. The parent's DataWriteGuid is changed here
    in both headers of a copy of the chain (as a write to the parent would change it)."""
    d, m = checkpoints
    chain = tmp_path / "chain"
    shutil.copytree(d, chain)
    first = m["steps"]["first"]["disk"]["file"]
    good = cdexp("info", chain / first)
    assert good.returncode == 0, good

    def new_guid(h):
        h[0x20:0x30] = bytes((x ^ 0x5A) for x in h[0x20:0x30])
    edit_headers(chain / "base.vhdx", new_guid)
    for cmd in (("info",), ("ls",)):
        r = cdexp(*cmd, chain / first)
        assert r.returncode == 1, r
        assert r.err.strip() and "Traceback" not in r.err
    base_alone = cdexp("info", chain / "base.vhdx")
    assert base_alone.returncode == 0, base_alone


def test_a_missing_parent_is_refused(cdexp, checkpoints, tmp_path):
    """cli.md "VHD and VHDX": a differencing disk holds only what changed; without its parent it cannot be read
    (the parent is looked for beside it). A child alone is refused, status 1."""
    d, m = checkpoints
    alone = tmp_path / "alone"
    alone.mkdir()
    first = m["steps"]["first"]["disk"]["file"]
    shutil.copyfile(d / first, alone / first)
    r = cdexp("info", alone / first)
    assert r.returncode == 1, r
    assert "Traceback" not in r.err


def test_a_chain_kept_elsewhere(cdexp, checkpoints, tmp_path):
    """cli.md "VHD and VHDX": `parents:DIR#CHILD` names folders to look for the parents in; `chain:CHILD+PARENT`
    names the chain, child first."""
    d, m = checkpoints
    kids, olds = tmp_path / "kids", tmp_path / "parents"
    kids.mkdir()
    olds.mkdir()
    second = m["steps"]["second"]["disk"]["file"]
    first = m["steps"]["first"]["disk"]["file"]
    shutil.copyfile(d / second, kids / second)
    shutil.copyfile(d / first, olds / first)
    shutil.copyfile(d / "base.vhdx", olds / "base.vhdx")
    want = {f["path"]: f["sha256"] for f in m["steps"]["second"]["files"]}
    for spec in (f"parents:{olds}#{kids / second}", f"chain:{kids / second}+{olds / first}+{olds / 'base.vhdx'}"):
        out = tmp_path / ("o" + str(abs(hash(spec))))
        r = cdexp("cp", "-o", out, spec, *want)
        assert r.returncode == 0, (spec, r)
        for p, sha in want.items():
            assert sha256_file(out / p.lstrip("/")) == sha
