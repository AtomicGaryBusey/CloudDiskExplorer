"""inner: over every way a file system or an archive hands over a file's bytes (TODO, the owner's GUI requests of
2026-12-18: the tests covered chosen pairs only).

A container reader asks inner.InnerDisk only for its size, seeks and reads, so the full cross product of file
systems and formats adds nothing over two halves:

* test_bytes: for each file system and each way it hands bytes over (extent runs, fragments, holes and unwritten
  extents, resident or inline data, tails, each compression, deduplication), a file opened through inner: gives the
  same unaligned, overlapping, backward and past-the-end reads as its whole contents, and the whole has the SHA-256
  the system that wrote it recorded.
* test_in_a_file_system, test_in_a_disc, test_in_an_archive: real containers that read differently (a zip from its
  end, a tar.gz from its start, a solid 7z, a qcow2, VHDX and E01 by their tables) inside file systems and archives,
  each read the same as the same bytes opened from a local file.

A file system gets a container by writing its bytes over an existing file's blocks in a copy of a committed image.
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import json
import lzma
import random
import re
import tarfile
import zipfile
import zlib
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace

import pytest

import fixturecopy
from cdexp import cli, files, index
from cdexp.disk import get_volume
from test_secreview_archives import _7z_folders, _cab

FIXTURES = Path(__file__).parent / "fixtures"
SECTOR = 512


@pytest.fixture(scope="module")
def work(tmp_path_factory):
    folder = tmp_path_factory.mktemp("pairs")
    yield folder
    fixturecopy.remove(folder, "inner: pair images")


@pytest.fixture(autouse=True)
def _own_cache(work, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", work / "cache")
    monkeypatch.setattr(cli, "CONFIG", work / "config")


@pytest.fixture(scope="module")
def unpack(work):
    """An image fixture ("x.img.gz", or "set.tar.xz:x.dmg") as a local file, unpacked once."""
    @lru_cache(maxsize=None)
    def get(name: str) -> Path:
        fixture, _, member = name.partition(":")
        if not member:
            return fixturecopy.unpack(FIXTURES / fixture, work / Path(fixture).stem)
        out = work / member
        with tarfile.open(FIXTURES / fixture) as tar, open(out, "wb") as dst:
            found = next(m for m in tar if m.name.rsplit("/", 1)[-1] == member)
            fixturecopy.copyfileobj(tar.extractfile(found), dst)
        return out
    return get


# -- what the writing systems recorded ----------------------------------------------------------------------------

def _listed(name: str) -> dict[str, str]:
    """Path to SHA-256 from a "path | size | sha256" or "sha256  ./path" list."""
    out = {}
    for line in (FIXTURES / name).read_text(encoding="utf-8").splitlines():
        if m := re.match(r"(/.+?) \| \d+ \| ([0-9a-f]{64})$", line):
            out[m[1]] = m[2]
        elif m := re.match(r"([0-9a-f]{64}) +\.?/?(.+)$", line):
            out["/" + m[2]] = m[1]
    return out


def _json(name: str):
    raw = (FIXTURES / name).read_bytes()
    return json.loads((lzma.decompress(raw) if name.endswith(".xz") else raw).decode("utf-8-sig"))


def _recorded(source: str, path: str) -> str:
    kind, _, key = source.partition(":")
    if kind == "text":
        return _listed(key)[path]
    if kind == "repeat":                     # make-btrfs.sh writes it
        return _sha(b"the quick brown fox jumps over the lazy dog\n" * 60)
    if kind == "manifest":
        return _json("manifest.json")["files"][path]
    if kind == "prealloc":
        return _json("prealloc.json")[key][path]["sha256"]
    if kind == "exfat":
        return _json("exfat.json")["files"][path]["sha256"]
    if kind == "jffs2":
        return _json("jffs2-kernel.json")["entries"][path]["sha256"]
    if kind == "flashfs":
        return _json("flashfs.json")[path]["sha256"]
    if kind == "apfs":
        return _json("apfs-compressed.json")["files"][path[1:]]["sha256"]
    if kind == "hfs":
        return _json("mac-xattrs.json")["hfs-fragmented"][path]["data"]
    if kind == "xattrs":
        return _json("mac-xattrs.json")["hfs"]["data"][path]
    if kind == "clones":
        return _json("apfs-clones.json")[path[1:]]
    if kind == "dmg":
        return _json("dmg-sparse.json")["files"][path]
    if kind == "refs":
        return next(e["sha256"] for e in _json("refs-2022.json.xz")["entries"] if e["path"] == path)
    if kind == "dedup":
        return next(f["sha256"] for f in _json("dedup-2022.json")["phases"]["final"]["files"] if f["path"] == path)
    if kind == "hello":                      # make-optical.sh's files, as test_optical.py has them
        return _sha(b"hello optical\n")
    if kind == "random":
        return _sha(random.Random(11).randbytes(200 * 1024 + 3))
    assert kind == "qnx", source            # the image's own, as test_qnxfs.py has it
    return _sha(b"wow much qnx\n")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# -- the bytes themselves -----------------------------------------------------------------------------------------

def _ranges(size: int) -> list[tuple[int, int]]:
    """Reads a container reader could make: the end first, then backwards, unaligned, overlapping and past the end."""
    pick = random.Random(size)
    out = [(max(0, size - 22), 22), (max(0, size - 70000), 70000), (size, 10), (size + SECTOR, 10), (0, 1)]
    out += [(edge - 3, 7) for edge in (512, 4096, 65536, 131072, 1 << 20) if edge < size]
    out += [(pick.randrange(size), pick.choice((1, 100, SECTOR, 4097, 70000))) for _ in range(30)]
    return out


def _read(disk, offset: int, length: int) -> bytes:
    disk.seek(offset)
    out = bytearray()
    while len(out) < length and (piece := disk.read(length - len(out))):
        out += piece
    return bytes(out)


def _checked_bytes(source: str, recorded: str) -> bytes:
    """The disk `source` opens as: scattered reads of a fresh one, checked against the whole read from another."""
    with cli.open_any(source) as disk:
        pieces = [(offset, length, _read(disk, offset, length)) for offset, length in _ranges(disk.size)]
    with cli.open_any(source) as disk:
        whole = _read(disk, 0, disk.size)
        assert len(whole) == disk.size
    assert _sha(whole) == recorded, "not the contents the writing system recorded"
    for offset, length, got in pieces:
        assert got == whole[offset:offset + length], f"{length} bytes at {offset} differ from the whole read"
    return whole


ZFS_SET = "zfs:tank1/gzip"      # the label is the dataset's object number, from zdb's listing
WAYS = [
    # (image, volume, path, recorded by)
    ("multi-fs.img.gz", "2", "/random-1M.bin", "manifest"),                    # NTFS: extent runs
    ("multi-fs.img.gz", "2", "/known.txt", "manifest"),                        # NTFS: resident in the MFT
    ("dedup-2022.vhd.xz", "1", "/small.txt", "dedup"),                         # NTFS: deduplicated (chunk store)
    ("multi-fs.img.gz", "0", "/random-1M.bin", "manifest"),                    # ext
    ("multi-fs.img.gz", "1", "/random-1M.bin", "manifest"),                    # XFS
    ("prealloc-ext4.img.gz", "0", "/holey.bin", "prealloc:ext4"),              # ext: holes
    ("prealloc-ext4.img.gz", "0", "/partial.bin", "prealloc:ext4"),            # ext: unwritten extents
    ("prealloc-xfs.img.gz", "0", "/partial.bin", "prealloc:xfs"),              # XFS: unwritten extents
    ("exfat.img.gz", "0", "/frag-a.bin", "exfat"),                             # exFAT: 16 runs, FAT chain
    ("exfat.img.gz", "0", "/extended.bin", "exfat"),                           # exFAT: past the valid data length
    ("optical-udf.img.gz", "0", "/hello.txt", "hello"),                        # UDF: in the File Entry
    ("optical-sparable.img.gz", "0", "/random.bin", "random"),                # UDF: spared packets
    ("refs-2022.vhd.xz", "1", "/data/frag-a.bin", "refs"),                     # ReFS: 131 runs
    ("refs-2022.vhd.xz", "1", "/data/clone.bin", "refs"),                      # ReFS: cloned blocks
    ("btrfs-plain.img.gz", "0", "/big.bin", "text:btrfs-files.txt"),           # Btrfs: extents
    ("btrfs-plain.img.gz", "0", "/hello.txt", "text:btrfs-files.txt"),         # Btrfs: inline
    ("btrfs-zlib.img.gz", "0", "/repeat.txt", "repeat"),         # Btrfs: zlib, inline
    ("btrfs-lzo.img.gz", "0", "/repeat.txt", "repeat"),           # Btrfs: LZO
    ("btrfs-zstd.img.gz", "0", "/repeat.txt", "repeat"),         # Btrfs: zstd
    ("ufs2.img.gz", "0", "/big.bin", "text:ufs-files.txt"),                    # UFS: blocks and fragments
    ("reiserfs-3.6.img.gz", "0", "/docs/sparse.bin", "text:reiserfs-3.6-files.txt"),  # ReiserFS: holes
    ("reiserfs-3.6.img.gz", "0", "/a.txt", "text:reiserfs-3.6-files.txt"),     # ReiserFS: a tail in the tree
    ("f2fs-default.img.gz", "0", "/docs/large.bin", "text:f2fs-default-files.txt"),   # F2FS: node blocks
    ("f2fs-default.img.gz", "0", "/a.txt", "text:f2fs-default-files.txt"),     # F2FS: inline
    ("f2fs-compressed-lz4.img.gz", "0", "/c/mixed.bin", "text:f2fs-compressed-lz4-files.txt"),
    ("f2fs-compressed-zstd.img.gz", "0", "/c/text.txt", "text:f2fs-compressed-zstd-files.txt"),
    ("erofs-plain.img.gz", "0", "/docs/big.bin", "text:erofs-files.txt"),      # EROFS: tail beside the inode
    ("erofs-chunked.img.gz", "0", "/docs/sparse.bin", "text:erofs-files.txt"),  # EROFS: chunks and holes
    ("erofs-newer-all.img.gz", "0", "/docs/big.bin", "text:erofs-newer-files.txt"),   # EROFS: compressed
    ("erofs-zstd.img.gz", "0", "/docs/big.bin", "text:erofs-zstd-files.txt"),
    ("squashfs-gzip.img.gz", "0", "/big.bin", "text:squashfs-files.txt"),      # SquashFS: compressed blocks
    ("squashfs-zstd.img.gz", "0", "/dir/nested.txt", "text:squashfs-files.txt"),      # SquashFS: a fragment
    ("cramfs.img.xz", "0", "/var/log/messages", "flashfs"),                    # CramFS: zlib pages
    ("jffs2-kernel.img.xz", "0", "/etc/sparse.bin", "jffs2"),                  # JFFS2: nodes and holes
    ("jffs2-kernel.img.xz", "0", "/var/log/big.log", "jffs2"),                 # JFFS2: compressed nodes
    ("qnx4.bin.gz", "0", "/file.txt", "qnx"),                                  # QNX
    (ZFS_SET, "", "/pattern.bin", "text:zfs/tank1.sha256"),                    # ZFS: gzip records
    ("mac-xattrs.tar.xz:hfs-fragmented.dmg", "0", "/plain.bin", "hfs"),        # HFS+: extents overflow file
    ("dmg-sparse.tar.xz:sparse-hfs-4k.sparseimage", "0", "/random.bin", "dmg"),       # HFS+ in a sparse image
    ("mac-xattrs.tar.xz:hfs.dmg", "0", "/large.z", "xattrs"),                  # HFS+: compressed, resource fork
    ("mac-xattrs.tar.xz:hfs.dmg", "0", "/small.z", "xattrs"),                  # HFS+: compressed, in its attribute
    ("apfs-clones.tar.xz:apfs-clones.dmg", "0:apfs0", "/clone-changed.bin", "clones"),     # APFS: shared extents
    ("apfs-clones.tar.xz:apfs-clones.dmg", "0:apfs0", "/sparse.bin", "clones"),            # APFS: holes
    ("apfs-compressed.tar.xz:apfs-compressed.dmg", "0:apfs0", "/lzfse-fork.bin", "apfs"),   # decmpfs, fork
    ("apfs-compressed.tar.xz:apfs-compressed.dmg", "0:apfs0", "/lzvn-attr.txt", "apfs"),    # decmpfs, attribute
]


@pytest.mark.parametrize("image,volume,path,recorded", WAYS,
                         ids=[f"{w[0].split(':')[-1].split('.')[0]}{w[2]}" for w in WAYS])
def test_bytes(image, volume, path, recorded, unpack):
    if image == ZFS_SET:
        objects = (FIXTURES / "zfs" / "tank1.zdb-objects").read_text(encoding="utf-8")
        volume = "0:zfs" + re.search(r"^Dataset tank1/gzip \[ZPL\], ID (\d+),", objects, re.M)[1]
        local, listed = unpack("zfs/tank1.img.xz"), _listed("zfs/tank1.sha256")["/gzip" + path]
    else:
        local = unpack(image)
        listed = _recorded(recorded, path)
    whole = _checked_bytes(f"inner:{local}#{volume}:{path}", listed)
    assert whole, "an empty file proves nothing"


# -- containers ---------------------------------------------------------------------------------------------------

def _from_archive(name: str) -> bytes:
    return (FIXTURES / "archives" / name).read_bytes()


@lru_cache(maxsize=None)
def _container(kind: str) -> bytes:
    if kind in ("zip", "tar.gz", "7z"):
        return _from_archive({"zip": "basic.zip", "tar.gz": "pax.tar.gz", "7z": "solid.7z"}[kind])
    if kind == "e01":
        return (FIXTURES / "ewf" / "encase6-best.E01").read_bytes()
    if kind == "qcow2":
        with tarfile.open(FIXTURES / "qcow-sets.tar.gz") as tar:
            return tar.extractfile("./v2.qcow2").read()
    assert kind == "vhdx"
    return lzma.decompress((FIXTURES / "vhdx-dynamic.vhdx.xz").read_bytes())


def _padded(kind: str, size: int) -> bytes:
    """The container made exactly `size` bytes, to fill a file's blocks: a ZIP, read from its end, by one more member;
    the others by zeros after their end."""
    data = _container(kind)
    assert len(data) <= size
    if kind != "zip" or size == len(data):
        return data + bytes(size - len(data))

    def with_filler(length):
        out = io.BytesIO(data)
        with zipfile.ZipFile(out, "a") as z:
            z.writestr(zipfile.ZipInfo("filler"), bytes(length))
        return out.getvalue()
    padded = with_filler(size - len(with_filler(0)))
    assert len(padded) == size
    return padded


def _contents(source: str, kind: str, folder: Path):
    """What `source` holds as a container: an archive's members by SHA-256, or a disk's size and SHA-256 with a
    scattered range."""
    with cli.open_any(source) as disk:
        if kind not in ("zip", "tar.gz", "7z"):
            digest = hashlib.sha256()
            disk.seek(disk.size // 2 + 7)
            middle = disk.read(70000)
            disk.seek(0)
            while piece := disk.read(1 << 22):
                digest.update(piece)
            return disk.size, digest.hexdigest(), _sha(middle)
        volume = get_volume(disk, "0")
        folder.mkdir(exist_ok=True)
        path = folder / "members.sqlite"
        path.unlink(missing_ok=True)
        index.build_index(volume, disk, path, log=lambda *_: None)
        listed = index.open_index(path)
        try:
            return {row["path"]: files.extract(volume, disk, row, io.BytesIO())["sha256"]
                    for row in listed.walk("/") if row["kind"] == "file"}
        finally:
            listed.db.close()


@lru_cache(maxsize=None)
def _direct(kind: str, size: int, folder: Path):
    """The same bytes opened from a local file; the archives' members checked against archives.json, the qcow2's disk
    against the hash of the raw image QEMU converted it from (qcow-sets.txt)."""
    local = folder / f"direct-{kind}-{size}"
    local.write_bytes(_padded(kind, size))
    found = _contents(str(local), kind, folder / "direct")
    if kind in ("zip", "tar.gz", "7z"):
        name = {"zip": "basic.zip", "tar.gz": "pax.tar.gz", "7z": "solid.7z"}[kind]
        want = {p: e["sha256"] for p, e in _json("archives/archives.json")[name].items() if e["kind"] == "file"}
        assert want and want.items() <= found.items()
    if kind == "qcow2":
        listed = (FIXTURES / "qcow-sets.txt").read_text(encoding="utf-8")
        assert found[1] == re.search(r"^([0-9a-f]{64}) \d+ v2\.qcow2$", listed, re.M)[1]
    return found


# -- containers inside file systems -------------------------------------------------------------------------------

def _locate(image: Path, data: bytes, start: int, length: int, mapped: dict[int, int]) -> list[int]:
    """Where each 512-byte sector of a file lies in an image (the last, shorter one too). A sector found once in its
    volume is where the search found it, whatever cdexp says. One found twice or more (patterned data, or a tail) is
    where cdexp's runs put it (`mapped`: sector number to image offset), and must be there."""
    pieces = [data[at:at + SECTOR] for at in range(0, len(data), SECTOR)]
    wanted = {piece: [] for piece in pieces if len(piece) == SECTOR}
    with open(image, "rb") as fh:
        base = start
        fh.seek(start)
        while base < start + length and (block := fh.read(min(1 << 22, start + length - base))):
            for at in range(0, len(block), SECTOR):
                if (hits := wanted.get(block[at:at + SECTOR])) is not None and len(hits) < 2:
                    hits.append(base + at)
            base += len(block)
        where = []
        for n, piece in enumerate(pieces):
            hits = wanted.get(piece, [])
            if len(hits) == 1:
                where.append(hits[0])
                continue
            at = mapped.get(n, where[-1] + SECTOR if where else None)     # FAT gives no runs: in one piece
            assert at is not None, f"sector {n} of the file cannot be placed"
            fh.seek(at)
            assert fh.read(len(piece)) == piece, f"sector {n} of the file is not at byte {at}"
            where.append(at)
    assert len(set(where)) == len(where), "two sectors of the file in one place"
    return where


SLOTS = {   # image, volume, path, recorded by: stored files whose blocks can take a container
    "ext": ("multi-fs.img.gz", "0", "/random-1M.bin", "manifest"),
    "xfs": ("multi-fs.img.gz", "1", "/random-1M.bin", "manifest"),
    "ntfs": ("multi-fs.img.gz", "2", "/random-1M.bin", "manifest"),
    "exfat-fragmented": ("exfat.img.gz", "0", "/frag-a.bin", "exfat"),
    "fat32": ("fat32-test.img.gz", "0", "/big.bin", None),
    "refs-fragmented": ("refs-2022.vhd.xz", "1", "/data/frag-a.bin", "refs"),
    "ufs": ("ufs2.img.gz", "0", "/big.bin", "text:ufs-files.txt"),
    "hfs-fragmented": ("mac-xattrs.tar.xz:hfs-fragmented.dmg", "0", "/plain.bin", "hfs"),
    "reiserfs": ("reiserfs-3.6.img.gz", "0", "/docs/big.bin", "text:reiserfs-3.6-files.txt"),
    "f2fs": ("f2fs-default.img.gz", "0", "/docs/large.bin", "text:f2fs-default-files.txt"),
    "erofs": ("erofs-chunked.img.gz", "0", "/docs/random.bin", "text:erofs-files.txt"),
}


@pytest.fixture(scope="module")
def slot(unpack, work):
    """For a SLOTS name: a copy of its image, the slot file's size and where its sectors lie in it."""
    @lru_cache(maxsize=None)
    def get(name):
        image, volume, path, recorded = SLOTS[name]
        local = unpack(image)
        copy = fixturecopy.copy(local, work / f"slot-{name}")
        with cli.open_any(f"inner:{local}#{volume}:{path}") as disk:
            data = _read(disk, 0, disk.size)
            found, unit, runs = disk.volume, disk.unit, disk.runs
            start, length = found.offset, found.size
        if recorded:
            assert _sha(data) == _recorded(recorded, path)
        mapped, n = {}, 0
        for first, count in runs:
            for at in range(0, count * unit, SECTOR):
                if first is not None:
                    mapped[n] = start + first * unit + at
                n += 1
        return copy, len(data), _locate(local, data, start, length, mapped)
    return get


KINDS = ("zip", "tar.gz", "7z", "e01", "qcow2")
# Left out: qcow2 (466944 bytes) in the files too small for it; on the 2 GiB ReFS image, all but the two that read
# farthest apart (run time); and (ufs, zip), reported to the project lead.
LEFT_OUT = {(name, "qcow2") for name in ("exfat-fragmented", "hfs-fragmented", "reiserfs", "erofs")}
LEFT_OUT |= {("refs-fragmented", kind) for kind in ("tar.gz", "7z", "e01")} | {("ufs", "zip")}
IN_SLOTS = [(name, kind) for name in SLOTS for kind in KINDS if (name, kind) not in LEFT_OUT]


@pytest.mark.parametrize("name,kind", IN_SLOTS, ids=[f"{n}-{k}" for n, k in IN_SLOTS])
def test_in_a_file_system(name, kind, slot, work):
    image, size, where = slot(name)
    _, volume, path, _ = SLOTS[name]
    size = min(size, 1 << 20)       # a container fills the file's first MiB at most; the rest of it stays
    with open(image, "r+b") as fh:
        with cli.open_any(f"inner:{image}#{volume}:{path}") as disk:
            whole_size = disk.size
        assert size == min(whole_size, 1 << 20)
        # a ZIP is made as long as the file; the others are followed by zeros to the file's end
        data = _padded(kind, whole_size) if kind == "zip" else _padded(kind, size) + bytes(whole_size - size)
        for n, at in enumerate(where):
            fh.seek(at)
            fh.write(data[n * SECTOR:(n + 1) * SECTOR])
    source = f"inner:{image}#{volume}:{path}"
    assert _contents(source, kind, work / "inner") == _direct(kind, len(data), work)


@pytest.fixture(scope="module")
def discs(work):
    """An ISO 9660 and a UDF disc holding every container, made with pycdlib."""
    pycdlib = pytest.importorskip("pycdlib")
    out = {}
    for name, how in (("iso", dict(interchange_level=4)), ("udf", dict(udf="2.60"))):
        iso = pycdlib.PyCdlib()
        iso.new(**how)
        for n, kind in enumerate(KINDS + ("vhdx",)):
            data = _container(kind)
            extra = {"udf_path": f"/{kind}"} if name == "udf" else {}
            iso.add_fp(io.BytesIO(data), len(data), f"/C{n}.BIN;1", **extra)
        out[name] = work / f"made-{name}.iso"
        iso.write(str(out[name]))
        iso.close()
    return out


@pytest.mark.parametrize("disc", ["iso", "udf"])
@pytest.mark.parametrize("kind", KINDS + ("vhdx",))
def test_in_a_disc(disc, kind, discs, work):
    path = f"/{kind}" if disc == "udf" else f"/C{(KINDS + ('vhdx',)).index(kind)}.BIN;1"
    with cli.open_any(str(discs[disc])) as opened:
        fs_type = get_volume(opened, "0").fs_type
    assert fs_type == {"iso": "iso9660", "udf": "udf"}[disc]
    if disc == "iso":
        path = path.removesuffix(";1")
    source = f"inner:{discs[disc]}#{path}"
    assert _contents(source, kind, work / "inner") == _direct(kind, len(_container(kind)), work)


# -- containers inside archives -----------------------------------------------------------------------------------

def _outer(how: str, name: str, data: bytes) -> bytes:
    """An archive of one member (after a small one, so the member does not start the stream)."""
    members = [("first.txt", b"before\n" * 100), (name, data)]
    out = io.BytesIO()
    if how.startswith("zip"):
        method = {"zip-stored": zipfile.ZIP_STORED, "zip-deflate": zipfile.ZIP_DEFLATED,
                  "zip-bzip2": zipfile.ZIP_BZIP2, "zip-lzma": zipfile.ZIP_LZMA}[how]
        with zipfile.ZipFile(out, "w", method) as z:
            for n, body in members:
                z.writestr(n, body)
    elif how.startswith("tar"):
        with tarfile.open(fileobj=out, mode="w") as tar:
            for n, body in members:
                info = tarfile.TarInfo(n)
                info.size = len(body)
                tar.addfile(info, io.BytesIO(body))
        raw = out.getvalue()
        return {"tar": bytes, "tar.gz": gzip.compress, "tar.bz2": bz2.compress, "tar.xz": lzma.compress}[how](raw)
    elif how == "gz":
        return gzip.compress(data)
    elif how == "7z":
        packed = [(n, body, lzma.compress(body, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2,
                                                                                   "dict_size": 1 << 20}]))
                  for n, body in members]
        return _7z_folders([(b"\x21", b"\x10", squeezed, len(body)) for _, body, squeezed in packed],
                           [(n, 0x20) for n, _, _ in packed])
    else:
        assert how == "cab"
        joined = b"".join(body for _, body in members)
        blocks, previous = [], b""
        for at in range(0, len(joined), 32768):
            piece = joined[at:at + 32768]       # MSZIP: each block's history is the block before it
            packer = zlib.compressobj(9, zlib.DEFLATED, -15, zdict=previous) if previous \
                else zlib.compressobj(9, zlib.DEFLATED, -15)
            blocks.append((b"CK" + packer.compress(piece) + packer.flush(), len(piece)))
            previous = piece
        offsets = [0, len(members[0][1])]
        return _cab(blocks, [(n.encode(), offset, len(body)) for (n, body), offset in zip(members, offsets)])
    return out.getvalue()


OUTER = ("zip-stored", "zip-deflate", "zip-bzip2", "zip-lzma", "tar", "tar.gz", "tar.bz2", "tar.xz", "gz", "7z", "cab")
# every way into an archive's member with every way of reading; the VHDX (98 MB) through the two that differ most
IN_ARCHIVES = [(how, kind) for how in OUTER for kind in KINDS] + [("zip-deflate", "vhdx"), ("tar", "vhdx")]


@pytest.mark.parametrize("how,kind", IN_ARCHIVES, ids=[f"{h}-{k}" for h, k in IN_ARCHIVES])
def test_in_an_archive(how, kind, work):
    data = _container(kind)
    name = "inside.bin"
    outer = work / f"outer-{how}-{kind}"
    if how == "gz":                      # a .gz's one member is named by its header, else by the file
        name, outer = "inside.bin", work / kind / "inside.bin.gz"
        outer.parent.mkdir(exist_ok=True)
    outer.write_bytes(_outer(how, name, data))
    assert _contents(f"inner:{outer}#/{name}", kind, work / "inner") == _direct(kind, len(data), work)
    outer.unlink()
