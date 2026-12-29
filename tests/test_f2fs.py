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
from workcount import at_most

from cdexp import cli, f2fs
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
    with at_most(2_000_000, f2fs):             # read again each time it is named, it is 1018 ** 3 addresses
        fs = F2fsFS(io.BytesIO(_large_bin_tree_named_by_itself()))
        large = next(e for e in fs.entries() if e.path == "/docs/large.bin")
    assert any("named twice in its tree" in p for p in fs.problems)
    assert fs.open(large).read(4096)


def test_a_segment_size_other_than_512_blocks_is_refused():
    """The commit security review: log_blocks_per_seg is a shift count; 0xFFFFFFFF would build a 4-gigabit number."""
    data = bytearray(_image("default"))
    for at in (0x400, 0x1400):                          # both superblocks: with one of them whole, that one is read
        struct.pack_into("<I", data, at + 20, 0xFFFFFFFF)
    with pytest.raises(F2fsError, match="segments are 512 blocks"):
        F2fsFS(io.BytesIO(bytes(data)))


def _deleted(tmp_path, capsys, *extra):
    path = tmp_path / "f2fs.img"
    path.write_bytes(_image("android"))
    cli.main(["f2fs-deleted", str(path), "--format", "json", *extra])
    import json

    return [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.startswith("{")]


def test_a_deleted_file_comes_back_from_its_inodes_older_copy(env, capsys):
    """make-f2fs.sh writes /gone.txt, syncs, and deletes it: its inode's copy stays in a node segment, its node ID
    free, with its own name, folder and (inline) data."""
    rows = _deleted(env, capsys)
    gone, = rows
    assert gone["path"] == "/gone.txt" and gone["state"] == "deleted: its node ID is free" and gone["parent_inode"] == 3
    assert gone["sha256"] == hashlib.sha256(b"this file is deleted\n").hexdigest() and gone["size"] == 21
    assert gone["data"] == "inline: held in the inode copy" and gone["created"] not in (None, "-")   # Android's i_crtime


def test_earlier_versions_of_live_files(env, capsys):
    rows = _deleted(env, capsys, "--earlier")
    earlier = {r["path"]: r for r in rows if r["state"] == "earlier version of a live file"}
    assert "/a.txt" in earlier and len(rows) == len(earlier) + 1
    large = earlier["/docs/large.bin"]
    assert large["data_runs"] and large["sha256"]


def test_only_on_f2fs(env):
    path = env / "zero.img"
    path.write_bytes(bytes(1 << 20))
    with pytest.raises(SystemExit):
        cli.main(["f2fs-deleted", str(path)])


@pytest.mark.parametrize("seed", range(12))
def test_damaged_node_segments_do_not_stop_the_scan(seed):
    rnd = random.Random(seed)
    data = bytearray(_image("default"))
    fs = F2fsFS(io.BytesIO(bytes(data)))
    main = fs.sb["main_blkaddr"]
    for segno in fs.node_segments():
        for _ in range(rnd.randrange(50, 400)):
            data[(main + segno * 512) * 4096 + rnd.randrange(512 * 4096)] = rnd.randrange(256)
    fs = F2fsFS(io.BytesIO(bytes(data)))
    for found in fs.history(earlier=True):
        pieces, _ = fs.history_pieces(found)
        b"".join(fs.read_pieces(pieces, min(found["inode"]["size"], 1 << 20)))


def test_an_inode_copy_too_large_to_map_is_a_note_not_an_error(env, capsys):
    data = bytearray(_image("default"))
    fs = F2fsFS(io.BytesIO(bytes(data)))
    gone, = fs.history()
    struct.pack_into("<Q", data, gone["block"] * 4096 + 16, 1 << 62)            # its size
    struct.pack_into("<B", data, gone["block"] * 4096 + 3, 0)                   # not inline
    fs = F2fsFS(io.BytesIO(bytes(data)))
    gone, = fs.history()
    pieces, notes = fs.history_pieces(gone)
    assert pieces == [] and "more than this reads" in notes[0]


def test_runs_carry_their_place_in_the_file(env, capsys):
    """The cdexp MCP server: data_runs skip holes and unknown parts, so summing their lengths misplaces later runs.
    data_map gives each run's file offset, adjacent blocks are merged, and runs_complete says when parts are missing."""
    rows = {r["path"]: r for r in _deleted(env, capsys, "--earlier")}
    large = rows["/docs/large.bin"]
    assert large["runs_complete"] is True and len(large["data_map"].split(";")) < 20      # 4096 blocks, merged
    assert sum(int(r.split("+")[1]) for r in large["data_map"].split(";")) == 16 * 2**20
    sparse = rows["/docs/sparse.bin"]
    (place, run), = [r.split("@") for r in sparse["data_map"].split(";")]
    assert int(place) == 100 * 2**20 and sparse["runs_complete"] is False                # one block after the hole
    assert sparse["data_runs"] == run


def test_run_columns():
    from cdexp import ops

    pieces = [(0, 4096, 8192, None), (4096, 4096, 12288, None), (8192, 4096, None, None),      # merged, a hole
              (12288, 4096, 40960, None), (16384, 10, None, b"0123456789")]                    # then inline
    runs, data_map, complete = ops._run_columns(pieces, 16394)
    assert runs == [(8192, 8192), (40960, 4096)] and data_map == "0@8192+8192;12288@40960+4096"
    assert complete is False
    assert ops._run_columns(pieces[:2], 8192)[2] is True and ops._run_columns([], 0) == ([], None, None)


# Compressed files (tests/fixtures/make-f2fs-compressed.sh): Linux 6.1 wrote one image per algorithm F2FS has, with
# text that compresses, random bytes that do not (stored as they are), a file mixing both, zeros, a size that ends
# inside a cluster, a 6-byte file and an uncompressed copy. The lz4 image keeps cluster checksums; zstd's clusters
# are 16 blocks.
@pytest.mark.parametrize("algorithm", ["lzo", "lz4", "zstd", "lzorle"])
def test_compressed_files_linux_wrote(algorithm):
    fs = F2fsFS(io.BytesIO(_image(f"compressed-{algorithm}")))
    got = {e.path: e for e in fs.entries()}
    want = _listing(f"compressed-{algorithm}")
    assert len(want) == 7
    for path, (_, digest) in want.items():
        assert hashlib.sha256(fs.open(got[path]).read()).hexdigest() == digest, path
    text = fs.inode(got["/c/text.txt"].ref)
    assert text["compression"]["algorithm"] == {"lzo": 0, "lz4": 1, "zstd": 2, "lzorle": 3}[algorithm]
    assert text["compression"]["chksum"] == (algorithm == "lz4")
    assert fs.problems == ["the volume uses compression (compressed files are read decompressed)"]
    # Reads that start inside a cluster, and the blocks holding compressed clusters in the runs
    whole = fs.open(got["/c/mixed.bin"]).read()
    part = fs.open(got["/c/mixed.bin"])
    part.seek(70_001)
    assert part.read(9_000) == whole[70_001:79_001]
    held = sum(n for _, n in got["/c/text.txt"].runs)
    assert 0 < held < got["/c/text.txt"].size                    # fewer blocks than the file: it compressed


def _compressed_copy():
    """The lz4 image, and where text.txt's first compressed cluster's block is."""
    data = bytearray(_image("compressed-lz4"))
    fs = F2fsFS(io.BytesIO(bytes(data)))
    entry = next(e for e in fs.entries() if e.path == "/c/text.txt")
    return data, entry, entry.runs[0][0]


def test_a_cluster_that_fails_its_checksum_is_named():
    data, entry, at = _compressed_copy()
    data[at + 4] ^= 0xFF                                      # the stored CRC, not the data
    fs = F2fsFS(io.BytesIO(bytes(data)))
    fs.entries()
    body = fs.open(fs.entry(entry.ref)).read()
    assert hashlib.sha256(body).hexdigest() == _listing("compressed-lz4")["/c/text.txt"][1]   # read all the same
    assert any(f"inode {entry.ref}, the cluster at byte 0: fails its checksum" in p for p in fs.problems)


def test_a_damaged_cluster_is_an_error_not_wrong_bytes():
    data, entry, at = _compressed_copy()
    struct.pack_into("<I", data, at, 999_999)                 # clen: more than the cluster's blocks hold
    fs = F2fsFS(io.BytesIO(bytes(data)))
    fs.entries()
    with pytest.raises(F2fsError, match="999999 compressed bytes, more than its 1 block"):
        fs.open(fs.entry(entry.ref)).read()


@pytest.mark.parametrize("damage, said", [
    (bytes(4096), "its blocks hold only zeros"),
    (struct.pack("<I", 0), "it gives 0 bytes of the cluster's 16384"),
    (struct.pack("<I", 9), "it gives 8 bytes of the cluster's 16384")])
def test_a_cluster_that_ends_early_is_an_error_not_zeros(damage, said):
    """Linux 6.8 gives an I/O error for each (tests/linuxvm: f2fs-cluster); LZ4 data that ended early read as zeros."""
    data, entry, at = _compressed_copy()
    if len(damage) == 4 and damage[0]:
        data[at + 24] = 0x80                                  # a token of 8 literals, and its match's cut off
    data[at:at + len(damage)] = damage
    fs = F2fsFS(io.BytesIO(bytes(data)))
    fs.entries()
    with pytest.raises(F2fsError, match=said):
        fs.open(fs.entry(entry.ref)).read()


def test_lzo_streams_cannot_reach_outside_or_grow_past_the_cluster():
    from cdexp.f2fs import lzo1x

    with pytest.raises(ValueError, match="before the start"):
        lzo1x(bytes([18, 0x41, 0x40, 0xFF, 0x11, 0, 0]), 64)          # one literal, then a match 2 KiB back
    with pytest.raises(ValueError, match="past"):
        lzo1x(bytes([0, 255, 255, 1]) + b"x" * 600, 64)               # a literal run longer than the cluster
    assert lzo1x(bytes([17 + 3]) + b"abc" + bytes([0x11, 0, 0]), 8) == b"abc"   # three literals, then the end


def test_a_zstandard_cluster_is_not_expanded_past_its_size(monkeypatch):
    """A frame that decompresses to far more than its cluster is read only as far as the cluster."""
    zstandard = pytest.importorskip("zstandard")
    from cdexp import f2fs

    bomb = zstandard.ZstdCompressor().compress(bytes(64 << 20))           # 64 MiB of zeros, a few KiB stored
    data = struct.pack("<II16x", len(bomb), 0) + bomb
    fh = io.BytesIO(data.ljust(-(-len(data) // 4096) * 4096, b"\0"))
    fs = type("FS", (), {"fh": fh, "problems": []})()
    cluster = f2fs._Cluster(fs, 5, 0, list(range(len(fh.getvalue()) // 4096)), 16 * 4096,
                            {"algorithm": 2, "log_cluster": 4, "chksum": False})
    read = []
    real = zstandard.ZstdDecompressor.decompressobj
    monkeypatch.setattr(zstandard.ZstdDecompressor, "decompressobj",
                        lambda self, *a, **k: read.append(1) or real(self, *a, **k))
    assert cluster[:] == bytes(16 * 4096) and not read and fs.problems == []


def test_one_decompressed_cluster_is_kept_at_a_time():
    """The commit security review: each cluster kept its own decompressed bytes, so reading a large compressed file
    held all of them. Only the cluster read last is kept now, one per volume."""
    from cdexp import f2fs

    fs = F2fsFS(io.BytesIO(_image("compressed-lz4")))
    entry = next(e for e in fs.entries() if e.path == "/c/text.txt")
    handle = fs.open(entry)
    handle.read()
    clusters = [p[3] for p in handle.pieces if isinstance(p[3], f2fs._Cluster)]
    assert len(clusters) > 10
    held = [c for c in clusters if c.__dict__.get("_data") is not None]
    held += [kept[0] for kept in [getattr(fs, "_cluster_kept", None)] if kept]
    assert len(held) == 1 and held[0] is clusters[-1]


def test_encrypted_names_as_linux_shows_them_without_the_key():
    """tests/fixtures/make-f2fs-encrypted.sh: an fscrypt v2 folder Linux 6.1 wrote (AES-256-XTS and -CTS, a test key
    of 64 "K" bytes), and each inode's name as Linux listed it with the key and after the key was removed. The no-key
    names (and the symlink's target) are what is shown, a long name's hashed form too; inodes match."""
    want, gone = {}, set()
    for line in (FIXTURES / "f2fs-encrypted-names.txt").read_text().splitlines():
        kind, ino, path = line.split(" ", 2)
        if kind == "nokey" and path != ".":
            want[path[1:]] = int(ino)
        elif kind == "deleted":                  # gone.txt, deleted after the listing
            gone.add(path[1:])
    want = {p: i for p, i in want.items() if p not in gone}
    fs = F2fsFS(io.BytesIO(_image("encrypted")))
    got = {e.path + (f" -> {e.link}" if e.kind == "symlink" else ""): e.ref for e in fs.entries()}
    assert got == want and len(want) == 9
    assert max(len(p.rsplit("/", 1)[-1]) for p in got) == 252          # the long name: 149 bytes and a SHA-256
    assert any("no-key names" in p for p in fs.problems)
    plain = next(e for e in fs.entries() if e.path == "/plain.txt")
    assert fs.open(plain).read() == b"not encrypted\n"


def test_nokey_names():
    from cdexp.f2fs import nokey_name

    assert nokey_name(b"\x01" * 16, 0x12345678) == "eFY0EgAAAAABAQEBAQEBAQEBAQEBAQEB"
    long = nokey_name(bytes(range(200)), 0)
    import base64

    raw = base64.urlsafe_b64decode(long + "=" * (-len(long) % 4))
    assert len(raw) == 8 + 149 + 32 and raw[8:157] == bytes(range(149))
    assert raw[157:] == hashlib.sha256(bytes(range(149, 200))).digest()



def test_a_deleted_encrypted_file_is_named_as_linux_named_it():
    """make-f2fs-encrypted.sh deletes gone.txt by its no-key name, after listing it. f2fs-deleted names its older
    inode copy the same way: the no-key name of the encrypted name the inode keeps, with F2FS's dentry hash of it."""
    deleted = [line.split(" ", 2) for line in (FIXTURES / "f2fs-encrypted-names.txt").read_text().splitlines()
               if line.startswith("deleted ")]
    assert len(deleted) == 1
    _, ino, path = deleted[0]
    fs = F2fsFS(io.BytesIO(_image("encrypted")))
    fs.entries()
    found = [f for f in fs.history() if f["nid"] == int(ino)]
    assert found and found[0]["name"] == path.rsplit("/", 1)[1] and found[0]["state"].startswith("deleted")


def test_the_dentry_hash_is_linuxs():
    """F2FS's dentry hash, against every dentry of the Linux-written fixtures (names of 1 to 60-odd bytes, plain and
    encrypted)."""
    from cdexp.f2fs import dentry_hash

    checked = 0
    for name in ("default", "encrypted"):
        fs = F2fsFS(io.BytesIO(_image(name)))
        for folder in [fs.sb["root_ino"]] + [e.ref for e in fs.entries() if e.kind == "dir"]:
            for entry, _ino, _kind, stored in fs.children(folder):
                if entry not in (b".", b".."):
                    assert dentry_hash(entry) == stored, entry
                    checked += 1
    assert checked > 300


def _many() -> tuple[bytearray, F2fsFS, int]:
    """The default image, its reader, and where the first folder block of the folder of 300 files is."""
    data = bytearray(_image("default"))
    fs = F2fsFS(io.BytesIO(bytes(data)))
    folder = max((e for e in fs.entries() if e.kind == "dir"), key=lambda e: len(fs.children(e.ref)))
    return data, fs, folder


def _slots(data, block: int) -> list[int]:
    """Where the dentries in use of a folder block are."""
    out, slot = [], 0
    while slot < 214:
        if data[block + (slot >> 3)] >> (slot & 7) & 1:
            out.append(block + 30 + 11 * slot)
            slot += -(-struct.unpack_from("<H", data, out[-1] + 8)[0] // 8)
        else:
            slot += 1
    return out


def test_f2fs_dot_and_repeated_names(env, capsys):
    data, fs, folder = _many()
    before = {e.path for e in fs.entries()}
    block = next(at for _, _, at, _ in fs._pieces(folder.ref, fs.inode(folder.ref)["size"]) if at is not None)
    two = [at for at in _slots(data, block) if struct.unpack_from("<H", data, at + 8)[0] > 2][:3]
    names = [block + 30 + 11 * 214 + 8 * ((at - block - 30) // 11) for at in two]
    data[names[0]:names[0] + 2] = b".."
    struct.pack_into("<H", data, two[0] + 8, 2)
    long = struct.unpack_from("<H", data, two[1] + 8)[0]
    data[names[2]:names[2] + long] = data[names[1]:names[1] + long]
    fs = F2fsFS(io.BytesIO(bytes(data)))
    entries = fs.entries()
    odd = [e for e in entries if e.note]
    assert len(entries) == len(before) and [e.name for e in odd][0] == "\\x2E\\x2E" and len(odd) == 2
    said = [p for p in fs.problems if not p.startswith(f"{folder.path}: ")]          # (the rest of a shorter name's places)
    assert len(said) == 2 and "in use and hold none" in fs.unreadable[folder.path]
    assert "another entry of this folder has the same name" in odd[1].note
    image, out = env / "dots.img", env / "a" / "out"
    image.write_bytes(data)
    cli.main(["cat", str(image), odd[0].path])
    assert capsys.readouterr().out.encode() == fs.open(odd[0]).read()
    cli.main(["cp", "-r", str(image), folder.path, "-o", str(out)])
    written = [p for p in env.rglob("*") if p.is_file() and "\\x2E" in p.name or "x2E" in p.name]
    assert len(written) == 1 and written[0].is_relative_to(out)


def test_an_f2fs_name_of_impossible_length_is_listed_without_it():
    data, fs, folder = _many()
    count = len(fs.entries())
    block = next(at for _, _, at, _ in fs._pieces(folder.ref, fs.inode(folder.ref)["size"]) if at is not None)
    at = next(at for at in _slots(data, block) if struct.unpack_from("<H", data, at + 8)[0] > 2)
    struct.pack_into("<H", data, at + 8, 0xFFFF)
    fs = F2fsFS(io.BytesIO(bytes(data)))
    entries = fs.entries()
    assert len(entries) == count and [e.name for e in entries if e.note] == ["\\(empty)"] and len(fs.problems) == 1


def test_f2fs_folder_blocks_named_over_and_over_are_bounded(monkeypatch):
    """Three changed blocks made 10,610 entries and 9.2 million runs of a folder block named 200 times."""
    import cdexp.f2fs as F

    data, fs, folder = _many()
    inode, many = fs.inode(folder.ref), fs.node_address(folder.ref) * 4096
    first = next(a for a, _ in fs._addresses(inode, 4) if a)
    struct.pack_into("<50I", data, many + inode["first"], *[first] * 50)
    struct.pack_into("<Q", data, many + 16, 50 * 4096)
    monkeypatch.setattr(F.bounded.Blocks.__init__, "__defaults__", (4,))
    fs = F2fsFS(io.BytesIO(bytes(data)))
    names = len(_slots(data, first * 4096))
    listed = [e for e in fs.entries() if e.path.startswith(folder.path + "/")]
    assert names - 2 <= len(listed) // 5 <= names and any("Past the first 4" in p for p in fs.problems)
    assert len({id(e.runs) for e in listed}) <= names + 1
    monkeypatch.setattr(F, "MAX_RUNS", 0)
    fs = F2fsFS(io.BytesIO(bytes(data)))
    assert fs.entries() and not any(e.runs for e in fs.entries())
    assert any("listed without the place of their data" in p for p in fs.problems)
