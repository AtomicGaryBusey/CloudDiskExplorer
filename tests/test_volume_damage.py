"""Volumes whose metadata is damaged, forged or at odds with itself: checksums, short reads, members that disagree.
What Linux 6.8 does with each was asked in a VM (tests/linuxvm/voldamage.py). The images are test_volume_layers.py's,
changed here."""

import errno
import gzip
import io
import re
import struct
import zlib
from bisect import bisect_right
from pathlib import Path
from types import SimpleNamespace

import pytest

from cdexp import cli, lvmread, mdraid
from cdexp.blob import RemoteError
from cdexp.disk import volumes
from cdexp.lvmread import (CacheStream, Group, JoinedStream, LvmDamage, LvmError, Pv, SnapshotStream, WriteCacheStream,
                           _Blocks, _crc, groups_of)
from test_lvmread import PV, current, patched, patched_disk, rewrite
from test_volume_layers import digest, env, linux, members, opened, write_superblock  # noqa: F401

V1 = 4096                                       # where metadata 1.2 lies


def change(path, at: int, value: bytes) -> None:
    with open(path, "r+b") as f:
        f.seek(at)
        f.write(value)


def old_super(path) -> int:
    """Where metadata 0.90 lies."""
    with open(path, "rb") as f:
        return f.seek(0, 2) // 65536 * 65536 - 65536


def word(path, at: int, form: str = "<I") -> int:
    with open(path, "rb") as f:
        f.seek(at)
        return struct.unpack(form, f.read(struct.calcsize(form)))[0]


def summed(block: bytes, kind: int) -> bytes:
    """A block of a pool's or a cache's metadata with its checksum."""
    from dissect.util.hash.crc32c import crc32c

    block = bytes(block).ljust(4096, b"\0")
    return struct.pack("<I", crc32c(block[4:]) ^ 0xFFFFFFFF ^ kind) + block[4:]


def md(paths) -> str:
    return "md:" + "+".join(paths)


# ---------------------------------------------------------------- md: what a superblock says

@pytest.mark.parametrize("which", [0, 2])
def test_a_member_whose_superblock_does_not_match_its_checksum_is_left_out(env, which):
    """Linux does not import such a member and starts with the others. Its layout was believed: wrong bytes, and "5 of 5
    members present"."""
    paths = members(env, "md-small-raid6-la")
    change(paths[which], V1 + 76, struct.pack("<I", 2))             # the layout: left-symmetric
    got, said = opened(md(paths))
    assert got == linux("md-small-raid6-la")
    assert "4 of 5 members" in said and f"disk {which + 1} (member {which}): its superblock does not match its " \
        "checksum: not read, as Linux does not" in said


def test_a_mirror_is_not_read_where_a_superblock_that_fails_its_checksum_says(env):
    paths = members(env, "md-small-raid1-inside")
    start = word(paths[0], V1 + 128, "<Q")
    change(paths[0], V1 + 128, struct.pack("<Q", start + 8))        # data_offset
    got, said = opened(md(paths))
    assert got == linux("md-small-raid1-inside") and "disk 1 (member 0): its superblock does not match" in said
    disk = cli.open_any(paths[0])                                   # alone: nothing else says where the data is
    try:
        found = {v.label: v.description for v in volumes(disk)}
        assert "may be wrong" in found["0:md"] and "does not match its checksum" in mdraid.describe_member(disk)
    finally:
        disk.close()


def test_what_only_doubtful_members_hold_is_read_with_the_doubt_said(env):
    """Three of a RAID6's five superblocks fail their checksums and say what the others say: one of them is needed."""
    case = "md-small-raid6-la"
    paths = members(env, case)
    for path in paths[:3]:
        change(path, V1 + 216, b"\1\2\3\4")
    got, said = opened(md(paths))
    assert got == linux(case) and "3 of 5 members" in said
    assert said.count("The array cannot be read without it") == 1 and said.count("not read, as Linux does not") == 2
    for path in paths[:3]:                                          # and one that says something else is not used
        change(path, V1 + 76, struct.pack("<I", 2))
    with pytest.raises(SystemExit, match="Missing disks.*disk 1 .member 0.: its superblock does not match"):
        opened(md(paths))


def test_an_array_none_of_whose_superblocks_match_is_read_with_the_doubt_said(env):
    case = "md-small-raid0-original"
    paths = members(env, case)
    for path in paths:
        change(path, V1 + 216, b"\1\2\3\4")
    got, said = opened(md(paths))
    assert got == linux(case) and said.count("what comes from it may be wrong") == 4


def fail_090(paths, others, gone: int, ahead: int) -> None:
    """The superblocks of `others` call member `gone` failed, `ahead` events later."""
    for path in others:
        at = old_super(path)
        write_superblock(path, 39 * 4, struct.pack("<I", word(path, at + 39 * 4) + ahead), at, 0)
        write_superblock(path, (128 + 32 * gone + 4) * 4, struct.pack("<I", 1), at, 0)


@pytest.mark.parametrize("ahead", [0, 1, 2])
def test_a_member_that_failed_one_event_ago_is_not_read_in_metadata_090_either(env, ahead):
    """Linux asks a 0.90 member's own superblock only, and reads one that failed as the last thing that happened: its
    data is old from then on. Such a one was read here with no word."""
    case = "md-raid5-0.90"
    paths = members(env, case)
    fail_090(paths, (paths[0], paths[2]), 1, ahead)
    change(paths[1], 0, b"old!" * 65536)                            # what it missed
    got, said = opened(md(paths))
    assert got == linux(case) and "2 of 3 members" in said
    assert "disk 2 (member 1) is " + ("stale" if ahead > 1 else "out of the array by the newest superblock") in said
    assert ("though Linux reads a member that failed" in said) == (ahead < 2)


def test_a_dirty_array_of_metadata_090_short_of_a_member_says_so(env):
    paths = members(env, "md-raid5-0.90")
    assert "shut down cleanly" not in opened(md(paths[:2]))[1]
    for path in paths:
        write_superblock(path, 33 * 4, bytes(4), old_super(path), 0)            # state: not clean
    assert "shut down cleanly" not in opened(md(paths))[1]
    assert "it was not shut down cleanly and a member is missing" in opened(md(paths[:2]))[1]


@pytest.mark.parametrize("number", [200, 0xFFFFFFFF])
def test_one_superblock_with_an_odd_number_does_not_stop_the_array(env, number):
    """Linux takes such a member for a spare; here it was "list index out of range"."""
    case = "md-small-raid6-la"
    paths = members(env, case)
    write_superblock(paths[2], 160, struct.pack("<I", number))
    got, said = opened(md(paths))
    assert got == linux(case) and "4 of 5 members" in said
    assert f"disk 3 is a spare or failed: its number, {number}, is none of the array's" in said


def test_halves_of_a_mirror_used_apart_are_said_to_be(env):
    """Each half was started without the other: Linux takes the one named first and so does cdexp, which called it "the
    newest". No one of them is; each can be read alone."""
    case = "md-small-raid1-inside"
    paths = members(env, case)
    numbers = [word(path, V1 + 160) for path in paths]
    for path, other in zip(paths, reversed(numbers), strict=True):
        write_superblock(path, 256 + 2 * other, b"\xfe\xff")
    said = opened(md(paths))[1]
    assert "used apart" in said and "Read from disk 1, which was named first" in said and "newest" not in said
    assert "Read from disk 1, which was named first" in opened(md(paths[::-1]))[1]


def test_a_member_with_a_list_of_bad_blocks_says_so(env):
    """A write that failed on this member went to the others only, and Linux reads the place from them. The list was
    never looked at."""
    case = "md-small-raid6-la"
    paths = members(env, case)
    assert "bad blocks" not in opened(md(paths))[1]
    write_superblock(paths[1], 8, struct.pack("<I", word(paths[1], V1 + 8) | 8))
    write_superblock(paths[1], 184, struct.pack("<BxHi", 0, 8, 16))
    change(paths[1], V1 + 16 * 512, struct.pack("<3Q", 64 << 10 | 8, 128 << 10 | 1, (1 << 64) - 1))
    got, said = opened(md(paths))
    assert got == linux(case)
    assert "disk 2 has a list of bad blocks (4096 bytes at byte 32768, 512 bytes at byte 65536, counted" in said


# ---------------------------------------------------------------- reads that end early or cannot be answered

def short(fill: int, length: int):
    return SimpleNamespace(fh=io.BytesIO(bytes([fill]) * length), offset=0, size=65536)


@pytest.mark.parametrize("level, layout", [(0, 2), (5, 2), (10, 0x102)])
def test_a_member_that_ends_early_is_an_error_and_moves_nothing(level, layout):
    """The loops broke off at a short piece, and dissect's reader then joined the next read to it."""
    from dissect.volume.raid.raid import VirtualDisk

    array = VirtualDisk("a", "a", 131072, level, layout, 512, 3 if level == 5 else 4,
                        {n: (0, short(n, 20000 if n == 0 else 65536)) for n in range(3 if level == 5 else 4)})
    stream = mdraid.open_stream(array)
    with pytest.raises(OSError, match="ends .* bytes before"):
        stream.read(131072)
    assert len(stream.readoffset(0, 32768)) == 32768


@pytest.mark.parametrize("error", [IndexError("list index out of range"), RecursionError("too deep"),
                                   mdraid.MdError("member 3 is missing"), struct.error("unpack")])
def test_no_error_but_an_oserror_leaves_a_read(error):
    """What reads a volume takes an OSError for a damaged place; an error of any other kind ended a whole listing."""
    class Stream:
        size = 4096

        @mdraid.whole_read(mdraid.MdDamage, mdraid.MdError)
        def _read(self, offset, length):
            raise error

    with pytest.raises(mdraid.MdDamage, match=str(error)):
        Stream()._read(0, 512)
    assert isinstance(mdraid.MdDamage("x"), OSError)


def test_a_read_that_comes_back_short_is_an_error():
    class Stream:
        size = 1000

        @mdraid.whole_read(mdraid.MdDamage)
        def _read(self, offset, length):
            return bytes(min(length, 100))

    assert Stream()._read(950, 512) == bytes(50)            # past the end there is nothing to give
    with pytest.raises(OSError, match="512 bytes at byte 0 were asked for, and what is there gives 100"):
        Stream()._read(0, 512)


@pytest.mark.parametrize("asked", [mdraid.is_md, mdraid.is_ddf, mdraid.member_info, mdraid.describe_member])
def test_a_share_that_does_not_respond_is_not_read_as_no_member(asked):
    class Gone(io.BytesIO):
        def read(self, *_):
            raise OSError(errno.ESTALE, "Stale file handle")

    with pytest.raises(OSError, match="Stale"):
        asked(Gone(bytes(1 << 20)))


# ---------------------------------------------------------------- DDF

def ddf_members(folder, change=None) -> list[str]:
    """test_mdraid.py's RAID5 in a DDF container, each disk's bytes given to `change` first."""
    paths = []
    for n in range(3):
        with gzip.open(Path(__file__).parent / "fixtures" / "md" / f"ddf-raid5-{n}.img.gz") as f:
            data = bytearray(f.read())
        if change:
            change(n, data)
        paths.append(str(folder / f"ddf-{n}.img"))
        Path(paths[-1]).write_bytes(data)
    return paths


def ddf_configurations(data: bytearray):
    """(place, length, how many disks a record has room for) of each configuration record of a DDF member."""
    from dissect.volume.ddf.ddf import DDFPhysicalDisk

    disk = DDFPhysicalDisk(io.BytesIO(data))
    anchor, at = disk.anchor, disk.primary_header_offset
    each = anchor.Configuration_Record_Length * 512
    for n in range(anchor.Configuration_Records_Section_Length // anchor.Configuration_Record_Length):
        place = at + anchor.Configuration_Records_Section * 512 + n * each
        if data[place:place + 4] == b"\xee" * 4:
            yield place, each, anchor.Max_Primary_Element_Entries


def test_an_array_that_does_not_begin_at_a_ddf_disks_start_is_read_from_its_place(env):
    """The second array of a container begins where the first ends. dissect takes the block it begins at for a byte:
    all of a RAID0 behind a RAID5 was wrong (the VM's md-ddf-two-arrays)."""
    plain = opened(md(ddf_members(env)))
    assert "checksum" not in plain[1]

    def moved(n, data):
        size = 65536 * 512
        data[8192:8192 + size] = data[:size]
        data[:8192] = b"\xaa" * 8192
        for place, each, room in list(ddf_configurations(data)):
            for k in range(3):
                struct.pack_into(">Q", data, place + 512 + 4 * room + 8 * k, 16)
            data[place + 4:place + 8] = b"\xff" * 4
            struct.pack_into(">I", data, place + 4, zlib.crc32(data[place:place + each], 0xFFFFFFFF) ^ 0xFFFFFFFF)
    paths = ddf_members(env, moved)
    assert opened(md(paths)) == plain
    assert opened(md(paths[1:]))[0] == plain[0]


def test_ddf_metadata_that_does_not_match_its_checksum_is_said(env):
    def forged(n, data):
        if n == 1:
            place, *_ = next(ddf_configurations(data))
            data[place + 40] ^= 1                                   # of the timestamp
    assert "disk 2: its DDF metadata does not match its checksum (configuration)" in opened(md(ddf_members(env, forged)))[1]


def test_a_ddf_array_whose_parity_was_never_made_says_so_when_a_disk_is_missing(env):
    vd = SimpleNamespace(level=5, num_disks=3,
                         vdcr=SimpleNamespace(header=SimpleNamespace(Block_Count=8)),
                         vdr=SimpleNamespace(init_state=0, state=0))
    for state, step, wanted in ((0, 0, True), (2, 0, False), (2, 8, True)):
        vd.vdr.init_state, vd.vdr.state, said = state, step, []
        vd.disk_map = {0: (0, SimpleNamespace(fh=None, block_size=512))}
        mdraid._ddf_places(vd, said)
        assert bool(said) == wanted


# ---------------------------------------------------------------- LVM

def extent(n: int) -> int:
    """Where extent `n` of a fixture's physical volume is on its disk."""
    return PV + 2048 * 512 + n * 512 * 512


def edited(folder, case: str, *changes: tuple[str, str], also=lambda image: None) -> str:
    """The case's first disk with its metadata text changed, as LVM would have written it."""
    def change(image):
        text = current(image).decode()
        for old, new in changes:
            assert text.count(old) == 1, (old, text.count(old))
            text = text.replace(old, new)
        rewrite(image, text.encode(), 512)
        also(image)
    return patched(folder, case, change)


def leaf_of(image, meta: int, root: int) -> int:
    """The number of the first leaf of a tree in the pool's metadata that begins at byte `meta` of the image."""
    while True:
        at = meta + root * 4096
        if struct.unpack_from("<I", image, at + 4)[0] & 2:
            return root
        most = struct.unpack_from("<I", image, at + 20)[0]
        root = struct.unpack_from("<Q", image, at + 32 + most * 8)[0]


def mappings(image, device: int = 1) -> int:
    """The first leaf of a thin device's mappings in lvm-small-thin."""
    top = leaf_of(image, extent(32), struct.unpack_from("<Q", image, extent(32) + 320)[0])
    at = extent(32) + top * 4096
    count, most = struct.unpack_from("<II", image, at + 16)
    keys = struct.unpack_from(f"<{count}Q", image, at + 32)
    return leaf_of(image, extent(32), struct.unpack_from(
        "<Q", image, at + 32 + most * 8 + 8 * keys.index(device))[0])


def leaf_changed(value, right: bool):
    """Changes the leaf's first two mappings, (old, old) to value(old, old); its checksum made again or not."""
    def change(image):
        at = extent(32) + mappings(image) * 4096
        block = bytearray(image[at:at + 4096])
        most = struct.unpack_from("<I", block, 20)[0]
        struct.pack_into("<2Q", block, 32 + most * 8, *value(*struct.unpack_from("<2Q", block, 32 + most * 8)))
        image[at:at + 4096] = summed(block, _Blocks.NODE) if right else block
    return change


def of(path: str, name: str) -> str:
    return f"vg:{path}#vg0/{name}"


def pieces(source: str, n: int = 4096) -> tuple[int, list[bytes | None]]:
    """(size, what each `n` bytes of the volume are, None where they cannot be read)."""
    disk = cli.open_any(source)
    out = []
    try:
        for at in range(0, disk.size, n):
            try:
                disk.seek(at)
                out.append(disk.read(n))
            except OSError:
                out.append(None)
        return disk.size, out
    finally:
        disk.close()


def test_a_damaged_block_of_a_pools_metadata_does_not_end_the_listing(env, capsys):
    """LvmError came from a read, and is no OSError: `info` ended with it, and nothing of the disk was listed."""
    path = patched(env, "lvm-small-thin", lambda image: image.__setitem__(
        slice(at := extent(32) + mappings(image) * 4096, at + 4096), bytes(4096)))
    cli.main(["info", path])
    said = capsys.readouterr().out
    assert "[lvm:vg0/t]" in said and "[lvm:vg0/s]" in said and "does not match its checksum" in said
    disk = cli.open_any(of(path, "t"))
    with pytest.raises(LvmDamage, match="metadata block .* does not match its checksum"):
        disk.read(4096)
    disk.close()


def test_two_mappings_changed_in_a_pools_tree_are_not_believed(env):
    """The checksum of the tree's blocks was never looked at. Linux (its checks before activation left out) starts the
    volume and gives errors for what the block maps."""
    path = patched(env, "lvm-small-thin", leaf_changed(lambda a, b: (b, a), right=False))
    with pytest.raises(OSError, match="does not match its checksum"):
        digest(cli.open_any(of(path, "t")))
    path = patched(env, "lvm-small-thin", leaf_changed(lambda a, b: (a, b), right=True))
    assert digest(cli.open_any(of(path, "t"))) == linux("lvm-small-thin")


def test_a_mapping_past_the_pools_data_is_an_error_and_moves_nothing(env):
    """The volume came out shorter, all that followed at a wrong place. Linux gives an error for that block only."""
    case = "lvm-small-thin"
    size, whole = pieces(of(members(env, case)[0], "t"))
    path = patched(env, case, leaf_changed(lambda a, b: (a, 1 << 40), right=True))
    again, got = pieces(of(path, "t"))
    lost = [n for n, piece in enumerate(got) if piece is None]
    assert again == size == linux(case)[0] and len(lost) == 16              # one block of 64 KiB
    assert all(got[n] == whole[n] for n in range(len(whole)) if n not in lost)


def test_a_segment_longer_than_what_it_lies_on_is_an_error_past_its_end(env):
    case = "lvm-small-snapshot"
    path = edited(env, case, ('"pv0", 8\n', '"base", 4\n'))                 # 9 extents from the 5th of 8
    size, got = pieces(of(path, "base"))
    assert None not in got
    image = Path(path).read_bytes()
    pv = Pv(io.BytesIO(image[PV:]))
    pv.group["logical_volumes"].pop("snapshot0")
    (group,), _ = groups_of([pv])
    stream, said = group.open("snap")
    assert any("ends 1310720 bytes too early" in what for what in said)
    assert stream.read(4 << 18) == b"".join(got)[4 << 18:]
    with pytest.raises(OSError, match="cut short"):
        stream.read(4096)


def test_a_damaged_superblock_is_used_with_the_doubt_said(env):
    """There is no copy of it, and the blocks it leads to have checksums of their own."""
    def change(image):
        image[extent(32) + 60] ^= 1                                         # of the space map's root
    path = patched(env, "lvm-small-thin", change)
    got, said = opened(of(path, "t"))
    assert got == linux("lvm-small-thin") and "the superblock of the thin pool's metadata does not match" in said


def test_a_cache_block_that_is_damaged_costs_what_it_may_hold(env):
    """Whether the cache holds a newer copy of a block is then not known: neither copy is given for the volume's. What
    the other blocks of the metadata map is read."""
    said: list = []
    head = bytearray(4096)
    struct.pack_into("<Q", head, 32, 0o6142003)
    struct.pack_into("<Q", head, 192, 1)
    struct.pack_into("<III", head, 232, 64, 8, 1000)
    most = 509
    node = struct.pack("<IIQIIII", 0, 2, 1, 2, 8, 8, 0) + struct.pack("<8Q", 0, 1, *[0] * 6) + struct.pack("<2Q", 2, 3)
    first = struct.pack("<IIIIQ", 0, most, most, 8, 2) + struct.pack("<Q", 1 << 16 | 1)
    second = struct.pack("<IIIIQ", 0, most, 100, 8, 3) + struct.pack("<Q", 0 << 16 | 1)

    def stream(bad):
        blocks = [summed(head, _Blocks.CACHE), summed(node, _Blocks.NODE), summed(first, _Blocks.ARRAY),
                  summed(second, _Blocks.ARRAY)]
        if bad:
            blocks[3] = blocks[3][:4000] + b"!" + blocks[3][4001:]
        return CacheStream(io.BytesIO(b"o" * 98304), io.BytesIO(b"".join(blocks)), io.BytesIO(b"c" * 32768 * 600),
                           98304, said)
    assert stream(False).read() == b"c" * 65536 + b"o" * 32768 and not said
    damaged = stream(True)
    assert damaged.readoffset(32768, 32768) == b"c" * 32768
    for at in (0, 65536):
        with pytest.raises(LvmDamage, match="whether the cache holds newer data for block . is not known"):
            damaged.readoffset(at, 512)


def listed_as(path: str) -> dict:
    disk = cli.open_any(path)
    try:
        return {vol.label: vol for vol in volumes(disk, detect=False)}
    finally:
        disk.close()


@pytest.mark.parametrize("changes, words", [
    ([('chunk_size = 8\norigin = "base"\ncow_store = "snap"', 'chunk_size = 8\norigin = ["base"]\ncow_store = "snap"')],
     "snapshot0, which says what is a snapshot of what, is damaged"),
    ([('chunk_size = 8\norigin = "base"\ncow_store = "snap"', 'chunk_size = 8\norigin = "base"\ncow_store = [1]')],
     "snapshot0, which says what is a snapshot of what, is damaged"),
])
def test_a_damaged_snapshot_record_does_not_hide_the_volumes(env, changes, words):
    """origin = ["base"]: a TypeError, and all the volumes were gone from the listing with no word."""
    path = edited(env, "lvm-small-snapshot", *changes)
    found = listed_as(path)
    assert {"lvm:vg0/base", "lvm:vg0/snap", "lvm:vg0/full"} <= set(found)
    assert words in found["lvm:vg0/base"].description
    assert opened(of(path, "base"))[0] == linux("lvm-small-snapshot")


def test_an_odd_error_costs_only_the_volume_it_comes_from(env, monkeypatch):
    segment = Group._segment

    def odd(self, name, *rest):
        if name == "base":
            raise RecursionError("too deep")
        return segment(self, name, *rest)
    monkeypatch.setattr(Group, "_segment", odd)
    found = listed_as(members(env, "lvm-small-snapshot")[0])
    assert "its metadata is damaged (too deep)" in found["lvm:vg0/base"].description
    assert {"lvm:vg0/snap", "lvm:vg0/full"} <= set(found)


def test_a_pool_that_lies_on_its_own_thin_volume_costs_only_itself(env):
    """_thin began to count the depth anew: RecursionError, and no volume was listed."""
    path = edited(env, "lvm-small-thin", ('pool = "pool_tdata"', 'pool = "t"'))
    found = listed_as(path)
    assert "lies on a volume of its own" in found["lvm:vg0/t"].description
    assert found["lvm:vg0/pool_tdata"].size == 24 * 512 * 512


def test_what_ends_the_listing_of_a_physical_volume_is_said_on_it(env, monkeypatch):
    """note() answers False for what is no damage, and nobody asked: the volumes were missing and nothing said so."""
    def broken(*_):
        raise KeyError("a fault of cdexp's own")
        yield

    path, = members(env, "lvm-small-thin")
    monkeypatch.setattr("cdexp.disk._lvm_volumes", broken)
    said = "LVM physical volume, its volumes not all listed: KeyError: \"a fault of cdexp's own\""
    assert listed_as(path)["0"].description.count(said) == 1
    from cdexp.disk import SubFile, Volume, _whole_disk_lvm

    whole = Volume("whole", 0, 4096, "x", SubFile(io.BytesIO(bytes(4096)), 0, 4096))
    assert _whole_disk_lvm(whole) == [] and "whether it holds LVM volumes is not known: KeyError" in whole.description
    from test_volume_stacks import raw

    system = env / "ext4.img"
    system.write_bytes(raw("ext4-cut"))
    whole, = volumes(cli.open_any(str(system)))     # with a file system on it: said once too
    assert whole.fs_type == "ext" and whole.description.count("whether it holds LVM volumes is not known") == 1


@pytest.mark.parametrize("error", [RemoteError("the disk's source did not answer"), OSError(errno.ESTALE, "Stale")])
def test_a_source_that_fails_at_the_label_is_raised(error):
    from cdexp.disk import SubFile, Volume, _whole_disk_lvm

    class Gone(io.BytesIO):
        def read(self, *_):
            raise error

    with pytest.raises(OSError, match=str(error).split("] ")[-1]):
        _whole_disk_lvm(Volume("whole", 0, 1 << 20, "x", SubFile(Gone(bytes(1 << 20)), 0, 1 << 20)))


def test_a_raid_with_no_superblock_left_says_that_nothing_tells_which_image_is_current(env):
    """The stale image of a RAID1 was read with no word. Linux starts such a RAID anew, from its first image."""
    paths = members(env, "lvm-small-raid1-stale")
    for path in paths:
        change(path, extent(0), bytes(4))
    assert "none of its images has a superblock, so nothing says which of them are current: read as Linux reads it, " \
        "which starts such a RAID anew, from its first image" in opened("vg:" + "+".join(paths) + "#vg0/r")[1]


def test_a_raid_out_of_step_and_short_of_an_image_says_so(env):
    """array_resync_offset was never read. Linux: "cannot start dirty degraded array"."""
    paths = members(env, "lvm-small-raid5")
    for path, n in zip(paths, (4, 0, 0), strict=True):
        assert word(path, extent(n) + 40, "<Q") == (1 << 64) - 1
    assert "not in step" not in opened("vg:" + "+".join(paths[:2]) + "#vg0/r")[1]
    for path, n in zip(paths, (4, 0, 0), strict=True):
        change(path, extent(n) + 40, bytes(8))
    assert "not in step" not in opened("vg:" + "+".join(paths) + "#vg0/r")[1]
    assert "RAID r was not in step when it was last used" in opened("vg:" + "+".join(paths[:2]) + "#vg0/r")[1]


def test_what_a_snapshot_is_recorded_in_is_said_to_be_no_volume(env):
    """snapshot0 stood as "segments of type 'snapshot' are not read" beside the snapshot that is read."""
    found = listed_as(members(env, "lvm-small-snapshot")[0])
    assert "it only says that snap is a snapshot of base, and is no volume itself" in found["lvm:vg0/snapshot0"].description


def test_a_physical_volume_the_chosen_volume_does_not_use_cannot_stop_it(env):
    """Its pe_start damaged, or its image cut short: neither is of any concern to a volume on the other disk."""
    paths = members(env, "lvm-small-raid5")

    def change_text(image):
        text = current(image).decode()
        at = text.index("pv2 {")
        rewrite(image, (text[:at] + text[at:].replace("pe_start = 2048", 'pe_start = "x"', 1)).encode(), 512)
    for path in paths:
        image = bytearray(Path(path).read_bytes())
        change_text(image)
        Path(path).write_bytes(image)
    assert opened("vg:" + "+".join(paths) + "#vg0/plain")[0] == linux("lvm-small-raid5", 0)
    paths = members(env, "lvm-small-raid5")
    with open(paths[2], "r+b") as f:
        f.truncate(3 << 20)
    assert "cut short" not in opened("vg:" + "+".join(paths) + "#vg0/plain")[1]


@pytest.mark.parametrize("at, value", [(16, b"\1\2\3\4"), (8, b"\2"), (100, b"x")])
def test_a_label_linux_does_not_accept_is_read_with_the_doubt_said(env, at, value):
    """Neither its checksum nor the sector it names was looked at."""
    path, = members(env, "lvm-small-thin")
    assert "label" not in opened(of(path, "t"))[1]
    change(path, PV + 512 + at, value)
    got, said = opened(of(path, "t"))
    assert got == linux("lvm-small-thin") and "disk 1: its LVM label does not match its checksum or its place" in said
    assert "its LVM label does not match" in listed_as(path)["lvm:vg0/t"].description


def test_a_forged_table_larger_than_the_disks_is_not_read(env):
    """A "zero" segment makes a write cache of any size of nothing: 2^24 entries took 27 s and 512 MiB."""
    path = edited(env, "lvm-small-writecache",
                  ('start_extent = 0\nextent_count = 8\n\ntype = "striped"\nstripe_count = 1\n\nstripes = [\n"pv0", 8',
                   'start_extent = 0\nextent_count = 8000000\n\ntype = "striped"\nstripe_count = 1\n\nstripes = [\n"pv0", 8'))
    assert "is larger than the disks it lies on" in listed_as(path)["lvm:vg0/slow"].description


def test_a_write_caches_table_is_read_in_pieces():
    class Counted(io.BytesIO):
        size, most = 0, 0

        def read(self, n=-1):
            self.most = max(self.most, n)
            return super().read(n)

    count = 200_000
    table = bytearray(b"\xff" * 16 * count)
    struct.pack_into("<QQ", table, 16 * 150_000, 8, 1)                      # sector 8: block 1 of the volume
    cache = Counted(struct.pack("<IIIIQQ", 0x23489321, 1, 512, 0, count, 9).ljust(64, b"\0") + table)
    cache.size = 64 + count * (16 + 512)
    stream = WriteCacheStream(io.BytesIO(bytes(65536)), cache, 65536)
    assert stream.where == {8: 150_000} and cache.most <= WriteCacheStream.PIECE
    for forged, size in (((1 << 26) + 1, 1 << 60), (count + 1, cache.size)):
        cache.size = size
        cache.seek(16)
        cache.write(struct.pack("<Q", forged))
        with pytest.raises(LvmError, match="the write cache has"):
            WriteCacheStream(io.BytesIO(bytes(65536)), cache, 65536)


def test_a_snapshots_list_is_read_no_further_than_it_goes():
    """The chunks can be 512 MiB, and a whole one was read for a list of one pair."""
    class Counted(io.BytesIO):
        given = 0

        def read(self, n=-1):
            data = super().read(n)
            self.given += len(data)
            return data

    chunk = 16 << 20
    store = Counted(struct.pack("<4I", 0x70416E53, 1, 1, chunk // 512).ljust(chunk, b"\0")
                    + struct.pack("<2Q", 0, 2).ljust(chunk, b"\0") + b"s" * chunk)
    origin = io.BytesIO(b"o" * 4096)
    origin.size = 4096
    assert SnapshotStream(origin, store, 32768).read() == b"s" * 4096 and store.given < 1 << 20


def test_a_tree_of_1500_levels_is_said_to_be_too_deep():
    blocks = _Blocks(io.BytesIO(b"".join(
        summed(struct.pack("<IIQIIII", 0, 1, n, 1, 8, 8, 0) + bytes(64) + struct.pack("<Q", n + 1), _Blocks.NODE)
        for n in range(1500))))
    lost: list = []
    assert list(blocks.items(0, lost)) == [] and lost == ["a metadata tree is too deep"]


def test_a_volume_of_many_segments_is_opened_and_read_with_little_work(monkeypatch):
    """dissect's MappingStream sorted all segments again for each one added and looked through all of them for each
    read: 16,000 took 11 s to open."""
    from cdexp import lvmread

    count = 16000
    parts = [(n * 512, io.BytesIO(struct.pack("<Q", n) * 64)) for n in range(count)]
    looked = 0

    def counted(starts, at):
        nonlocal looked
        looked += 1
        return bisect_right(starts, at)
    monkeypatch.setattr(lvmread, "bisect_right", counted)
    stream = JoinedStream(parts, count * 512)
    data = stream.read()
    assert looked < 5 and data == b"".join(struct.pack("<Q", n) * 64 for n in range(count))
    parts[7] = (7 * 512, io.BytesIO(b"x" * 100))
    with pytest.raises(LvmDamage, match="segment 8 of the volume ends 412 bytes too early"):
        JoinedStream(parts, count * 512).read()


def test_volumes_that_name_each_other_are_opened_a_limited_number_of_times(monkeypatch):
    from cdexp import lvmread

    monkeypatch.setattr(lvmread, "MAX_ALL_OPENS", 50)
    lvs = {f"v{n}": {"segment1": {"start_extent": 0, "extent_count": 1, "type": "zero"}} for n in range(60)}
    group = Group({"name": "g", "id": "i", "extent_size": 8, "seqno": 1, "physical_volumes": {},
                   "logical_volumes": lvs}, [])
    for n in range(50):
        group.open(f"v{n}")
    with pytest.raises(LvmError, match="without end"):
        group.open("v55")


# ---------------------------------------------------------------- Windows' dynamic volumes and storage spaces

@pytest.mark.parametrize("layout", ["spanned", "striped", "raid5"])
def test_a_dynamic_volume_whose_disk_ends_early_gives_an_error_there(layout):
    """The stream ended at the first disk's end, what the next disk holds with it, as if the volume were that short; a
    RAID-5's error was of a kind that ended the listing."""
    from cdexp import ldm

    pieces = [ldm._Piece(io.BytesIO(bytes([n]) * (1000 if n == 1 else 4096)), 0, 4096) for n in (1, 2, 3)]
    read = ldm._concatenated([(n * 4096, piece) for n, piece in enumerate(pieces)]) if layout == "spanned" else \
        ldm._striped(pieces, 512) if layout == "striped" else ldm._raid5(pieces, 512)
    stream = ldm.VolumeStream(8192 if layout == "raid5" else 12288, read)
    with pytest.raises(ldm.LdmDamage, match="ends before"):
        stream.read()
    if layout == "spanned":
        stream.seek(4096)
        assert stream.read(4096) == b"\2" * 4096
    assert issubclass(ldm.LdmDamage, OSError)


def test_a_dynamic_disk_cut_short_still_opens(env):
    """Its last sector, where a VHD footer would be, is asked for first."""
    from cdexp import ldm

    stream = ldm.VolumeStream(4096, ldm._concatenated([(0, ldm._Piece(io.BytesIO(bytes(1000)), 0, 4096))]))
    disk = ldm.LdmDisk(stream, None, "g", "simple", 1, [])
    disk.seek(3584)
    assert disk.read(512) == b""
    disk.seek(1024)
    with pytest.raises(OSError):
        disk.read(512)


def test_a_storage_spaces_member_that_ends_early_is_a_read_error():
    from cdexp import spaces

    vdisk = spaces.VirtualDisk.__new__(spaces.VirtualDisk)
    vdisk.size, vdisk._pos = 4096, 0
    vdisk._locate = lambda at: (SimpleNamespace(fh=io.BytesIO(b"x" * 100)), 0, 4096)
    with pytest.raises(OSError, match="short read from a member disk"):
        vdisk.read(4096)


# ---------------------------------------------------------------- LVM: disks and metadata areas that disagree

LABEL = PV + 512
OTHER = PV + (6 << 20)                          # room for a second metadata area, past what the volumes use


def areas(image: bytearray, *more: tuple[int, int], first=True, tail: bytes = bytes(16)) -> None:
    """The label's list of metadata areas made the first one and `more`, (byte of the physical volume, size) each."""
    at = LABEL + struct.unpack_from("<I", image, LABEL + 20)[0] + 40
    while image[at:at + 8] != bytes(8):         # the data areas, up to their end
        at += 16
    at += 16
    listed = (image[at:at + 16] if first else b"") + b"".join(struct.pack("<QQ", *area) for area in more)
    image[at:at + len(listed) + 32] = listed + bytes(16) + tail
    struct.pack_into("<I", image, LABEL + 16, _crc(bytes(image[LABEL + 20:LABEL + 512])))


def second_area(image: bytearray, text: bytes, at: int = OTHER, size: int = 1 << 16) -> None:
    """`text` in a metadata area of its own there."""
    image[at:at + 512] = bytes(512)
    image[at + 4:at + 20] = b" LVM2 x[5A%r0N*>"
    struct.pack_into("<IQQ", image, at + 20, 1, at - PV, size)
    rewrite(image, text, 512, at)


def number(text: bytes) -> int:
    return int(re.search(rb"seqno = (\d+)", text)[1])


def test_two_metadata_with_one_number_are_not_chosen_between(env):
    """Each disk was used without the other. Linux takes the metadata of the disk it sees first; the volumes were read
    by that of the disk named first, with no word."""
    paths = members(env, "lvm-small-names-of-pvs")

    def apart(image):
        text = current(image).replace(b"str {", b"new {")
        assert text != current(image)
        rewrite(image, text, 512)

    patched_disk(paths[1], apart)
    for order in (paths, paths[::-1]):
        for name in ("vg0/tail", "vg0/str", "vg0/new", "tail"):
            with pytest.raises(SystemExit, match="two different metadata of volume group vg0 have the same number, 4 "
                                                 ".disk 1's and disk 2's.*name only disks that agree"):
                opened(f"vg:{'+'.join(order)}#{name}")
    assert opened(of(paths[0], "pv1"))[0] == linux("lvm-small-names-of-pvs")
    assert "lvm:vg0/new" in listed_as(paths[1])


def test_the_same_metadata_written_at_another_time_is_no_other_metadata(env):
    paths = members(env, "lvm-small-names-of-pvs")
    patched_disk(paths[1], lambda image: rewrite(image, current(image).replace(b"# Generated by", b"# Written by"), 512))
    assert opened(of("+".join(paths), "pv1"))[0] == linux("lvm-small-names-of-pvs")


def test_two_areas_of_one_disk_with_one_number(env):
    def change(image):
        text = current(image)
        second_area(image, text.replace(b"snap {", b"other {"))
        areas(image, (OTHER - PV, 1 << 16))

    path = patched(env, "lvm-small-snapshot", change)
    with pytest.raises(SystemExit, match="two different metadata .* on disk 1; which of them is meant"):
        opened(of(path, "base"))
    vol = listed_as(path)["lvm:vg0/base"]
    assert not vol.size and "two different metadata" in vol.description


def test_two_texts_made_to_have_one_checksum_are_told_apart(env):
    """CRC-32 is no proof of sameness: with its polynomial added anywhere, a text keeps its checksum."""
    delta = bytes(sum((0x104C11DB7 >> 32 - bit & 1) << bit % 8 for bit in range(at * 8, min(at * 8 + 8, 33))) for at in range(5))

    def change(image):
        text = current(image)
        for at in range(text.index(b'creation_host = "') + 17, len(text) - 5):
            other = text[:at] + bytes(a ^ b for a, b in zip(text[at:at + 5], delta, strict=True)) + text[at + 5:]
            if not set(other[at:at + 5]) & set(b'"\\\n') and b'"' not in text[at:at + 5]:
                break
        assert other != text and _crc(other) == _crc(text)
        second_area(image, other)
        areas(image, (OTHER - PV, 1 << 16))

    with pytest.raises(SystemExit, match="two different metadata .* on disk 1; which of them is meant"):
        opened(of(patched(env, "lvm-small-snapshot", change), "base"))


@pytest.mark.parametrize("ahead", [-1, 0, 1])
def test_an_area_left_by_another_group_is_said(env, ahead):
    """Linux, asked in the VM, goes by the number even between the areas of two groups, so what an earlier use left can
    hide the group there is now. That was so here too, with no word."""
    def change(image):
        text = current(image)
        left = text.replace(b"vg0 {", b"old {").replace(b'id = "', b'id = "x', 1)
        left = left.replace(b"seqno = %d" % number(text), b"seqno = %d" % (number(text) + ahead))
        second_area(image, left)
        areas(image, (OTHER - PV, 1 << 16))

    path = patched(env, "lvm-small-snapshot", change)
    if ahead < 1:
        got, said = opened(of(path, "base"))
        assert got == linux("lvm-small-snapshot") and "it holds another volume group, old, at change" in said
    else:
        with pytest.raises(SystemExit, match="no volume group .vg0. in the given PVs .found: old.; disk 1: it holds another volume group, "
                                             "vg0, at change"):
            opened(of(path, "base"))
        vol = listed_as(path)["lvm:old/base"]
        assert "it holds another volume group, vg0" in vol.description


def test_a_physical_volume_that_says_it_is_another_groups_now(env):
    """The disk was away when the other one left the group, and still says that it is its own. Linux reads the volume
    there with no word, whatever the new group has written since."""
    paths = members(env, "lvm-small-names-of-pvs")

    def moved(image):
        text = current(image).replace(b"vg0 {", b"vg1 {").replace(b'id = "', b'id = "x', 1)
        rewrite(image, text, 512)

    patched_disk(paths[1], moved)
    both = "+".join(paths)
    assert "says itself that it belongs to another volume group, vg1" in opened(of(both, "tail"))[1]
    got, said = opened(of(both, "pv1"))
    assert got == linux("lvm-small-names-of-pvs") and "another volume group" not in said


# ---------------------------------------------------------------- LVM: what is read of forged metadata is bounded

def test_segments_are_counted_however_often_their_volume_is_named(env, monkeypatch):
    """A volume of 40 segments named 40 times: 100 KiB of text could ask for millions."""
    many = "\n".join(f"segment{n + 1} {{\nstart_extent = {n}\nextent_count = 1\ntype = \"striped\"\nstripe_count = 1\n"
                     f"stripes = [\"pv0\", 0]\n}}" for n in range(40))
    top = many.replace('"pv0"', '"inner"')
    path = edited(env, "lvm-small-snapshot", (
        "logical_volumes {", f"logical_volumes {{\ninner {{\nstatus = [\"READ\"]\nsegment_count = 40\n{many}\n}}\n"
        f"top {{\nstatus = [\"READ\", \"VISIBLE\"]\nsegment_count = 40\n{top}\n}}\n"))
    assert cli.open_any(of(path, "top")).size == 40 << 18
    monkeypatch.setattr("cdexp.lvmread.MAX_PARTS", 1600)
    with pytest.raises(SystemExit, match="more than 1600 segments to open, for it alone"):
        cli.open_any(of(path, "top"))
    monkeypatch.setattr("cdexp.lvmread.MAX_PARTS", 1 << 16)
    monkeypatch.setattr("cdexp.lvmread.MAX_ALL_PARTS", 1600)
    listed = listed_as(path)
    assert "for the volumes of the group together" in listed["lvm:vg0/top"].description and listed["lvm:vg0/inner"].size


def test_a_metadata_text_is_read_once(env, monkeypatch):
    """The label can list one area many times, and areas can hold the same text (two copies are usual)."""
    parsed = []
    monkeypatch.setattr("cdexp.lvmread._group_of", lambda text, real=lvmread._group_of: parsed.append(1) or real(text))

    def change(image):
        monkeypatch.setattr("cdexp.lvmread.MAX_METADATA", len(current(image)))
        second_area(image, current(image))
        areas(image, *[(4096, 1 << 20)] * 3, (OTHER - PV, 1 << 16), (OTHER - PV, 1 << 16))

    path = patched(env, "lvm-small-snapshot", change)
    with open(path, "rb") as f:
        f.seek(PV)
        pv = Pv(io.BytesIO(f.read()))
    assert len(parsed) == 1 and pv.group["name"] == "vg0" and not pv.problems


def test_the_metadata_texts_of_a_disk_have_a_bound_together(env, monkeypatch):
    """Two copies of the longest one, which is what LVM makes at most."""
    size = []

    def change(image):
        text = current(image)
        size.append(len(text))
        for n in (1, 2):
            second_area(image, text.replace(b"seqno = %d" % number(text), b"seqno = %d" % n), OTHER + n * 65536)
        areas(image, *[(OTHER + n * 65536 - PV, 65536) for n in (1, 2)])

    path = patched(env, "lvm-small-snapshot", change)
    assert "metadata areas" not in listed_as(path)["lvm:vg0/base"].description
    monkeypatch.setattr("cdexp.lvmread.MAX_METADATA", size[0])
    base = listed_as(path)["lvm:vg0/base"]
    assert "is not read: more than 0 MiB of metadata texts" in base.description and base.size


def test_a_block_named_twice_by_a_caches_array_is_read_once():
    """Every one of its entries was followed: thousands could name one block."""
    size = 1 << 16
    head = bytearray(4096)
    struct.pack_into("<Q", head, 32, CacheStream.MAGIC)
    struct.pack_into("<Q", head, 192, 1)
    struct.pack_into("<III", head, 232, 64, 8, 64)
    node = struct.pack("<IIQIIII", 0, 2, 1, 2, 8, 8, 0) + struct.pack("<8Q", 0, 1, *[0] * 6) + struct.pack("<2Q", 2, 2)
    array = summed(struct.pack("<IIIIQ", 0, 8, 1, 8, 2) + struct.pack("<Q", 1 << 16 | 1), _Blocks.ARRAY)
    cache = CacheStream(blank(b"o" * size), blank(summed(head, _Blocks.CACHE) + summed(node, _Blocks.NODE) + array),
                        blank(b"c" * size), size, [])
    assert cache.where == {1: 0} and "block 2 is in the cache's list of blocks twice" in cache.lost[0]


def test_a_snapshots_list_is_no_longer_than_the_volume():
    """Each block is stored once. A list with no end was read to the end of the store, however large that is."""
    asked = []

    class Store(io.RawIOBase):
        pos = 0

        def seek(self, at, whence=0):
            self.pos = at if whence == 0 else 1 << 44
            return self.pos

        def read(self, n):
            asked.append(self.pos)
            assert len(asked) < 100
            return struct.pack("<4I", SnapshotStream.MAGIC, 1, 1, 8) if self.pos == 0 else bytes([1] * n)

    snapshot = SnapshotStream(blank(bytes(1 << 20)), Store(), 8)
    assert snapshot.where and "lists more than the 256 blocks the volume has" in snapshot.lost[0]
    assert len(asked) < 5
    with pytest.raises(OSError, match="was changed since the snapshot is not known"):
        snapshot.read(4096)


# ---------------------------------------------------------------- LVM: what Linux would not use, or not so

def both_edited(folder, case: str, *changes: tuple[str, str]) -> list[str]:
    """`edited` on every disk of the case that has the metadata."""
    def change(image):
        text = current(image).decode()
        for old, new in changes:
            assert text.count(old) == 1, (old, text.count(old))
            text = text.replace(old, new)
        rewrite(image, text.encode(), 512)
    return [patched_disk(path, change) for path in members(folder, case)]


def missing(n: int, folder, case: str) -> tuple[str, str]:
    """The change that marks physical volume n as missing."""
    with open(members(folder, case)[0], "rb") as f:
        text = current(f.read()).decode()
    part = text[text.index(f"pv{n} {{"):].split("}")[0]
    return part, part.replace("flags = []", 'flags = ["MISSING"]')


def test_a_mirrors_copy_that_was_away_is_read_last(env):
    """The disk was away while the group changed, so the metadata calls it missing. The mirror was read from it."""
    case = "lvm-small-names-of-pvs"
    mirror = ('stripe_count = 1\n\nstripes = [\n"pv1", 4\n]', 'mirror_count = 2\n\nmirrors = [\n"pv0", 0,\n"pv1", 4\n]')
    change = ("type = \"striped\"\n" + mirror[0], "type = \"mirror\"\n" + mirror[1])
    got, _ = opened(of("+".join(both_edited(env, case, change)), "tail"))
    assert got == linux(case, 0)                    # pv0's extent 0 is the volume pv1's data
    paths = both_edited(env, case, change, missing(0, env, case))
    got, said = opened(of("+".join(paths), "tail"))
    assert got == linux(case, 2) and "read from copy 2, as the first is not here or was away" in said
    got, said = opened(of("+".join(paths), "pv1"))  # nothing else has this one
    assert got == linux(case, 0) and "pv0 was away when the group was last changed" in said


def test_a_raids_image_that_was_away_is_not_read(env):
    case = "lvm-small-reshape-raid5"
    paths = both_edited(env, case, missing(0, env, case))
    got, said = opened(of("+".join(paths), "r"))
    assert got == linux(case) and "image 0 is on a physical volume that the group's metadata has as missing" in said


@pytest.mark.parametrize("ahead, said", [(-1, True), (0, False), (1, False), (2, True), (None, False)])
def test_a_thin_pool_at_another_transaction_than_the_group_is_said(env, ahead, said):
    """One of the two is older. Linux, asked in the VM, starts the pool when the group is one ahead (it was about to
    tell the pool) or has 0, and else not."""
    case = "lvm-small-thin"
    with open(members(env, case)[0], "rb") as f:
        now = int(re.search(rb"transaction_id = (\d+)", current(f.read()))[1])
    path = edited(env, case, (f"transaction_id = {now}\n", f"transaction_id = {0 if ahead is None else now + ahead}\n"))
    got, words = opened(of(path, "t"))
    assert got == linux(case) and ("one of the two is older" in words) == said


@pytest.mark.parametrize("mode, said", [('mode = "J"\n', True), ('mode = "B"\n', False), ("", True)])
def test_an_integrity_journal_that_is_not_read_is_said(env, mode, said):
    """Asked in the VM: 81 of a volume's blocks were in the journal alone when the plug was pulled."""
    over = (f'logical_volumes {{\nover {{\nstatus = ["VISIBLE"]\nsegment_count = 1\nsegment1 {{\nstart_extent = 0\n'
            f'extent_count = 4\ntype = "integrity"\norigin = "lin"\n{mode}meta_dev = "lin"\n}}\n}}\n')
    path = edited(env, "lvm-small-striped", ("logical_volumes {", over))
    got, words = opened(of(path, "over"))
    assert got == linux("lvm-small-striped", 1) and "checksums are not checked" in words
    assert ("journal is not read: what was written last can be there alone" in words) == said


@pytest.mark.parametrize("header, extension, words", [
    (1, 0, "whose metadata area is marked as not in use; if its volume group is on other disks"),
    (0, 1, "that is marked as in use and holds no metadata; if its volume group is on other disks"),
    (0, 0, "that belongs to no volume group")])
def test_a_disk_whose_metadata_are_elsewhere_is_not_said_to_belong_to_no_group(env, header, extension, words):
    """`pvchange --metadataignore`: the area still has an old text, and the group's is on its other disks."""
    def change(image):
        if not header:
            struct.pack_into("<QQ", image, PV + 4096 + 40, 0, 0)
        struct.pack_into("<I", image, PV + 4096 + 60, header)
        struct.pack_into("<I", image, PV + 4096, _crc(bytes(image[PV + 4100:PV + 4096 + 512])))
        areas(image, tail=struct.pack("<II", 2, extension) + bytes(8))

    path = patched(env, "lvm-small-snapshot", change)
    (_, volume), = ((label, vol) for label, vol in listed_as(path).items() if label.startswith("lvm:"))
    assert words in volume.description
    with pytest.raises(SystemExit, match=words.split(";")[0]):
        opened(of(path, "base"))


def test_a_metadata_header_of_another_version_is_not_read(env):
    def change(image):
        struct.pack_into("<I", image, PV + 4096 + 20, 2)
        struct.pack_into("<I", image, PV + 4096, _crc(bytes(image[PV + 4100:PV + 4096 + 512])))

    with pytest.raises(SystemExit, match="header is of version 2, which Linux does not read"):
        opened(of(patched(env, "lvm-small-snapshot", change), "base"))


@pytest.mark.parametrize("change, words", [
    (('extent_count = 9', 'extent_count = 10'), "snap and full have the same extents of physical volume pv0"),
    (('snap {', 'snap {\nsegment9 {\nstart_extent = 9\nextent_count = 0\n}'), "says that snap has 1 segments, and has 2"),
])
def test_metadata_that_linux_refuses_whole_is_said(env, change, words):
    path = edited(env, "lvm-small-snapshot", change)
    got, said = opened(of(path, "base"))
    assert got == linux("lvm-small-snapshot") and words in said and "Linux does not use such metadata" in said
    assert "Linux does not use" not in opened(of(members(env, "lvm-small-snapshot")[0], "base"))[1]


# ---------------------------------------------------------------- LVM: sound, and refused before

def test_the_origin_of_a_merge_that_linux_marked_invalid(env):
    """The kernel, asked in the VM, says "Snapshot is invalid: can't merge" and gives the volume without it."""
    path = edited(env, "lvm-small-snapshot", ('cow_store = "full"', 'merging_store = "full"'))
    got, said = opened(of(path, "base"))
    assert got == linux("lvm-small-snapshot") and "marked full as invalid since: read without it" in said


@pytest.mark.parametrize("case", ["lvm-small-cache-unused", "lvm-small-writecache-unused"])
def test_a_cache_that_was_never_used_is_empty(env, case):
    """Attached while the volume was not active: its first block is zeros, and the kernel makes a new one then."""
    path, = members(env, case)
    got, said = opened(of(path, "slow"))
    assert got == linux(case) and "it was never used, and is read as empty" in said


def test_a_volume_with_a_lost_part_is_read_around_it(env):
    """An 'error' segment (vgreduce --removemissing leaves them): Linux gives errors there, and the rest."""
    whole = pieces(of("+".join(members(env, "lvm-small-striped")), "str"), 1 << 18)
    old = 'extent_count = 4\n\ntype = "striped"\nstripe_count = 2\nstripe_size = 32\n\nstripes = [\n"pv0", 8,\n"pv1", 4\n]'
    paths = both_edited(env, "lvm-small-striped", (old, 'extent_count = 4\n\ntype = "error"'))
    size, got = pieces(of("+".join(paths), "str"), 1 << 18)
    assert size == whole[0] and got == whole[1][:8] + [None] * 4
    assert "str: 1048576 bytes from byte 2097152 on are said to be lost" in opened_words(of("+".join(paths), "str"))


def opened_words(source: str) -> str:
    disk = cli.open_any(source)
    try:
        return disk.describe()
    finally:
        disk.close()


def blank(data: bytes):
    fh = io.BytesIO(data)
    fh.size = len(data)
    return fh
