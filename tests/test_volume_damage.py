"""Volumes whose metadata is damaged, forged or at odds with itself: checksums, short reads, members that disagree.
What Linux 6.8 does with each was asked in a VM (tests/linuxvm/voldamage.py). The images are test_volume_layers.py's,
changed here."""

import errno
import gzip
import io
import struct
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from cdexp import cli, mdraid
from cdexp.disk import volumes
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
    assert ("reads a member that failed" in said) == (ahead < 2)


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
