"""Volumes whose metadata is damaged, forged or at odds with itself: checksums, short reads, members that disagree.
What Linux 6.8 does with each was asked in a VM (tests/linuxvm/voldamage.py). The images are test_volume_layers.py's,
changed here."""

import errno
import io
import struct
from types import SimpleNamespace

import pytest

from cdexp import cli, mdraid
from test_volume_layers import digest, env, linux, members, opened, write_superblock  # noqa: F401

V1 = 4096                                       # where metadata 1.2 lies


def change(path, at: int, value: bytes) -> None:
    with open(path, "r+b") as f:
        f.seek(at)
        f.write(value)


def word(path, at: int, form: str = "<I") -> int:
    with open(path, "rb") as f:
        f.seek(at)
        return struct.unpack(form, f.read(struct.calcsize(form)))[0]


def md(paths) -> str:
    return "md:" + "+".join(paths)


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
