"""zstdframe.decompress: one Zstandard frame, no further than a limit, for qcow2, F2FS and EROFS. A frame cut short
(or data that is not one) is an error, never fewer bytes passed off as the whole: the zstandard package's reader gives
a cut frame's first bytes without a word, and Python 3.14's decoder gives nothing for junk."""

import pytest

from cdexp import zstdframe

try:
    from compression.zstd import compress           # Python 3.14
except ImportError:
    compress = pytest.importorskip("zstandard").ZstdCompressor().compress
FRAME = compress(b"abcdefgh" * 50000)


def test_a_frame_whole_padded_and_limited():
    assert zstdframe.decompress(FRAME, 1 << 20) == b"abcdefgh" * 50000
    assert zstdframe.decompress(FRAME + bytes(300), 1 << 20) == b"abcdefgh" * 50000     # qcow2 pads to the sector
    assert zstdframe.decompress(FRAME, 1000) == b"abcdefgh" * 125


def test_a_frame_that_makes_far_more_is_read_only_to_the_limit():
    bomb = compress(bytes(64 << 20))
    assert zstdframe.decompress(bomb, 65536) == bytes(65536)


@pytest.mark.parametrize("data", [FRAME[:len(FRAME) // 2], b"\x28\xb5\x2f\xfdjunk", b""])
def test_a_cut_frame_or_junk_is_an_error(data):
    with pytest.raises(ValueError, match="before its end|Unknown frame|error"):
        zstdframe.decompress(data, 1 << 20)


def test_no_decoder_is_said(monkeypatch):
    import builtins

    real = builtins.__import__

    def without(name, *args, **kwargs):
        if name in ("zstandard", "compression"):
            raise ImportError(name)
        return real(name, *args, **kwargs)
    monkeypatch.setattr(builtins, "__import__", without)
    with pytest.raises(zstdframe.ZstdUnavailable, match="Python 3.14, or the zstandard package"):
        zstdframe.decompress(FRAME, 10)


def test_frames_one_after_another_and_what_is_said_of_damage():
    two = compress(b"one " * 1000) + compress(b"two")
    assert zstdframe.frames(two, 1 << 20) == (b"one " * 1000 + b"two", None) and zstdframe.frames(two, 10) == ((b"one " * 3)[:10], None)
    assert zstdframe.frames(two[:-2], 1 << 20)[1] == "its compressed data ends early"
    out, why = zstdframe.frames(two + b"plain", 1 << 20)
    assert out == b"one " * 1000 + b"two" and "4003 bytes of the message came out before that was found, and the last of them can be wrong" in why
