"""dissect.util's LZBITMAP decoder, as cdexp/lzbitmapfix.py corrects it, against streams macOS's libcompression wrote."""

import ctypes
import hashlib
import random
import sys

import pytest

from cdexp import lzbitmapfix

# Streams Apple's encoder wrote (libcompression, COMPRESSION_LZBITMAP): 145 zero bytes, which dissect.util decodes to
# 185 (a repeated token output past the chunk's end), and 256 bytes of text whose last token stands alone, where it
# raises StopIteration
APPLE = [
    ("5a424d092b0000910000170000170000170000000000000000000034ff0400fc030000000000000000000000000000060000000000", 145,
     "c38f1294a259a7e943728e76d1a9d2e0992d22f4cebf6de1fb42204e7126d19a"),
    ("5a424d09e20000000100af0000b90000c100007d226b223a6c61796572000000006573706573736f736861706520206c61796572736f736f"
     "000000006d6f64656c727b7b7b7d736f7b20312e307b7368617065312e3073686170312e306d6f64656c226b223a000000007b0000000"
     "07d00000000000000007d226b3a7d312e30312e30206d6f64656c007b7b312e306c61796572312e30312e306c61796572312e30000000"
     "00000000000000000000000000000f1c08302c2721361819e0fbef07847ff8f0557c406498eb433a5d50555000055005000cf4cf701f0d"
     "f6504307f5e30f400000060000000000", 256, "5e2407dedd0f7ee40e3302fe3c098b681471dfb3d9e0f0c6f29ffdad0dddf425"),
]


@pytest.mark.parametrize("stream,size,digest", APPLE)
def test_apples_streams_decode(stream, size, digest):
    out = lzbitmapfix.decompress(bytes.fromhex(stream))
    assert len(out) == size and hashlib.sha256(out).hexdigest() == digest


def test_the_patch_replaces_dissects_decoder():
    from dissect.util.compression import lzbitmap

    lzbitmapfix.patch()
    assert lzbitmap.decompress is lzbitmapfix.decompress


@pytest.mark.skipif(sys.platform != "darwin", reason="Apple's libcompression is macOS's")
def test_against_apples_library():
    """Streams Apple's encoder writes now, decoded by this decoder and by Apple's."""
    lib = ctypes.CDLL("/usr/lib/libcompression.dylib")
    for name in ("compression_encode_buffer", "compression_decode_buffer"):
        getattr(lib, name).restype = ctypes.c_size_t
        getattr(lib, name).argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
                                       ctypes.c_void_p, ctypes.c_int]
    rng = random.Random(14)
    words = [b"model", b"espresso", b"\x00\x00\x00\x00", b"layer", b"{", b"}", b"1.0", b" "]
    compared = 0
    for n in range(300):
        size = rng.choice([1, 8, 9, 145, 1000, 4028, 65536, 70000])
        data = [rng.randbytes(size), bytes(size), b"".join(rng.choice(words) for _ in range(size))[:size]][n % 3]
        out = ctypes.create_string_buffer(size * 2 + 4096)
        encoded = lib.compression_encode_buffer(out, len(out), data, len(data), None, 0x702)
        stream = out.raw[:encoded]   # read after the call: `out.raw[:call()]` would copy the buffer first
        if not stream:   # the encoder declines some tiny, incompressible inputs
            continue
        back = ctypes.create_string_buffer(size + 16)
        decoded = lib.compression_decode_buffer(back, len(back), stream, len(stream), None, 0x702)
        assert back.raw[:decoded] == data, (n, size, len(stream), decoded, stream.hex())
        assert lzbitmapfix.decompress(stream) == data, (n, size)
        compared += 1
    assert compared > 250


def test_damaged_chunks_are_errors_not_loops_or_part_of_the_data():
    """The commit security review: a compressed chunk declaring 0 bytes was read again forever."""
    header = b"ZBM\x09"
    for chunk in (b"\x00\x00\x00" + b"\x10\x00\x00" + bytes(9),                 # compressed size 0
                  b"\x1f\x00\x00" + b"\x10\x00\x00" + bytes(9)):                # 31: under header + token map
        with pytest.raises(ValueError, match="Invalid LZBITMAP chunk size"):
            lzbitmapfix.decompress(header + chunk)
    stream = bytes.fromhex(APPLE[1][0])
    with pytest.raises(ValueError):
        lzbitmapfix.decompress(stream[:100])                                       # cut short
    # An Apple stream with its first match distance set to 0: dissect.util read the output's first byte for it
    zero = ("5a424d098000009100004f00005c000064000064636164616164626163626364626363646262626462626462626364626364"
            "62616464636263626364636464636263626261646363636164616463626363646100101f252d1d1a45112f5a2e75ffb90603"
            "33707801008a9e4c5d711b6000301f0000b7186270add5155739891452440000060000000000")
    with pytest.raises(ValueError, match="Invalid match distance"):
        lzbitmapfix.decompress(bytes.fromhex(zero))
    # The same distance set to 3 and to 7: into the 8-byte group being written
    for distance in (3, 7):
        small = zero.replace("6100101f", f"610{distance}101f")
        assert small != zero
        with pytest.raises(ValueError, match="Invalid match distance"):
            lzbitmapfix.decompress(bytes.fromhex(small))


@pytest.mark.parametrize("cut", ["after a chunk", "inside a stored chunk"])
def test_a_stream_cut_short_is_an_error_not_its_end(cut):
    """The engineering review's D-516 (2026-12-15): a stream cut after a chunk read its missing header as 0, 0 (the
    end-of-stream marker) and ended there with what it had; a stored chunk's short read was kept as it came. Both are
    a ValueError."""
    stored = b"stored bytes"
    chunk = (len(stored) + 6).to_bytes(3, "little") + len(stored).to_bytes(3, "little") + stored
    data = b"ZBM\x09" + chunk if cut == "after a chunk" else b"ZBM\x09" + chunk[:-4]
    # each says where: a short stored chunk is named as one (after it, the stream would also lack its end)
    with pytest.raises(ValueError, match="no end-of-stream" if cut == "after a chunk" else "stored chunk"):
        lzbitmapfix.decompress(data)
    end = b"\x06\x00\x00\x00\x00\x00"
    assert lzbitmapfix.decompress(b"ZBM\x09" + chunk + end) == stored          # whole, it decodes
