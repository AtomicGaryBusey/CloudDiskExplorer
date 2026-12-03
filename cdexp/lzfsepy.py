"""LZFSE in Python, for where Apple's library (the `lzfse` package) is not installed: it has no wheel for Windows
on Arm. The tables and bit reading are dissect.util's (dissect.util.compression.lzfse, AGPL-3.0, after Apple's
lzfse); the stream loop here differs in one thing that matters.

dissect.util 3.24 decodes each compressed block into a buffer of its own, so a match whose distance reaches back
into an earlier block of the same stream is refused ("Invalid match distance"). Apple's decoder matches against
everything the stream has produced so far (lzfse_decode_base.c: one destination buffer for the whole stream), and
its encoder uses that: one chunk in six of an LZFSE-compressed DMG made by hdiutil has such a match
(tests/fixtures/dmg-apfs-lzfse.dmg, found 2026-12-03). Here one output buffer runs through the stream.

The data is evidence, so every block is held to the size its header declares and to its caller's limit before
and while it is decoded (a commit security review, 2026-12-03: the first version checked only between blocks).

Not covered: an LZVN block inside an LZFSE stream ("bvxn") is still decoded on its own, by dissect.util's lzvn.
About 200 times slower than the library (56 ms for 800 KB against 0.3 ms): a fallback, not a replacement.
"""

import io

from dissect.util.compression import lzfse as _d
from dissect.util.compression import lzvn


DEFAULT_LIMIT = 64 << 20        # the most a stream may decode to when its caller names no size (a bound on a bomb)


def _lmd(header, literals, l_decoder, m_decoder, d_decoder, in_stream, dst: bytearray, end: int) -> None:
    """One compressed block's literals and matches, appended to `dst`: the stream's whole output so far, which a
    match may reach back into (dissect.util's _decode_lmd, with that change). The block may grow `dst` to `end`
    and no further: what its header declares, within the caller's limit. Checked before each append, so a block
    of crafted matches cannot outgrow it (each match may copy up to 64 KiB)."""
    l_state, m_state, d_state = header.l_state, header.m_state, header.d_state
    lit = io.BytesIO(bytes(literals))
    distance = None
    for _ in range(header.n_matches):
        l_state, run = _d._value_decode(l_state, l_decoder, in_stream)
        if lit.tell() + run >= _d.LZFSE_LITERALS_PER_BLOCK + 64:
            raise ValueError("Literal overflow")
        m_state, match = _d._value_decode(m_state, m_decoder, in_stream)
        d_state, new = _d._value_decode(d_state, d_decoder, in_stream)
        distance = new if new != 0 else distance
        if distance is None or distance <= 0 or len(dst) + run < distance:
            raise ValueError("Invalid match distance")
        if len(dst) + run + match > end:
            raise ValueError("a block decodes to more than it declares, or than the caller allows")
        dst += lit.read(run)
        while match > 0:
            piece = min(match, distance)
            dst += dst[-distance:(-distance + piece) or None]
            match -= piece


LZVN_BLOCK_MAX = 64 << 10       # Apple's encoder writes an LZVN block only for inputs under 4096 bytes


def _lzvn(payload: bytes, raw: int) -> bytes:
    """An LZVN block inside an LZFSE stream, by dissect.util's decoder, which takes no bound: so the block is held to
    what Apple's encoder writes first. One opcode yields at most 271 bytes of match for a byte or two of input, so a
    payload decodes to at most 272 times its length: with these two checks, about 20 MB at the very most."""
    if raw > LZVN_BLOCK_MAX or len(payload) > raw + raw // 8 + 64:
        raise ValueError("an LZVN block larger than LZFSE writes")
    return lzvn.decompress(payload)


def decompress(src, limit: int | None = None) -> bytes:
    """The data of an LZFSE stream (bytes or a file object), to its end-of-stream block or the end of the input.
    `limit`: the most it may decode to (the size its caller expects), DEFAULT_LIMIT when not given; ValueError past
    it. Every block is held to the size its header declares and to what is left of the limit, before it is decoded
    (the data is evidence: a stream of a few hundred bytes must not be able to fill memory)."""
    if not hasattr(src, "read"):
        src = io.BytesIO(src)
    if limit is None:
        limit = DEFAULT_LIMIT
    dst = bytearray()
    while True:
        magic = src.read(4)
        if magic == _d.LZFSE_ENDOFSTREAM_BLOCK_MAGIC or not magic:
            break
        if magic == _d.LZFSE_UNCOMPRESSED_BLOCK_MAGIC:
            (count,) = _d._I.unpack(src.read(4))
            if count > limit - len(dst):
                raise ValueError("more data than the caller allows")
            dst += src.read(count)
        elif magic in (_d.LZFSE_COMPRESSEDV1_BLOCK_MAGIC, _d.LZFSE_COMPRESSEDV2_BLOCK_MAGIC):
            parse = _d.LZFSECompressedBlockHeader.parse_v1 if magic == _d.LZFSE_COMPRESSEDV1_BLOCK_MAGIC else \
                _d.LZFSECompressedBlockHeader.parse_v2
            header = parse(src)
            if header.n_raw_bytes > limit - len(dst):
                raise ValueError("more data than the caller allows")
            if not 0 <= header.n_matches <= _d.LZFSE_MATCHES_PER_BLOCK or \
                    not 0 <= header.n_literals <= _d.LZFSE_LITERALS_PER_BLOCK:
                raise ValueError("a block declares more matches or literals than LZFSE allows")
            literal_decoder = _d._init_decoder_table(_d.LZFSE_ENCODE_LITERAL_STATES, header.literal_freq)
            l_decoder = _d._init_value_decoder_table(_d.LZFSE_ENCODE_L_STATES, header.l_freq, _d._l_extra_bits,
                                                     _d._l_base_value)
            m_decoder = _d._init_value_decoder_table(_d.LZFSE_ENCODE_M_STATES, header.m_freq, _d._m_extra_bits,
                                                     _d._m_base_value)
            d_decoder = _d._init_value_decoder_table(_d.LZFSE_ENCODE_D_STATES, header.d_freq, _d._d_extra_bits,
                                                     _d._d_base_value)
            in_stream = _d._BitStream(src.read(header.n_literal_payload_bytes), header.literal_bits)
            literals = []
            states = list(header.literal_state)
            for _ in range(0, header.n_literals, 4):
                for i in range(4):
                    states[i], value = _d._decode(states[i], literal_decoder, in_stream)
                    literals.append(value)
            in_stream = _d._BitStream(src.read(header.n_lmd_payload_bytes), header.lmd_bits)
            start = len(dst)
            _lmd(header, literals, l_decoder, m_decoder, d_decoder, in_stream, dst, start + header.n_raw_bytes)
            if len(dst) - start != header.n_raw_bytes:
                raise ValueError("a block does not decode to the size it declares")
        elif magic == _d.LZFSE_COMPRESSEDLZVN_BLOCK_MAGIC:
            (raw,) = _d._I.unpack(src.read(4))
            (payload,) = _d._I.unpack(src.read(4))
            if raw > limit - len(dst):
                raise ValueError("more data than the caller allows")
            block = _lzvn(src.read(payload), raw)
            if len(block) != raw:
                raise ValueError("an LZVN block does not decode to the size it declares")
            dst += block
        else:
            raise ValueError(f"Invalid LZFSE block magic: {magic!r}")
    return bytes(dst)
