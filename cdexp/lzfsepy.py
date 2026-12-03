"""LZFSE in Python, for where Apple's library (the `lzfse` package) is not installed: it has no wheel for Windows
on Arm. The tables and bit reading are dissect.util's (dissect.util.compression.lzfse, AGPL-3.0, after Apple's
lzfse); the stream loop here differs in one thing that matters.

dissect.util 3.24 decodes each compressed block into a buffer of its own, so a match whose distance reaches back
into an earlier block of the same stream is refused ("Invalid match distance"). Apple's decoder matches against
everything the stream has produced so far (lzfse_decode_base.c: one destination buffer for the whole stream), and
its encoder uses that: one chunk in six of an LZFSE-compressed DMG made by hdiutil has such a match
(tests/fixtures/dmg-apfs-lzfse.dmg, found 2026-12-03). Here one output buffer runs through the stream.

Not covered: an LZVN block inside an LZFSE stream ("bvxn") is still decoded on its own, by dissect.util's lzvn.
About 200 times slower than the library (56 ms for 800 KB against 0.3 ms): a fallback, not a replacement.
"""

import io

from dissect.util.compression import lzfse as _d
from dissect.util.compression import lzvn


def _lmd(header, literals, l_decoder, m_decoder, d_decoder, in_stream, dst: bytearray) -> None:
    """One compressed block's literals and matches, appended to `dst`: the stream's whole output so far, which a
    match may reach back into (dissect.util's _decode_lmd, with that one change)."""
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
        if distance is None or len(dst) + run < distance:
            raise ValueError("Invalid match distance")
        dst += lit.read(run)
        while match > 0:
            piece = min(match, distance)
            dst += dst[-distance:(-distance + piece) or None]
            match -= piece


def decompress(src, limit: int | None = None) -> bytes:
    """The data of an LZFSE stream (bytes or a file object), to its end-of-stream block or the end of the input.
    `limit`: stop with ValueError once the output passes it (a caller that knows the size it expects)."""
    if not hasattr(src, "read"):
        src = io.BytesIO(src)
    dst = bytearray()
    while True:
        magic = src.read(4)
        if magic == _d.LZFSE_ENDOFSTREAM_BLOCK_MAGIC or not magic:
            break
        if magic == _d.LZFSE_UNCOMPRESSED_BLOCK_MAGIC:
            (count,) = _d._I.unpack(src.read(4))
            dst += src.read(count)
        elif magic in (_d.LZFSE_COMPRESSEDV1_BLOCK_MAGIC, _d.LZFSE_COMPRESSEDV2_BLOCK_MAGIC):
            parse = _d.LZFSECompressedBlockHeader.parse_v1 if magic == _d.LZFSE_COMPRESSEDV1_BLOCK_MAGIC else \
                _d.LZFSECompressedBlockHeader.parse_v2
            header = parse(src)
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
            _lmd(header, literals, l_decoder, m_decoder, d_decoder, in_stream, dst)
        elif magic == _d.LZFSE_COMPRESSEDLZVN_BLOCK_MAGIC:
            _d._I.unpack(src.read(4))
            (payload,) = _d._I.unpack(src.read(4))
            dst += lzvn.decompress(src.read(payload))
        else:
            raise ValueError(f"Invalid LZFSE block magic: {magic!r}")
        if limit is not None and len(dst) > limit:
            raise ValueError("more data than the caller allows")
    return bytes(dst)
