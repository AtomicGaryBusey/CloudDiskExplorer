"""Security review, RAR: crafted streams that once made the decoders hang, or grow memory far past the input."""

import io
import os
import struct
import threading
import zlib

import pytest
from workcount import Bytes

from cdexp.archive import ArchiveError, Member, crypto, rar, rardec
from cdexp.archive.rar import RarFS, _vint_bytes as V
from cdexp.archive.rardec import Rar4, Rar5, RarDataError


class Bits:
    """An MSB-first bit writer."""

    def __init__(self):
        self.bits = bytearray()

    def put(self, value: int, n: int):
        self.bits += bytes((value >> k) & 1 for k in range(n - 1, -1, -1))

    def code(self, text: str):
        self.bits += bytes(int(c) for c in text)

    def bytes(self) -> bytes:
        b = bytes(self.bits) + bytes(-len(self.bits) % 8)
        return int("".join(map(str, b)), 2).to_bytes(len(b) // 8, "big") if b else b""


MAX_FILTERS = getattr(rardec, "MAX_FILTERS", 8192)
MAX_EMPTY_BLOCKS = getattr(rardec, "MAX_EMPTY_BLOCKS", 1024)
DECRYPT_CHUNK = getattr(rar, "DECRYPT_CHUNK", 1 << 20)


def reader(data: bytes):
    f = io.BytesIO(data)
    return f.read


def finishes(fn, seconds: float):
    """Run fn in a thread; True when it returns (or raises) within `seconds`."""
    done = threading.Event()

    def run():
        try:
            fn()
        except Exception:
            pass
        done.set()

    threading.Thread(target=run, daemon=True).start()
    return done.wait(seconds)


# -- RAR 3/4 streams ---------------------------------------------------------------------------------------------

def rar4_tables(bw: Bits, codes: dict[int, int]):
    """LZ tables: precode lengths {2: 2 bits, 18: 2, 19: 2}; `codes` gives main-table symbols 2-bit codes."""
    bw.put(0, 1)   # not PPMd
    bw.put(0, 1)   # lengths start from zero
    pre = [0] * 20
    pre[2] = pre[18] = pre[19] = 2   # canonical: 2 '00', 18 '01', 19 '10'
    for n in pre:
        bw.put(n, 4)
    total = 299 + 60 + 17 + 28
    seq = [codes.get(i, 0) for i in range(total)]
    i = 0
    while i < total:
        if seq[i]:
            bw.code("00")
            i += 1
            continue
        run = 0
        while i + run < total and seq[i + run] == 0:
            run += 1
        if run >= 11:
            n = min(run, 138)
            bw.code("10")
            bw.put(n - 11, 7)
        else:
            n = min(run, 10)
            assert n >= 3
            bw.code("01")
            bw.put(n - 3, 3)
        i += n


def mem_number(bw: Bits, v: int):
    if v < 16:
        bw.put(0, 2), bw.put(v, 4)
    elif v < 256:
        bw.put(1, 2), bw.put(v, 8)
    elif v < 65536:
        bw.put(2, 2), bw.put(v, 16)
    else:
        bw.put(3, 2), bw.put(v, 32)


def filter_record(bw: Bits, code: bytes, flags: int):
    """Symbol 257 ('10' with the tables below) and a filter definition of `code`."""
    bw.code("10")
    if len(code) <= 6:
        bw.put(flags | (len(code) - 1), 8)
    else:
        bw.put(flags | 6, 8)
        bw.put(len(code) - 7, 8)
    for b in code:
        bw.put(b, 8)


def rar4_filters(count: int, ahead: int) -> bytes:
    """One literal, after a new filter program and `count` more filters that reuse it, each starting `ahead`
    bytes on (a 1-byte member: past its end when ahead >= 1)."""
    bw = Bits()
    rar4_tables(bw, {65: 2, 256: 2, 257: 2})   # 65 'A' = '00', 256 = '01', 257 = '10'
    program = bytes([0x01, 0x01])               # a program byte and its XOR check (never run)
    m = Bits()
    mem_number(m, 0)            # filter number 0: a new program
    mem_number(m, ahead)        # start
    mem_number(m, 4)            # length
    mem_number(m, len(program))
    for b in program:
        m.put(b, 8)
    filter_record(bw, m.bytes(), 0x80 | 0x20)
    m = Bits()
    mem_number(m, ahead)
    reuse = m.bytes()
    for _ in range(count):
        filter_record(bw, reuse, 0)
    bw.code("00")               # 'A'
    bw.code("01"), bw.put(0, 1), bw.put(0, 1)   # end of file
    return bw.bytes()


@pytest.mark.parametrize("fp", [rardec.STD_DELTA, rardec.STD_AUDIO])
def test_rar4_delta_audio_channel_count_from_the_stream(fp):
    """rar-01: regs[0] is a 32-bit number from the stream; 2^32 channels over a 4-byte block once looped for
    minutes. Channels past the block's length hold no bytes, so the result is that of `length` channels."""
    data = bytes([1, 2, 3, 4])
    want = rardec._run_filter4({"fingerprint": fp, "regs": [4] + [0] * 7}, data, 0)
    got = []
    assert finishes(lambda: got.append(rardec._run_filter4({"fingerprint": fp, "regs": [0xFFFFFFFF] + [0] * 7},
                                                           data, 0)), 10)
    assert got == [want]


def test_rar4_filters_past_the_end_are_not_kept():
    """rar-03: filters that start past the member's end never run; a million of them once took 350 MiB."""
    r = Rar4()
    assert b"".join(r.member(reader(rar4_filters(20000, 0xFFFF)), 1, 0x10000, False)) == b"A"
    assert r.filters == []


def test_rar4_pending_filters_are_limited():
    """rar-03: at most MAX_FILTERS filters wait for their data."""
    with pytest.raises(RarDataError, match="filters wait"):
        b"".join(Rar4().member(reader(rar4_filters(MAX_FILTERS + 10, 0)), 1, 0x10000, False))


def test_rar4_ppmd_model_restarts_reuse_the_arena(monkeypatch):
    """rar-06: an 8-byte block (new 256 MiB PPMd model, then 'new tables') once allocated and zero-filled a new
    arena each time, producing nothing; now the arena is kept and empty blocks are limited."""
    made = []
    init = rardec.Ppmd7.__init__

    def counting(self, *args):
        made.append(args[0])
        init(self, *args)

    monkeypatch.setattr(rardec.Ppmd7, "__init__", counting)
    data = bytes.fromhex("E1FF000000000000") * (MAX_EMPTY_BLOCKS + 50)
    with pytest.raises(RarDataError, match="table blocks"):
        b"".join(Rar4().member(reader(data), 10, 1 << 22, False))
    assert len(made) == 1


def test_rar4_ppmd_arena_size_changes_are_limited():
    """rar-06: alternating model sizes cannot force a new arena per block."""
    data = (bytes.fromhex("E1FF000000000000") + bytes.fromhex("E1FE000000000000")) * 20
    with pytest.raises(RarDataError, match="memory size changes"):
        b"".join(Rar4().member(reader(data), 10, 1 << 22, False))


# -- RAR 5 streams -----------------------------------------------------------------------------------------------

def rar5_block(bw: Bits) -> bytes:
    nbits = len(bw.bits)
    body = bw.bytes()
    size = len(body)
    flags = 0x80 | 0x40 | (2 << 3) | ((nbits - 1) % 8)
    check = (0x5A ^ flags ^ size ^ (size >> 8) ^ (size >> 16)) & 0xFF
    return bytes([flags, check]) + size.to_bytes(3, "little") + body


def rar5_tables(bw: Bits, lengths: dict[int, int], pre: dict[int, str]):
    """`pre`: bit-length-code symbol -> its code (the lengths used; 19 for runs of 11+ zeros, 18 for 3-10, 0 for
    shorter runs)."""
    bc = [0] * 20
    for sym, code in pre.items():
        bc[sym] = len(code)
    for n in bc:
        bw.put(n, 4)
    total = 306 + 64 + 16 + 44
    seq = [lengths.get(i, 0) for i in range(total)]
    i = 0
    while i < total:
        if seq[i]:
            bw.code(pre[seq[i]])
            i += 1
            continue
        run = 0
        while i + run < total and seq[i + run] == 0:
            run += 1
        if run >= 11:
            n = min(run, 138)
            bw.code(pre[19])
            bw.put(n - 11, 7)
        elif run >= 3:
            n = run
            bw.code(pre[18])
            bw.put(n - 3, 3)
        else:
            n = 1
            bw.code(pre[0])
        i += n


def rar5_repeats(repeats: int) -> tuple[bytes, int]:
    """A literal, a 4097-byte match, then `repeats` 1-bit 'repeat the last match' symbols (4097 bytes each)."""
    bw = Bits()
    rar5_tables(bw, {0: 2, 257: 1, 305: 2, 306: 1}, {1: "00", 2: "01", 19: "10"})
    bw.code("10")                       # literal 0
    bw.code("11"), bw.put(511, 9)       # length 4097
    bw.code("0")                        # distance 1
    bw.code("0" * repeats)
    return rar5_block(bw), 1 + 4097 * (1 + repeats)


def rar5_filters(count: int, ahead: int) -> bytes:
    """One literal and `count` E8 filters of 4 bytes, the k-th starting ahead + 4k bytes on."""
    bw = Bits()
    rar5_tables(bw, {0: 1, 256: 1}, {1: "0", 19: "1"})
    bw.code("0")
    for k in range(count):
        bw.code("1")
        v = ahead + 4 * k
        bw.put(2, 2)
        for j in range(3):
            bw.put((v >> (8 * j)) & 0xFF, 8)
        bw.put(0, 2), bw.put(4, 8)
        bw.put(rardec.FILTER_E8, 3)
    return rar5_block(bw)


def drain(gen, r: Rar5) -> tuple[int, int]:
    """Output size, and the largest the history grew while decoding."""
    total = most = 0
    for chunk in gen:
        total += len(chunk)
        most = max(most, len(r.hist))
    return total, most


def test_rar5_block_output_does_not_stay_in_memory():
    """rar-02: one block of 1-bit repeat symbols decodes to 4 KiB per bit; the whole block's output once stayed
    in memory up to the member's declared size (a 16 KB archive took 1.5 GiB)."""
    stream, size = rar5_repeats(16384)    # 2 KiB of codes, 67 MB of output
    r = Rar5()
    total, most = drain(r.member(reader(stream), size, 0x20000, False), r)
    assert total == size
    assert most < 32 << 20


def test_rar5_history_is_bounded_by_the_declared_sizes():
    """rar-02: with a 4 GiB dictionary declared, the history kept is no more than the member's declared size."""
    stream, size = rar5_repeats(16384)
    r = Rar5()
    total, most = drain(r.member(reader(stream), size, 1 << 32, False), r)
    assert total == size
    assert most <= size + 0x1000


def rar5_far_match(repeats: int) -> tuple[bytes, int]:
    """Literals 1 and 0, 4097 + 4097 * `repeats` zeros, then a 5-byte match back to the very first byte."""
    bw = Bits()
    far = 2 + 4097 * (1 + repeats)        # the distance back to the first byte
    v = far - 1
    dbits = v.bit_length() - 2
    slot = 2 * (dbits + 1) + ((v >> dbits) & 1)
    rest = v - ((2 | (slot & 1)) << dbits)
    # main: 257 '0'; 0 '100', 1 '101', 262 (length 2) '110', 305 (length 4097) '111'. distance: slot 0 '0', the
    # far slot '1'. low distance bits: 16 codes of 4 bits (the value itself)
    lengths = {257: 1, 0: 3, 1: 3, 262: 3, 305: 3, 306: 1, 306 + slot: 1}
    lengths.update({306 + 64 + k: 4 for k in range(16)})
    rar5_tables(bw, lengths, {0: "000", 1: "001", 3: "010", 4: "011", 18: "100", 19: "101"})
    bw.code("101"), bw.code("100")         # literals 1, 0
    bw.code("111"), bw.put(511, 9)         # length 4097
    bw.code("0")                           # distance 1
    bw.code("0" * repeats)                 # repeat it
    bw.code("110")                         # length 2 (+3 for a distance over 0x40000)
    bw.code("1")
    bw.put(rest >> 4, dbits - 4)
    bw.put(rest & 15, 4)
    return rar5_block(bw), far + 5


def test_rar5_match_beyond_256_mib_inside_the_dictionary():
    """rar-02: a valid match further back than 256 MiB, inside the declared dictionary (WinRAR -md512m), still
    decodes: the history kept follows the declared sizes, with no lower cap of its own."""
    stream, size = rar5_far_match(85000)   # about 348 MB of output (a 256 MiB cap would have trimmed)
    assert size > (256 << 20) * 5 // 4 + 5
    tail = b""
    total = 0
    for chunk in Rar5().member(reader(stream), size, 512 << 20, False):
        total += len(chunk)
        tail = (tail + chunk)[-5:]
    assert total == size
    assert tail == b"\x01\x00\x00\x00\x00"


def test_rar5_filters_past_the_end_are_not_kept():
    """rar-03: RAR 5 filters past the member's end are dropped at once."""
    seen = []
    emit = Rar5._emit

    def spy(self, written, upto, filters, final=False):
        seen.append(len(filters))
        return (yield from emit(self, written, upto, filters, final))

    r = Rar5()
    r._emit = spy.__get__(r)
    assert b"".join(r.member(reader(rar5_filters(20000, 16)), 1, 0x20000, False)) == b"\0"
    assert max(seen) == 0


def test_rar5_pending_filters_are_limited():
    """rar-03: at most MAX_FILTERS RAR 5 filters wait for their data."""
    n = MAX_FILTERS + 10
    with pytest.raises(RarDataError, match="filters wait"):
        b"".join(Rar5().member(reader(rar5_filters(n, 16)), 16 + 4 * n + 4, 0x20000, False))


# -- encrypted members (rar.py) ----------------------------------------------------------------------------------

def test_encrypted_reader_is_linear_and_chunked(monkeypatch):
    """rar-04: each read once copied the rest of a whole decrypted segment (quadratic: 4 MiB in 90 s)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    key, iv = bytes(range(32)), bytes(16)
    n = 2 * DECRYPT_CHUNK + 4096 + 16
    plain = os.urandom(n)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor().update(plain)
    reads = []

    class File(io.BytesIO):
        def read(self, size=-1):
            reads.append(size)
            return super().read(size)

    fs = object.__new__(RarFS)
    fs.fh = File(cipher + b"tail")
    fs._rar5 = lambda password, salt, count: (key, None, None)
    m = Member(stored="x", kind="file", size=n, ref=0,
               info={"_segments": [(0, n + 3)], "encrypted": True, "_crypt5": {"salt": b"s" * 16, "count": 15, "iv": iv}})
    # what is copied of the decrypted pieces is counted, not the seconds: each byte once, not the rest of a piece for
    # each of 131,000 reads. The chunks alone passed with that copy back, now that a piece is a megabyte at most
    opened, decrypt = [], crypto.cbc_decrypt
    monkeypatch.setattr(crypto, "cbc_decrypt", lambda *a: opened.append(Bytes(decrypt(*a), times=2)) or opened[-1])
    read = fs._reader(m, "pw")
    out = []
    while True:   # what the RAR 5 decoder does for tiny blocks
        head = read(2)
        if not head:
            break
        out += [head, read(1), read(13)]
    assert b"".join(out) == plain
    assert max(reads) <= DECRYPT_CHUNK and sum(piece.gone_over for piece in opened) >= n - len(opened) * 16


def rar5_encrypted_archive(salts: list[bytes], count: int) -> bytes:
    """Stored members of 16 bytes, each with a file encryption record (no password check)."""
    def block(payload):
        return struct.pack("<I", zlib.crc32(V(len(payload)) + payload)) + V(len(payload)) + payload

    out = bytearray(b"Rar!\x1a\x07\x01\x00")
    out += block(V(1) + V(0) + V(0))
    for i, salt in enumerate(salts):
        record = V(1) + V(0) + V(0) + bytes([count]) + salt + bytes(16)
        extra = V(len(record)) + record
        name = f"f{i}".encode()
        fields = V(0) + V(16) + V(0) + V(0) + V(0) + V(len(name)) + name
        out += block(V(2) + V(0x01 | 0x02) + V(len(extra)) + V(16) + fields + extra) + bytes(16)
    out += block(V(5) + V(0) + V(0))
    return bytes(out)


def test_rar5_key_derivation_budget(monkeypatch):
    """rar-05: a salt per member once cost a full key derivation each (8 s at count 24); the rounds one password
    may cost per archive are now limited."""
    monkeypatch.setattr(rar, "KDF_BUDGET", 3 << 12, raising=False)   # four derivations at count 10
    fs = RarFS(io.BytesIO(rar5_encrypted_archive([bytes([i]) * 16 for i in range(8)], 10)), password="pw")
    members = [m for m in fs.members() if m.kind == "file"]
    for m in members[:4]:
        with fs.open(m) as member:          # closed: each holds a temporary file
            member.read()
    with pytest.raises(ArchiveError, match="key derivation refused"):
        fs.open(members[4]).read()
    # one salt for all (as WinRAR writes them): one derivation
    fs = RarFS(io.BytesIO(rar5_encrypted_archive([b"s" * 16] * 8, 10)), password="pw")
    for m in fs.members():
        if m.kind == "file":
            with fs.open(m) as member:
                assert len(member.read()) == 16


def test_an_rgb_stride_under_3_and_a_decoder_overrun_are_damaged_data(monkeypatch):
    """The engineering review's D-524 (2026-12-15): a RAR 4 RGB filter with a stride under 3 read past its block
    (dst[prev + 3]), an IndexError that rar.py passed on as it was; any decoder read past crafted data did the same.
    The stride is refused as unrar refuses it, and an IndexError at the decoder's boundary is damaged data, said."""
    from pathlib import Path

    for stride in (0, 1, 2):
        with pytest.raises(RarDataError, match="bad RGB filter block"):
            rardec._run_filter4({"fingerprint": rardec.STD_RGB, "regs": [stride, 0] + [0] * 6}, bytes(9), 0)
    rardec._run_filter4({"fingerprint": rardec.STD_RGB, "regs": [3, 0] + [0] * 6}, bytes(9), 0)

    def overrun(self, *args, **kwargs):
        raise IndexError("bytearray index out of range")
        yield b""

    monkeypatch.setattr(Rar4, "member", overrun)
    path = Path(__file__).parent / "fixtures" / "archives" / "libarchive" / "rar_compress_best.rar"
    with open(path, "rb") as fh:
        fs = RarFS(fh)
        member = next(m for m in fs.members() if m.kind == "file")
        with pytest.raises(ArchiveError, match="cannot decompress.*damaged compressed data"):
            fs._unpack(member, None)            # cdexp's own decoder (open() then tries bsdtar and 7-Zip)
