"""Hostile archives from the security review: each must end in an error or a bounded result, never a hang, a
memory blow-up or a wrong answer given as right. Every archive here is built by the test."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import random
import struct
import subprocess
import sys
import tarfile
import threading
import time
import tracemalloc
import zipfile
import zlib

import pytest
from workcount import at_most

from cdexp.archive import ArchiveError, external, locate, open_archive
from cdexp.archive.check import check

BSDTAR = external.bsdtar()   # tar.exe on Windows


def _bounded(fn, seconds: float = 10.0):
    """fn() in a thread: its result (or its exception), or a test failure when it has not finished in time."""
    result = {}

    def run():
        try:
            result["value"] = fn()
        except BaseException as exc:   # noqa: BLE001 - handed back to the test
            result["error"] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(seconds)
    assert not thread.is_alive(), f"did not finish in {seconds} s"
    if "error" in result:
        raise result["error"]
    return result.get("value")


def _peak(fn) -> tuple[object, int]:
    """(fn()'s result or exception, the peak of Python memory allocated while it ran)."""
    tracemalloc.start()
    try:
        try:
            value = fn()
        except Exception as exc:   # noqa: BLE001
            value = exc
        return value, tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


class _Reads(io.RawIOBase):
    """A file of `size` bytes, zeros except `pieces` {offset: bytes}, that records the reads made of it."""

    def __init__(self, size: int, pieces: dict, biggest: int = 64 << 20):
        self.size, self.pieces, self.biggest, self.pos = size, pieces, biggest, 0
        self.reads: list[tuple[int, int]] = []

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = offset if whence == io.SEEK_SET else self.pos + offset if whence == io.SEEK_CUR else self.size + offset
        return self.pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self.pos
        n = max(0, min(n, self.size - self.pos))
        assert n <= self.biggest, f"a read of {n} bytes at {self.pos}"
        self.reads.append((self.pos, n))
        out = bytearray(n)
        for at, data in self.pieces.items():
            lo, hi = max(at, self.pos), min(at + len(data), self.pos + n)
            if lo < hi:
                out[lo - self.pos:hi - self.pos] = data[lo - at:hi - at]
        self.pos += n
        return bytes(out)

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)


# -- zip: the end record search (archives-22, archives-09, archives-08) ------------------------------------------

def test_zip_end_record_at_offset_zero_that_fails_its_checks_ends_the_search():
    """archives-22: a candidate at the very start of the tail used to send the search round again forever."""
    from cdexp.archive.zip import find_end

    record = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, 5, 0, 0)   # a directory of 5 bytes before offset 0
    assert _bounded(lambda: find_end(io.BytesIO(record)), 5) is None
    start = 100_000   # the same at the start of the 64 KiB tail of a larger file
    data = bytes(start) + record + bytes(65557 - len(record))
    assert _bounded(lambda: find_end(io.BytesIO(data)), 5) is None
    assert _bounded(lambda: locate(io.BytesIO(data)), 5) is None


def test_zip_end_record_search_reads_a_bounded_number_of_places():
    """archives-09: fake end records filling the last 64 KiB each sent a read to where their directory would be."""
    from cdexp.archive import zip as zipmod

    size = 64 << 20
    records = b"".join(struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, (1 << 20) + 4096 * i, 0, 0)
                       for i in range(65536 // 22))
    disk = _Reads(size, {size - len(records): records})
    assert zipmod.find_end(disk) is None
    assert len(disk.reads) <= getattr(zipmod, "PROBES", 16) + 1   # the tail, then at most PROBES looks elsewhere


def _zip64_tail(disk_size: int, cd_size: int) -> bytes:
    at = disk_size - 98
    z64 = struct.pack("<IQHHIIQQQQ", 0x06064B50, 44, 45, 45, 0, 0, 1, 1, cd_size, at - cd_size)
    loc = struct.pack("<IIQI", 0x07064B50, 0, at, 1)
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    return z64 + loc + eocd


def test_zip64_end_record_on_a_raw_disk_is_not_a_zip():
    """archives-08: a Zip64 end record whose directory is the whole disk made listing read all of it at once."""
    size = 1 << 40
    disk = _Reads(size, {size - 98: _zip64_tail(size, size - 98)})
    assert locate(disk) is None
    assert max(n for _, n in disk.reads) <= 1 << 20


def test_zip64_directory_size_is_read_a_piece_at_a_time():
    """archives-08: even with a directory signature where the record says, only the records really there are read."""
    size = 1 << 40
    fake = b"PK\x01\x02" + b"\0" * 42 + b"\xff" * 64   # one record's worth, then no more records
    disk = _Reads(size, {0: fake, size - 98: _zip64_tail(size, size - 98)})
    fs = open_archive(disk)
    assert fs.kind == "zip"
    fs.members()
    assert max(n for _, n in disk.reads) <= 8 << 20


def test_encrypted_central_directory_is_not_inflated_past_its_declared_size(monkeypatch):
    """archives-10: the decrypted directory was inflated whole before its size was compared."""
    from cdexp.archive import crypto
    from cdexp.archive.zip import ZipFS

    bomb = zlib.compressobj(9, zlib.DEFLATED, -15)
    plain = bomb.compress(b"PK\x01\x02" + bytes(32 << 20)) + bomb.flush()

    class Plain:
        size = len(plain)

        def _read_at(self, offset, n):
            return plain[offset:offset + n]

    monkeypatch.setattr(crypto, "strong_stream", lambda *a, **k: (Plain(), {}))
    fs = ZipFS.__new__(ZipFS)
    fs.fh, fs.cd_offset, fs.cd_size = io.BytesIO(b"\0" * 64), 0, 64
    fs.cd_encryption = {"method": 8, "packed": 64, "size": 100, "alg": 0x660E, "bits": 128}
    fs.passwords, fs.password = ["pw"], "pw"
    error, peak = _peak(fs._central_directory)
    assert isinstance(error, ArchiveError)
    assert peak < 8 << 20, f"{peak} bytes allocated"


# -- zip members through bsdtar and 7-Zip (archives-18, -19, -20, -21) --------------------------------------------

EVIL = b"EVIL CONTENT, never listed. " * 20
GOOD = b"GOOD CONTENT, the listed one. " * 30
# PPMd (zip method 98) data of EVIL and GOOD, made with 7-Zip: bsdtar decodes PPMd, cdexp does not
EVIL_PPMD = bytes.fromhex("070045137c3f613f6af17bc211fc9d811c0a3afc275de6231c801b77579552e80000002f961fdf1400")
GOOD_PPMD_PLAIN = b"GOOD CONTENT, the listed one. " * 20
GOOD_PPMD = bytes.fromhex("0700470aaf2c1075704c50f09615a1a433740e87df78e92f99a5d55ae5e9719469000000006b1a2f180000")


def _local(name: bytes, method: int, flags: int, crc: int, payload: bytes, size: int) -> bytes:
    return struct.pack("<IHHHHHIIIHH", 0x04034B50, 63, flags, method, 0, 0x21, crc, len(payload), size,
                       len(name), 0) + name + payload


def _zip(locals_: list[bytes], entries: list[tuple]) -> bytes:
    """locals_ end to end, then a central directory of entries (name, method, flags, crc, packed, size, offset,
    external attributes, made by)."""
    body = b"".join(locals_)
    cd = b""
    for name, method, flags, crc, packed, size, offset, eattr, made in entries:
        cd += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, made, 63, flags, method, 0, 0x21, crc, packed, size,
                          len(name), 0, 0, 0, 0, eattr, offset) + name
    return body + cd + struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(entries), len(entries), len(cd), len(body), 0)


@pytest.mark.skipif(BSDTAR is None, reason="needs bsdtar")
def test_zip_member_for_bsdtar_comes_from_the_entry_the_directory_lists():
    """archives-18: bsdtar, given the whole zip, extracted an unlisted local entry of the same name, and check-archive
    said ok. The listed entry is Deflate64 junk that no tool decodes, with EVIL's size and CRC."""
    hidden = _local(b"doc.txt", 98, 0, zlib.crc32(EVIL), EVIL_PPMD, len(EVIL))
    junk = b"\x07\x00" + b"\x00" * 30
    listed = _local(b"doc.txt", 9, 0, zlib.crc32(EVIL), junk, len(EVIL))
    data = _zip([hidden, listed], [(b"doc.txt", 9, 0, zlib.crc32(EVIL), len(junk), len(EVIL), len(hidden), 0, 63)])
    fs = open_archive(io.BytesIO(data))
    member = fs.lookup("/doc.txt")
    try:
        got = fs.open(member).read()
    except ArchiveError:
        got = None
    assert got != EVIL
    rows = [r for r in check(fs) if r["path"] == "/doc.txt"]
    assert rows and rows[0]["status"] == "bad", rows


@pytest.mark.skipif(BSDTAR is None, reason="needs bsdtar")
def test_zip_member_through_bsdtar_is_checked_against_the_directory_crc():
    """archives-18: output was accepted on bsdtar's exit code alone; its CRC-32 must match the directory's."""
    import os

    from cdexp.archive import external

    if os.name == "nt" and not external.seven_zip():
        # Windows' own tar.exe does not read a PPMd zip member from a pipe (Windows x64's Azure VM, stock): 7-Zip does
        pytest.skip("on Windows, a PPMd zip member needs 7-Zip (tar.exe does not read it)")
    local = _local(b"good.txt", 98, 0, zlib.crc32(GOOD_PPMD_PLAIN), GOOD_PPMD, len(GOOD_PPMD_PLAIN))
    wrong = zlib.crc32(GOOD_PPMD_PLAIN) ^ 1
    data = _zip([local], [(b"good.txt", 98, 0, wrong, len(GOOD_PPMD), len(GOOD_PPMD_PLAIN), 0, 0, 63)])
    fs = open_archive(io.BytesIO(data))
    with pytest.raises(ArchiveError):
        fs.open(fs.lookup("/good.txt")).read()
    # and the honest archive reads
    data = _zip([local], [(b"good.txt", 98, 0, zlib.crc32(GOOD_PPMD_PLAIN), len(GOOD_PPMD), len(GOOD_PPMD_PLAIN),
                           0, 0, 63)])
    fs = open_archive(io.BytesIO(data))
    with fs.open(fs.lookup("/good.txt")) as member:        # closed: it holds a temporary file
        assert member.read() == GOOD_PPMD_PLAIN


@pytest.mark.skipif(BSDTAR is None, reason="needs bsdtar")
def test_zip_member_whose_local_header_says_encrypted_is_not_given_to_a_tool():
    """archives-21: the local header (which bsdtar reads) said encrypted, the directory did not: bsdtar asked for a
    passphrase on the examiner's terminal and waited."""
    local = _local(b"m.txt", 98, 1, zlib.crc32(GOOD_PPMD_PLAIN), GOOD_PPMD, len(GOOD_PPMD_PLAIN))
    data = _zip([local], [(b"m.txt", 98, 0, zlib.crc32(GOOD_PPMD_PLAIN), len(GOOD_PPMD), len(GOOD_PPMD_PLAIN),
                           0, 0, 63)])
    fs = open_archive(io.BytesIO(data))
    with pytest.raises(ArchiveError, match="local header differs"):
        _bounded(lambda: fs.open(fs.lookup("/m.txt")).read(), 10)


def test_external_tools_run_without_the_terminal(monkeypatch, tmp_path):
    """archives-21: the tools ran in cdexp's session (with its terminal) and, for 7z, with its standard input."""
    from cdexp.archive import Member, external

    seen = []
    real = subprocess.Popen

    def spy(command, **kwargs):
        seen.append(kwargs)
        return real([sys.executable, "-c", "pass"], **kwargs)

    monkeypatch.setattr(external.subprocess, "Popen", spy)
    monkeypatch.setattr(external, "program", lambda name: "/bin/true")
    member = Member(stored="a", kind="file", size=0, ref=1)
    for kind in ("zip", "7z", "rar"):
        fs = type("FS", (), {"fh": io.BytesIO(b"x" * 10), "kind": kind, "volumes": None})()
        external.extract(fs, member).close()               # what it hands back is a temporary file
    assert seen and all(k.get("start_new_session") for k in seen)
    assert all(k.get("stdin") in (subprocess.DEVNULL, subprocess.PIPE) for k in seen)


def test_external_tool_output_is_capped_at_the_member_size(monkeypatch, tmp_path):
    """archives-19/-20: the tool's output went to a temporary file without limit until the tool ended or its time
    ran out (30 s at least): a small member could fill the disk."""
    from cdexp.archive import Member, external

    script = tmp_path / "tool.py"       # 64 MiB of zeros, then it hangs
    script.write_text("import sys, time\nsys.stdout.buffer.write(bytes(64 << 20))\nsys.stdout.flush()\ntime.sleep(60)\n", encoding="utf-8")
    if sys.platform == "win32":         # Windows runs no #! script
        tool = tmp_path / "tool.cmd"
        tool.write_text(f'@"{sys.executable}" "{script}" %*\n', encoding="utf-8")
    else:
        tool = tmp_path / "tool"
        tool.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="utf-8")
        tool.chmod(0o755)
    monkeypatch.setattr(external, "program", lambda name: str(tool) if name == "bsdtar" else None)
    member = Member(stored="a", kind="file", size=10, ref=1)
    fs = type("FS", (), {"fh": io.BytesIO(b"x" * 10), "kind": "zip", "volumes": None})()
    with pytest.raises(ArchiveError, match="more than the member"):
        _bounded(lambda: external.extract(fs, member), 15)


def test_zip_listing_runs_no_external_tool_for_many_symlinks(monkeypatch):
    """archives-19: every symlink stored in a method cdexp does not decode ran bsdtar or 7-Zip once while listing."""
    from cdexp.archive import external

    calls = []
    monkeypatch.setattr(external, "extract", lambda fs, m: calls.append(m.stored) or io.BytesIO(b"target"))
    locals_, entries, at = [], [], 0
    for n in range(100):
        name = f"link{n}".encode()
        local = _local(name, 98, 0, 0, GOOD_PPMD, 6)
        locals_.append(local)
        entries.append((name, 98, 0, 0, len(GOOD_PPMD), 6, at, 0o120777 << 16, 3 << 8))
        at += len(local)
    fs = open_archive(io.BytesIO(_zip(locals_, entries)))
    links = [m for m in fs.members() if m.kind == "symlink"]
    assert len(links) == 100
    assert len(calls) <= 16


# -- 7z (archives-02, -03, -04, -19) ------------------------------------------------------------------------------

def _num(v: int) -> bytes:
    first, mask = 0, 0x80
    for i in range(8):
        if v < (1 << (7 * (i + 1))):
            return bytes([first | (v >> (8 * i))]) + v.to_bytes(8, "little")[:i]
        first |= mask
        mask >>= 1
    return bytes([0xFF]) + v.to_bytes(8, "little")


def _7z(packed: bytes, header: bytes) -> bytes:
    start = struct.pack("<QQI", len(packed), len(header), zlib.crc32(header))
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(start)) + start + packed + header


def _7z_folders(folders: list[tuple[bytes, bytes, bytes, int]], files: list[tuple[str, int]]) -> bytes:
    """A 7z archive of one-coder folders (coder id, properties, packed bytes, unpacked size), one file in each:
    files are (name, Windows attributes, with the Unix mode in the high 16 bits)."""
    head = bytes([1, 4, 6, 0]) + _num(len(folders)) + bytes([9]) + b"".join(_num(len(p)) for _, _, p, _ in folders)
    head += bytes([0, 7, 11]) + _num(len(folders)) + b"\0"
    for cid, props, _, _ in folders:
        head += b"\x01" + bytes([len(cid) | (0x20 if props else 0)]) + cid + (_num(len(props)) + props if props else b"")
    head += bytes([12]) + b"".join(_num(size) for _, _, _, size in folders) + bytes([0, 0])
    names = b"\0" + b"".join(n.encode("utf-16-le") + b"\0\0" for n, _ in files)
    attrs = b"\x01\x00" + b"".join(struct.pack("<I", a) for _, a in files)
    head += bytes([5]) + _num(len(files)) + bytes([17]) + _num(len(names)) + names
    head += bytes([21]) + _num(len(attrs)) + attrs + bytes([0, 0])
    return _7z(b"".join(p for _, _, p, _ in folders), head)


def test_7z_coder_bindings_in_a_loop_are_refused():
    """archives-02: bind pairs (in 0 <- out 1), (in 1 <- out 1) sent the coder chain round forever."""
    header = bytes([23, 6, 0, 1, 9, 16, 0, 7, 11, 1, 0, 3, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0, 1, 1, 1,
                    12, 16, 16, 16, 0, 0])
    with pytest.raises(ArchiveError):
        _bounded(lambda: open_archive(io.BytesIO(_7z(b"X" * 16, header))), 5)


def test_7z_folder_chain_stops_on_a_loop():
    from cdexp.archive.sevenzip import COPY, Coder, Folder

    folder = Folder([Coder(COPY, 1, 1, b"")] * 3, [(0, 1), (1, 1)], [2], [1, 1, 1])   # not checked by _folder
    with pytest.raises(ArchiveError):
        _bounded(folder.chain, 5)


def test_7z_encoded_header_claiming_a_huge_size_is_refused():
    """archives-03: an encoded header declaring 2**55 bytes was decompressed into memory as far as it went."""
    packed = bz2.compress(b"\x01\x00")
    header = bytes([23, 6, 0, 1, 9]) + _num(len(packed)) + bytes([0, 7, 11, 1, 0, 1, 0x03, 0x04, 0x02, 0x02, 12]) \
        + _num(1 << 55) + bytes([0, 0])
    with pytest.raises(ArchiveError, match="limit"):
        open_archive(io.BytesIO(_7z(packed, header)))


def test_7z_file_count_is_bounded_by_the_archive_size():
    """archives-03: 118 bytes listed a million files (a gigabyte of memory)."""
    n = 300_000
    bits = b"\xff" * ((n + 7) // 8)
    plain = bytes([1, 5]) + _num(n) + bytes([14]) + _num(len(bits)) + bits + bytes([0, 0])
    packed = bz2.compress(plain, 9)
    header = bytes([23, 6, 0, 1, 9]) + _num(len(packed)) + bytes([0, 7, 11, 1, 0, 1, 0x03, 0x04, 0x02, 0x02, 12]) \
        + _num(len(plain)) + bytes([0, 0])
    with pytest.raises(ArchiveError, match="files"):
        open_archive(io.BytesIO(_7z(packed, header)))


def test_7z_keeps_only_a_few_folder_decompressors():
    """archives-04: every folder read kept its live decompressor (and dictionary) for the life of the volume."""
    filters = [{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}]
    folders, files = [], []
    for n in range(6):
        plain = bytes([n]) * (256 << 10)
        folders.append((b"\x21", b"\x10", lzma.compress(plain, format=lzma.FORMAT_RAW, filters=filters), len(plain)))
        files.append((f"f{n}", 0x20))
    fs = open_archive(io.BytesIO(_7z_folders(folders, files)))
    for n, member in enumerate(m for m in fs.entries() if m.kind == "file"):
        assert fs.open(member).read() == bytes([n]) * (256 << 10)
        assert len(fs._folder_streams) <= 2
    # reading one again still works (its decompressor made anew)
    first = next(m for m in fs.entries() if m.path == "/f0")
    assert fs.open(first).read(4) == b"\0" * 4


def test_7z_listing_runs_no_external_tool_for_many_symlinks(monkeypatch):
    """archives-19: each symlink in a folder cdexp does not decode (PPMd here) ran an external tool while listing,
    and for 7z copied the whole archive each time."""
    from cdexp.archive import external

    calls = []
    monkeypatch.setattr(external, "extract", lambda fs, m: calls.append(m.stored) or io.BytesIO(b"target"))
    folders = [(b"\x03\x04\x01", b"\x06\x00\x00\x00\x01", b"\0" * 8, 6) for _ in range(50)]
    files = [(f"l{n}", 0x8000 | (0o120777 << 16)) for n in range(50)]
    fs = open_archive(io.BytesIO(_7z_folders(folders, files)))
    assert len([m for m in fs.members() if m.kind == "symlink"]) == 50
    assert len(calls) <= 16


# -- tar (archives-05, -06, -07) ----------------------------------------------------------------------------------

def _tar_header(name: bytes, size_field: bytes, kind: bytes = b"0") -> bytes:
    b = bytearray(512)
    b[0:len(name)] = name
    b[100:108], b[108:116], b[116:124] = b"0000644\0", b"0000000\0", b"0000000\0"
    b[124:136] = size_field
    b[136:148] = b"00000000000\0"
    b[156:157] = kind
    b[257:263], b[263:265] = b"ustar\0", b"00"
    b[148:156] = b" " * 8
    b[148:156] = b"%06o\0 " % sum(b)
    return bytes(b)


def test_tar_member_with_a_negative_size_ends_the_listing():
    """archives-05 (CPython CVE-2025-8194): a base-256 size of -512 sent tarfile back to the same header forever."""
    negative = bytes([0xFF]) + ((-512) & ((1 << 96) - 1)).to_bytes(12, "big")[1:]
    data = _tar_header(b"first.txt", b"00000000000\0") + _tar_header(b"loop.txt", negative) + bytes(1024)
    fs = open_archive(io.BytesIO(data))
    members = _bounded(fs.members, 5)
    assert [m.stored for m in members] == ["first.txt"]
    assert any("negative" in p for p in fs.problems)
    assert fs._member_at(512) is None


def test_tar_long_name_header_is_not_read_whole_into_memory():
    """archives-06: a GNU long-name header claiming 100 MiB (a few hundred bytes gzipped) was read in one go."""
    size = 80 << 20   # past the 64 MiB cdexp reads at once
    info = tarfile.TarInfo("longname")
    info.size, info.type = size, tarfile.GNUTYPE_LONGNAME
    packer = zlib.compressobj(1, zlib.DEFLATED, 31)
    parts = [packer.compress(info.tobuf(format=tarfile.GNU_FORMAT))]
    zero = bytes(1 << 20)
    for _ in range(size >> 20):
        parts.append(packer.compress(zero))
    parts.append(packer.compress(bytes(1024)) + packer.flush())
    data = b"".join(parts)

    def listing():
        return open_archive(io.BytesIO(data)).members()

    result, peak = _peak(listing)
    assert isinstance(result, ArchiveError) or result == [], result
    assert peak < 32 << 20, f"{peak} bytes allocated"
    # refused at its header, before its data, whatever Python's tarfile does: from 3.13.6 and 3.12.12 it reads such
    # a record in small pieces and joins them, so the cap on one read never met it (168 MB on Python 3.13.18)
    assert isinstance(result, ArchiveError) and "long-name or pax record declares 83886080 bytes" in str(result), result


def test_tar_sparse_map_is_listed_in_linear_time():
    """archives-07: the data runs of a sparse map were summed again for every entry (40,000 entries: 17 s)."""
    n = 40_000

    def record(key, value):
        body = f" {key}={value}\n"
        length = len(body)
        while len(str(length)) + len(body) != length:
            length = len(str(length)) + len(body)
        return f"{length}{body}".encode()

    pax = record("GNU.sparse.map", ",".join(f"{i * 2},1" for i in range(n))) + record("GNU.sparse.size", str(2 * n)) \
        + record("GNU.sparse.numblocks", str(n)) + record("GNU.sparse.major", "0") + record("GNU.sparse.minor", "1")

    def header(name, size, kind):
        info = tarfile.TarInfo(name)
        info.size, info.type = size, kind
        return info.tobuf(format=tarfile.USTAR_FORMAT)

    def block(b):
        return b + bytes(-len(b) % 512)

    data = header("pax", len(pax), tarfile.XHDTYPE) + block(pax) + header("sparse.bin", n, tarfile.REGTYPE) \
        + block(b"A" * n) + bytes(1024)
    fs = open_archive(io.BytesIO(data))
    from cdexp.archive import tar

    def counted():                      # _bounded runs it in a thread of its own, so the count is taken there
        with at_most(800_000, tar):       # a count, not a time: each run's offset summed again is n * n / 2 steps
            return fs.members()
    members = _bounded(counted, 30)
    sparse = members[0]
    assert len(sparse.runs) == n and sparse.runs[1][0] == sparse.runs[0][0] + 1


# -- the tree (archives-01) ---------------------------------------------------------------------------------------

def test_deep_member_paths_do_not_make_quadratic_memory():
    """archives-01: a name of 12,000 components made 12,000 implied directories of up to 24 KB each (144 MB)."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("0/" + "a/" * 12000 + "f", b"")
    fs = open_archive(io.BytesIO(buffer.getvalue()))
    result, peak = _peak(fs.entries)
    assert isinstance(result, ArchiveError), type(result)
    assert peak < 200 << 20


def test_ordinary_deep_paths_still_list():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("/".join(f"d{i}" for i in range(200)) + "/f", b"x")
    fs = open_archive(io.BytesIO(buffer.getvalue()))
    assert len(fs.entries()) == 201


# -- cabinets (archives-11, -12, -13) -----------------------------------------------------------------------------

def _cab(blocks: list[bytes], files: list[tuple[bytes, int, int]], method: int = 1, sums: list[bool] | None = None) -> bytes:
    """A one-folder cabinet: blocks (CFDATA payloads with their unpacked sizes appended as (payload, size)),
    files (name, offset in the folder, size)."""
    entries = b"".join(struct.pack("<IIHHHH", size, offset, 0, 0x5A21, 0x6000, 0x20) + name + b"\0"
                       for name, offset, size in files)
    files_at = 36 + 8
    data_at = files_at + len(entries)
    from cdexp.archive.cab import checksum

    body = b""
    for n, (payload, unpacked) in enumerate(blocks):
        sizes = struct.pack("<HH", len(payload), unpacked)
        value = checksum(sizes, checksum(payload, 0)) if sums is not None and sums[n] else 0
        body += struct.pack("<I", value) + sizes + payload
    total = data_at + len(body)
    head = b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, total, 0, files_at, 0, 3, 1, 1, len(files), 0, 0, 0)
    return head + struct.pack("<IHH", data_at, len(blocks), method) + entries + body


def test_cab_member_partly_without_checksums_is_unchecked():
    """archives-11: one block checked, one with no checksum, and check-archive said ok."""
    first, second = b"A" * 1000, b"B" * 1000
    data = _cab([(first, 1000), (second, 1000)], [(b"report.txt", 0, 2000)], method=0, sums=[True, False])
    rows = [r for r in check(open_archive(io.BytesIO(data), "cab")) if r["path"] == "/report.txt"]
    assert rows[0]["status"] == "unchecked", rows
    assert "1 of 2" in rows[0]["detail"]
    data = _cab([(first, 1000), (second, 1000)], [(b"report.txt", 0, 2000)], method=0, sums=[True, True])
    rows = [r for r in check(open_archive(io.BytesIO(data), "cab")) if r["path"] == "/report.txt"]
    assert rows[0]["status"] == "ok", rows


def test_mszip_block_is_not_inflated_past_its_declared_size():
    """archives-12: flush() inflated everything after the declared size (64 MB for 100 declared)."""
    packer = zlib.compressobj(9, zlib.DEFLATED, -15)
    payload = b"CK" + packer.compress(bytes(32 << 20)) + packer.flush()
    fs = open_archive(io.BytesIO(_cab([(payload, 100)], [(b"a", 0, 100)])), "cab")
    member = fs.members()[0]
    result, peak = _peak(lambda: fs.open(member).read(100))
    assert isinstance(result, ArchiveError), result
    assert peak < 4 << 20, f"{peak} bytes allocated"


def _mszip_blocks(count: int) -> list[tuple[bytes, int]]:
    blocks, history = [], b""
    for _ in range(count):
        plain = bytes(32768)
        packer = zlib.compressobj(9, zlib.DEFLATED, -15, zdict=history) if history else zlib.compressobj(9, zlib.DEFLATED, -15)
        blocks.append((b"CK" + packer.compress(plain) + packer.flush(), len(plain)))
        history = plain
    return blocks


def test_cab_reads_out_of_order_do_not_decode_the_folder_again_each_time(monkeypatch):
    """archives-13: members far apart in one folder, read alternately, decoded it from block 0 for each."""
    from cdexp.archive import cab

    monkeypatch.setattr(cab.BlockStream, "KEEP", 4)   # few decoded blocks kept: each far read is a fresh one

    count = 1200
    files = []
    for n in range(10):   # each far one past those kept from the read before: decoded from block 0 every time
        files.append((f"far{n}".encode(), (600 + 60 * n) * 32768 + n, 10))
        files.append((f"start{n}".encode(), n, 10))
    fs = open_archive(io.BytesIO(_cab(_mszip_blocks(count), files)), "cab")
    decoded = [0]
    real = cab.BlockStream._decode_next

    def counting(self):
        decoded[0] += 1
        return real(self)

    monkeypatch.setattr(cab.BlockStream, "_decode_next", counting)
    for member in fs.members():
        assert fs.open(member).read() == bytes(10)
    # decoding from block 0 for each far member: about 8,700 blocks
    assert decoded[0] < 4000, f"{decoded[0]} blocks decoded"


# -- check-archive and gzip index (archives-16, -17) -------------------------------------------------------------

def test_xz_without_a_check_is_not_reported_as_checked():
    """archives-16: an xz stream made with --check=none decodes altered data, and check-archive said ok."""
    plain = random.Random(1).randbytes(4096)   # stored in the xz stream as it is
    data = bytearray(lzma.compress(plain, format=lzma.FORMAT_XZ, check=lzma.CHECK_NONE))
    at = data.find(plain[100:116])
    data[at] ^= 0xFF
    fs = open_archive(io.BytesIO(bytes(data)), name_hint="report.bin.xz")
    rows = list(check(fs))
    assert rows[0]["status"] == "unchecked", rows
    good = open_archive(io.BytesIO(lzma.compress(plain, format=lzma.FORMAT_XZ)), name_hint="report.bin.xz")
    assert [r["status"] for r in check(good)] == ["ok"]


def test_tar_xz_without_a_check_is_not_reported_as_checked():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        info = tarfile.TarInfo("a.txt")
        info.size = 5
        tar.addfile(info, io.BytesIO(b"hello"))
    data = lzma.compress(buffer.getvalue(), format=lzma.FORMAT_XZ, check=lzma.CHECK_NONE)
    rows = list(check(open_archive(io.BytesIO(data))))
    stream = [r for r in rows if r["path"] == "(xz stream)"]
    assert stream and stream[0]["status"] == "unchecked", rows


def test_gzip_index_of_a_file_inside_an_image_is_not_taken_from_the_current_directory(tmp_path, monkeypatch):
    """archives-17: an inner file named evidence.tar.gz used the index folder of ./evidence.tar.gz."""
    from cdexp.archive.stream import _index_dir

    monkeypatch.chdir(tmp_path)
    (tmp_path / "evidence.tar.gz").write_bytes(gzip.compress(b"other"))

    class Inner(io.BytesIO):
        name = "evidence.tar.gz"
        cache_path = None

    directory, _ = _index_dir(Inner(b""))
    assert directory is None
    with open(tmp_path / "evidence.tar.gz", "rb") as local:   # a real local file still gets one
        directory, _ = _index_dir(local)
    assert directory is not None


# -- Amiga (archives-14, -15) -------------------------------------------------------------------------------------

def _adf() -> tuple[bytearray, callable, callable]:
    from cdexp.archive.retro import _root_block

    blocks = 1760
    image = bytearray(blocks * 512)
    image[0:4] = b"DOS\x01"   # FFS

    def put(n, at, fmt, *values):
        struct.pack_into(fmt, image, n * 512 + at, *values)

    def seal(n):
        block = image[n * 512:(n + 1) * 512]
        struct.pack_into(">I", block, 20, 0)
        total = sum(struct.unpack(">128I", bytes(block))) & 0xFFFFFFFF
        struct.pack_into(">I", block, 20, (-total) & 0xFFFFFFFF)
        image[n * 512:(n + 1) * 512] = block

    root = _root_block(blocks)
    put(root, 0, ">i", 2)
    put(root, 508, ">i", 1)
    return image, put, seal


def test_amiga_file_repeating_one_data_block_is_refused():
    """archives-14: every table slot of every header naming the same block built 64 MB from an 880 KB disk."""
    from cdexp.archive.retro import _root_block

    image, put, seal = _adf()
    root, header, data = _root_block(1760), 2, 1758
    put(root, 0x18, ">I", header)
    seal(root)
    image[data * 512:(data + 1) * 512] = b"X" * 512
    chain = [header] + [b for b in range(3, 1758) if b != root]
    for i, h in enumerate(chain):
        put(h, 0, ">i", 2 if h == header else 16)
        put(h, 0x08, ">I", 72)
        for k in range(72):
            put(h, 0x18 + 4 * k, ">I", data)
        put(h, 0x1F8, ">I", chain[i + 1] if i + 1 < len(chain) else 0)
        if h == header:
            put(h, 0x144, ">I", 0xFFFFFFFF)
            image[h * 512 + 0x1B0:h * 512 + 0x1B4] = b"\x03big"
            put(h, 508, ">i", -3)
        seal(h)
    fs = open_archive(io.BytesIO(bytes(image)), "adf")
    member = fs.members()[0]
    result, peak = _peak(lambda: fs.open(member).read(1024))
    assert isinstance(result, ArchiveError), result
    assert peak < 8 << 20, f"{peak} bytes allocated"


def _amiga_header(image, put, seal, n, kind, name, parent):
    put(n, 0, ">i", 2)
    put(n, 4, ">I", parent)
    put(n, 508, ">i", kind)
    image[n * 512 + 0x1B0] = len(name)
    image[n * 512 + 0x1B1:n * 512 + 0x1B1 + len(name)] = name.encode()


def test_amiga_hard_link_opens_the_block_it_names():
    """archives-15: the link opened the first entry whose stored path matched, a root file named "S/a"."""
    from cdexp.archive.retro import _root_block

    image, put, seal = _adf()
    root = _root_block(1760)
    put(root, 0x18, ">I", 900)
    put(root, 0x18 + 4, ">I", 901)
    put(root, 0x18 + 8, ">I", 903)
    seal(root)

    def file(n, name, parent, data_block, content):
        _amiga_header(image, put, seal, n, -3, name, parent)
        put(n, 8, ">I", 1)
        put(n, 0x18 + 71 * 4, ">I", data_block)
        put(n, 0x144, ">I", len(content))
        seal(n)
        image[data_block * 512:data_block * 512 + len(content)] = content

    file(900, "S/a", root, 910, b"DECOY CONTENT\n")
    _amiga_header(image, put, seal, 901, 2, "S", root)
    put(901, 0x18, ">I", 902)
    seal(901)
    file(902, "a", 901, 911, b"REAL CONTENT\n")
    _amiga_header(image, put, seal, 903, -4, "L", root)
    put(903, 0x1D4, ">I", 902)
    seal(903)
    fs = open_archive(io.BytesIO(bytes(image)), "adf")
    link = next(m for m in fs.members() if m.hardlink)
    assert fs.open(link).read() == b"REAL CONTENT\n"


def test_amiga_files_still_read():
    from cdexp.archive.retro import _root_block

    image, put, seal = _adf()
    root = _root_block(1760)
    put(root, 0x18, ">I", 900)
    seal(root)
    content = bytes(range(256)) * 5   # three data blocks, two of them next to each other
    _amiga_header(image, put, seal, 900, -3, "f", root)
    put(900, 8, ">I", 3)
    for slot, block in zip((71, 70, 69), (920, 921, 940)):
        put(900, 0x18 + slot * 4, ">I", block)
    put(900, 0x144, ">I", len(content))
    seal(900)
    for i, block in enumerate((920, 921, 940)):
        piece = content[i * 512:(i + 1) * 512]
        image[block * 512:block * 512 + len(piece)] = piece
    fs = open_archive(io.BytesIO(bytes(image)), "adf")
    stream = fs.open(fs.members()[0])
    assert stream.read() == content
    stream.seek(600)
    assert stream.read(10) == content[600:610]


@pytest.mark.parametrize("source", ["lzx", "mszip"])
def test_cab_saved_decoder_states_continue_the_folder_exactly(source, monkeypatch):
    """archives-13: a restart from a saved state gives the same blocks as decoding on from the start."""
    from pathlib import Path

    from cdexp.archive import cab

    monkeypatch.setattr(cab.BlockStream, "SPACING", 1)
    if source == "lzx":
        data = (Path(__file__).parent / "fixtures/archives/libarchive/cab_3.cab").read_bytes()
    else:
        data = _cab(_mszip_blocks(4), [(b"a", 0, 4 * 32768)])
    fs = open_archive(io.BytesIO(data), "cab")
    stream = fs._folder_stream(0)
    stream.read()
    count = stream.next_block
    assert count >= 2 and len(stream._states) >= 1
    frames = dict(stream._frames)
    for number in sorted(stream._states):
        if number < count:
            stream._restart(number)
            assert stream.next_block == number
            assert stream._decode_next() == frames[number]


def test_7z_key_is_derived_once_per_salt_and_limited_per_archive(monkeypatch):
    from cdexp.archive import ArchiveError, crypto
    from cdexp.archive import sevenzip

    calls = []
    monkeypatch.setattr(crypto, "seven_zip_derive", lambda cycles, salt, password: calls.append(salt) or bytes(32))
    fs = object.__new__(sevenzip.SevenZipFS)
    fs.password, fs._keys, fs._kdf_spent = "pw", {}, {}
    for _ in range(5):                                  # five folders, one salt (each has its own IV)
        fs._key(19, b"salt")
    assert calls == [b"salt"]
    with pytest.raises(ArchiveError, match="key derivation refused"):
        for n in range(1000):                           # a crafted salt per folder
            fs._key(19, n.to_bytes(4, "little"))
    assert len(calls) == sevenzip.KDF_BUDGET >> 19
    fs.password = "other"                               # another password starts its own budget
    fs._key(24, b"salt")


def test_a_tar_cut_short_after_a_member_is_reported_not_raised():
    """The commit security review of 8532d3b: the end check read the size field of whatever followed the listing, and a
    stream cut short inside that header (or one whose size field is no number) raised instead of being reported."""
    first = _tar_header(b"first.txt", b"00000000000\0")
    for tail in (b"\xff" * 100, b"x" * 130, b"x" * 124 + b"\x80" + b"\xff" * 3):
        fs = open_archive(io.BytesIO(first + tail))
        assert [m.stored for m in _bounded(fs.members, 5)] == ["first.txt"], tail[:4]
        assert any("listing stopped" in p for p in fs.problems), (tail[:4], fs.problems)


def test_an_external_tool_is_given_time_for_the_members_size_and_stopped_when_it_stalls(monkeypatch):
    """The time an external tool got went with the archive's size alone: a 594 kB RAR 7 archive gave unrar 30 s
    to write a 4.4 GB member, which takes 47 s on one machine (Windows 11 x64, 2026-12-03: a correct tool stopped).
    A tool that keeps writing goes on, for as long as the member's size allows; one that writes nothing for the
    archive's time is stopped; and one that trickles past the member's time is stopped too."""
    monkeypatch.setattr(external, "room", lambda size: None)        # (sizes that no disk has room for)
    import time

    from cdexp.archive import Member

    monkeypatch.setattr(external, "MIN_SECONDS", 1.5)
    fs = type("FS", (), {"fh": io.BytesIO(b"x" * 10), "kind": "rar", "volumes": None})()
    steady = "import sys,time\nfor _ in range(12):\n    sys.stdout.buffer.write(b'x'*1000); sys.stdout.flush(); time.sleep(0.25)\n"
    big = Member(stored="a", kind="file", size=12_000, ref=1)
    monkeypatch.setattr(external, "OUTPUT_RATE", 1000)      # 12,000 bytes: 12 s more than the archive's 1.5 s
    code, out, message = external._run("tool", [sys.executable, "-c", steady], fs, big)
    out.seek(0)
    assert code == 0 and out.read() == b"x" * 12_000        # 3 s of steady output: past 1.5 s, and not stopped
    out.close()
    silent = "import time\ntime.sleep(30)\n"
    # clocks stay below: these are deadlines on a real child process. Stopped as they should be, the calls take about
    # 2 and 3 s; 8 s is wide of that, and short of the 30 and 10 s the tools would run
    began = time.monotonic()
    with pytest.raises(ArchiveError, match="did not finish in time"):
        external._run("tool", [sys.executable, "-c", silent], fs, big)
    assert time.monotonic() - began < 8                     # stopped for writing nothing, not at the member's time
    # time is earned by what was written, not promised by the size the header declares: at 12,000 bytes a second
    # this tool's 4,000 a second fall behind, whatever size the archive claims for the member (a commit security
    # review of the first version: a crafted size bought unlimited time, and a trickle kept the tool alive)
    # The tool here writes for 10 s and is past its time from about 2.25 s on: it cannot end before it is seen to
    # be late. With 3 s of writing it ended 0.8 s after its time, and a look every second missed it about one run
    # in six on Windows 11 x64 (2026-12-03).
    monkeypatch.setattr(external, "OUTPUT_RATE", 12_000)
    trickle = steady.replace("range(12)", "range(40)")
    for claimed in (12_000, 1 << 60):
        began = time.monotonic()
        with pytest.raises(ArchiveError, match="did not finish in time"):
            external._run("tool", [sys.executable, "-c", trickle], fs,
                          Member(stored="a", kind="file", size=claimed, ref=1))
        assert time.monotonic() - began < 8
    assert external._allowed(external._deadline(fs), 1 << 62) == external.MAX_SECONDS   # never past the ceiling


def test_the_archive_is_fed_whole_and_its_handle_not_moved_meanwhile(monkeypatch, tmp_path):
    """The engineering review's D-517 (2026-12-15):
    - _run started the feed (seek(0), then reads) and then called _deadline, and every poll called it again, each a
      seek(0, 2) on the same handle: the feed could read b'' early and send the tool a cut-short archive. The
      deadline is worked out once, before the feed starts: no seek moves the handle while it is read;
    - the 7z copy bsdtar reads was a NamedTemporaryFile still open (Windows refuses to open it): closed first, and
      removed after;
    - a name 7-Zip or unrar would take for a wildcard or option was refused as "not installed", which extract()
      passes over silently, ending in advice to install a tool that is there."""
    import os
    import types

    from cdexp.archive import Member

    events = []

    class Watched(io.BytesIO):
        def seek(self, *args):
            events.append(("seek", args, threading.current_thread().name))
            return super().seek(*args)

        def read(self, *args):
            block = super().read(*args)
            events.append(("read", len(block), threading.current_thread().name))
            time.sleep(0.05)                    # a slow feed, over several polls
            return block

    monkeypatch.setattr(external, "COPY", 256 << 10)       # 24 slow reads: the feed spans several polls
    data = bytes(range(256)) * 4096 * 6          # 6 MiB
    fs = types.SimpleNamespace(fh=Watched(data), kind="zip")
    tool = "import sys; n = len(sys.stdin.buffer.read()); sys.stdout.write(str(n).rjust(20))"
    code, out, _message = external._run("tool", [sys.executable, "-c", tool], fs,
                                        Member(stored="a", kind="file", size=20, ref=1),
                                        feed=lambda sink: external._feed(fs.fh, sink))
    with out:
        out.seek(0)
        assert code == 0 and int(out.read()) == len(data)
    reads = [i for i, e in enumerate(events) if e[0] == "read"]
    assert not [e for e in events[reads[0]:reads[-1]] if e[0] == "seek" and e[1][1:] == (2,)], events[:8]

    seen = {}

    def fake_run(_tool, command, _fs, _member, feed=None):
        path = command[2]
        seen["path"] = path
        with open(path, "rb") as copy:
            seen["whole"] = copy.read() == data
        return 0, io.BytesIO(b"x"), ""

    monkeypatch.setattr(external, "_run", fake_run)
    monkeypatch.setattr(external, "bsdtar", lambda: "bsdtar")
    monkeypatch.setattr(external, "_crc_matches", lambda out, member: True)
    seven = types.SimpleNamespace(fh=io.BytesIO(data), kind="7z")
    external._extract(seven, Member(stored="m", kind="file", size=1, ref=1), "m")
    assert seen["whole"] and not os.path.exists(seen["path"])          # whole when read, gone after

    monkeypatch.setattr(external, "seven_zip", lambda: "7z")
    monkeypatch.setattr(external, "unrar", lambda: "unrar")
    for tool_extract in (external._extract_7zip, external._extract_unrar):
        with pytest.raises(ArchiveError) as refused:
            tool_extract(seven, Member(stored="*x", kind="file", size=1, ref=1), "*x")
        assert "not installed" not in str(refused.value) and "wildcard" in str(refused.value)


def test_a_member_bsdtar_cannot_read_names_7zip_when_none_is_installed(monkeypatch):
    """Windows x64's Azure VM (stock Windows 11, no 7-Zip): tar.exe skipped ppmd.7z's non-ASCII member, and the error
    named only tar.exe's own words. Where no 7-Zip is installed, it says 7-Zip reads it."""
    from cdexp.archive import external

    member = type("M", (), {"info": {"method": "PPMd"}, "size": 10})()
    fs = type("F", (), {"kind": "zip", "fh": io.BytesIO(b"x")})()
    monkeypatch.setattr(external, "bsdtar", lambda: "tar.exe")
    monkeypatch.setattr(external, "_run", lambda *a, **k: (1, io.BytesIO(), "tar.exe: Archive entry has empty or "
                                                                           "unreadable filename ... skipping"))
    monkeypatch.setattr(external, "seven_zip", lambda: None)
    with pytest.raises(ArchiveError, match="7-Zip \\(7zz or 7z on the PATH\\) reads it, and none is installed"):
        external._extract(fs, member, "docs/ä.txt")
    monkeypatch.setattr(external, "seven_zip", lambda: "/usr/bin/7zz")
    with pytest.raises(ArchiveError) as raised:
        external._extract(fs, member, "docs/ä.txt")
    assert "none is installed" not in str(raised.value)
