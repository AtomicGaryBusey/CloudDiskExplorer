"""Program execution evidence: Prefetch (cdexp/prefetch.py; cdexp prefetch) and UserAssist, Shimcache and Amcache
(cdexp/execution.py; cdexp execution), and their analyses.

Prefetch files are built here byte by byte from libscca's documentation of each version, with decoy values where
another version (or dissect.target's table) would look, and compressed with a small XPRESS Huffman encoder (every
symbol a 9-bit code), since neither dissect.util nor the standard library has one. Hives are written with
hivewriter."""

import codecs
import json
import struct
import types
import zlib

import pytest

import hivewriter as hw
from cdexp import cli, execution, files, ops, prefetch, xpress
from cdexp.analyses import winruns

NS = 1_000_000_000
EPOCH = 116_444_736_000_000_000
T0 = 133_000_000_000_000_000          # 2022-06-18T...: a FILETIME


def _iso(filetime):
    return cli._time_full((filetime - EPOCH) * 100)


# -- XPRESS Huffman, for MAM -----------------------------------------------------------------------------

class _Bits:
    def __init__(self):
        self.bits = []

    def put(self, value, count):
        self.bits += [(value >> (count - 1 - i)) & 1 for i in range(count)]

    def words(self, total):
        bits = self.bits + [0] * (16 * total - len(self.bits))
        out = bytearray()
        for i in range(0, len(bits), 16):
            out += struct.pack("<H", int("".join(map(str, bits[i:i + 16])), 2))
        return bytes(out)


def _xpress_huffman(data: bytes) -> bytes:
    """MS-XCA XPRESS Huffman with all 512 symbols 9 bits long (symbol n's code is n): literals and short matches,
    a fresh table every 64 KiB of output, padded as the decoder reads ahead."""
    out = bytearray()
    for block in range(0, len(data), 65536):
        end = min(len(data), block + 65536)
        bits, pos, last = _Bits(), block, {}
        while pos < end:
            key = data[pos:pos + 3]
            match = last.get(key)
            last[key] = pos
            length = 0
            if match is not None and pos - match >= 1:
                while length < 17 and pos + length < end and data[match + length] == data[pos + length]:
                    length += 1
            if length >= 3:
                offset = pos - match
                offset_bits = offset.bit_length() - 1
                bits.put(256 + (offset_bits << 4) + (length - 3), 9)
                bits.put(offset - (1 << offset_bits), offset_bits)
                pos += length
            else:
                bits.put(data[pos], 9)
                pos += 1
        used = len(bits.bits)
        out += bytes([0x99]) * 256 + bits.words(2 + (used - 1) // 16 if used else 2)
    return bytes(out)


def _mam(data: bytes, checksum=False) -> bytes:
    body = _xpress_huffman(data)
    if checksum:
        return b"MAM\x84" + struct.pack("<II", len(data), 0) + body
    return b"MAM\x04" + struct.pack("<I", len(data)) + body


def test_the_test_encoder_round_trips_through_cdexps_decoder():
    data = bytes(range(256)) * 300 + b"abcabcabcabc" * 9000          # past one 64 KiB block, with matches
    assert xpress.decompress(_xpress_huffman(data), len(data)) == data


# -- SCCA ------------------------------------------------------------------------------------------------

INFO = {17: 68, 23: 156, 26: 220, 30: 220, 31: 212}
VOLUME = {17: 40, 23: 104, 26: 104, 30: 96, 31: 96}


def _scca(version, name="NC.EXE", runs=(T0,), run_count=7, names=("\\DEVICE\\HARDDISKVOLUME1\\TOOLS\\NC.EXE",),
          volumes=(("\\DEVICE\\HARDDISKVOLUME1", 0x1C2D3E4F, T0 - 10 ** 15),), info_size=None, pf_hash=0x1A2B3C4D):
    info_size = info_size or INFO[version]
    metric_size = 20 if version == 17 else 32
    metrics_at = 84 + info_size
    names_at = metrics_at + len(names) * metric_size
    blob, metrics = b"", b""
    for text in names:
        raw = text.encode("utf-16-le")
        if version == 17:
            metrics += struct.pack("<5I", 0, 1, len(blob), len(text), 0x200)
        else:
            metrics += struct.pack("<6IQ", 0, 1, 1, len(blob), len(text), 0x200, 0)
        blob += raw + b"\0\0"
    volumes_at = names_at + len(blob)
    entries, paths = b"", b""
    table = len(volumes) * VOLUME[version]
    for path, serial, created in volumes:
        raw = path.encode("utf-16-le") + b"\0\0"
        entry = bytearray(VOLUME[version])
        struct.pack_into("<IIQI", entry, 0, table + len(paths), len(path), created, serial)
        entries += bytes(entry)
        paths += raw
    vol_blob = entries + paths
    total = volumes_at + len(vol_blob)
    header = bytearray(84)
    struct.pack_into("<I4sII", header, 0, version, b"SCCA", 0x11, total)
    header[16:16 + 2 * len(name)] = name.encode("utf-16-le")
    struct.pack_into("<II", header, 76, pf_hash, 0)
    info = bytearray(info_size)
    struct.pack_into("<9I", info, 0, metrics_at, len(names), 0, 0, names_at, len(blob), volumes_at, len(volumes),
                     len(vol_blob))
    if version == 17:
        struct.pack_into("<Q", info, 36, runs[0])
        struct.pack_into("<I", info, 60, run_count)
        struct.pack_into("<I", info, 44, 0xDEAD)          # where dissect.target reads the run count
    elif version == 23:
        struct.pack_into("<Q", info, 44, runs[0])
        struct.pack_into("<QQ", info, 52, T0 + 1, T0 + 2)     # unknown: not run times
        struct.pack_into("<I", info, 68, run_count)
    else:
        struct.pack_into(f"<{len(runs)}Q", info, 44, *runs)
        if info_size == 212:
            struct.pack_into("<III", info, 116, run_count, 1, 3)
        else:
            struct.pack_into("<IIII", info, 120, 0xDEAD, run_count, 2, 0)
    return bytes(header) + bytes(info) + metrics + blob + vol_blob


RUNS = tuple(T0 - n * 36_000_000_000 for n in range(8))      # an hour apart, most recent first


def test_version_17_windows_xp():
    pf = prefetch.parse(_scca(17))
    assert (pf.version, pf.executable, pf.prefetch_hash, pf.run_count) == (17, "NC.EXE", "1A2B3C4D", 7)
    assert pf.run_times_ns == [(T0 - EPOCH) * 100]          # all 8 bytes of the FILETIME
    assert pf.files == ["\\DEVICE\\HARDDISKVOLUME1\\TOOLS\\NC.EXE"] and pf.files_total == 1
    volume, = pf.volumes
    assert (volume.device_path, volume.serial) == ("\\DEVICE\\HARDDISKVOLUME1", "1C2D-3E4F")
    assert volume.created_ns == (T0 - 10 ** 15 - EPOCH) * 100 and not pf.compressed


def test_version_23_has_one_run_time():
    pf = prefetch.parse(_scca(23, run_count=12))
    assert pf.run_count == 12 and pf.run_times_ns == [(T0 - EPOCH) * 100]


def test_version_26_windows_8_has_eight_run_times():
    pf = prefetch.parse(_scca(26, runs=RUNS, run_count=31))
    assert pf.version == 26 and pf.run_count == 31
    assert [cli._time_full(ns) for ns in pf.run_times_ns] == [_iso(t) for t in RUNS]


def test_version_26_with_fewer_runs_than_eight():
    pf = prefetch.parse(_scca(26, runs=RUNS[:3], run_count=3))
    assert len(pf.run_times_ns) == 3 and pf.run_count == 3


@pytest.mark.parametrize("version,info_size", [(30, 220), (30, 212), (31, 212)])
def test_version_30_and_31_layouts(version, info_size):
    pf = prefetch.parse(_scca(version, runs=RUNS, run_count=42, info_size=info_size))
    assert pf.run_count == 42 and len(pf.run_times_ns) == 8


@pytest.mark.parametrize("checksum", [False, True])
def test_mam_compressed_version_30(checksum):
    names = tuple(f"\\VOLUME{{01d2-x}}\\WINDOWS\\SYSTEM32\\LIB{n:04}.DLL" for n in range(900))   # > 64 KiB
    raw = _scca(30, name="TOR.EXE", runs=RUNS, run_count=9, names=names, info_size=212)
    assert len(raw) > 65536
    pf = prefetch.parse(_mam(raw, checksum))
    assert pf.compressed and pf.executable == "TOR.EXE" and pf.run_count == 9
    assert pf.files_total == 900 and pf.files[-1].endswith("LIB0899.DLL")


def test_files_are_capped(monkeypatch):
    monkeypatch.setattr(prefetch, "MAX_FILES", 2)
    pf = prefetch.parse(_scca(23, names=("A", "B", "C")))
    assert pf.files == ["A", "B"] and pf.files_total == 3 and "first 2" in pf.notes[0]


def _hostile():
    good = _scca(30, runs=RUNS)
    yield b""
    yield b"MAM\x04"
    yield b"MAM\x04" + struct.pack("<I", 1 << 30) + bytes(300)      # says 1 GiB
    yield b"MAM\x04" + struct.pack("<I", 1000) + bytes(10)           # truncated table
    yield b"MAM\x04" + struct.pack("<I", 1000) + bytes(300)          # all-zero code lengths
    yield _mam(good)[:200]
    yield good[:90]
    yield struct.pack("<I", 99) + good[4:]                           # unknown version
    yield good[:84 + 220]                                            # nothing after the file information
    damaged = bytearray(good)
    struct.pack_into("<I", damaged, 84 + 4, 0xFFFFFFFF)              # file metrics count
    yield bytes(damaged)
    damaged = bytearray(good)
    struct.pack_into("<I", damaged, 84 + 28, 0xFFFFFFF)              # volume count
    yield bytes(damaged)
    damaged = bytearray(good)
    struct.pack_into("<I", damaged, 84 + 24, 0xFFFFFFF0)             # volumes offset
    yield bytes(damaged)
    damaged = bytearray(good)
    struct.pack_into("<I", damaged, 84 + 16, len(good) - 4)          # names offset near the end
    yield bytes(damaged)


@pytest.mark.parametrize("data", list(_hostile()))
def test_damaged_and_hostile_prefetch_never_raises_anything_else(data):
    try:
        pf = prefetch.parse(data)
    except prefetch.PrefetchError:
        return
    assert pf.notes          # read, and what could not be is said


# -- the prefetch command over an index -----------------------------------------------------------------

def _index(tmp_path, contents):
    from cdexp.index import Index

    index = Index(tmp_path / f"x-{len(list(tmp_path.iterdir()))}.sqlite")
    blank = (None,) * 7
    rows, dirs = [], {"/"}
    for path in contents:
        parts = path.split("/")
        for i in range(2, len(parts)):
            dirs.add("/".join(parts[:i]))
    for d in sorted(dirs):
        parent = d.rsplit("/", 1)[0] or "/" if d != "/" else None
        rows.append((d, parent, d.rsplit("/", 1)[-1], "dir", 0, len(rows) + 5, 0, *blank))
    for path, data in contents.items():
        rows.append((path, path.rsplit("/", 1)[0], path.rsplit("/", 1)[-1], "file", len(data), len(rows) + 5, 0,
                     *blank))
    index._insert(rows)
    index._finish({"fs_type": "ntfs"})
    index.db.row_factory = __import__("sqlite3").Row
    return index


def _session(tmp_path, monkeypatch, contents):
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    return types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=True, disk=None,
                                 volume=types.SimpleNamespace(fs_type="ntfs", label="0"))


def test_the_prefetch_command(tmp_path, monkeypatch):
    contents = {"/Windows/Prefetch/NC.EXE-1A2B3C4D.pf": _scca(17),
                "/Windows/Prefetch/TOR.EXE-00000001.pf": _mam(_scca(30, name="TOR.EXE", runs=RUNS, info_size=212)),
                "/Windows/Prefetch/BAD.EXE-00000002.pf": b"MAM\x04junk",
                "/Windows/Prefetch/Layout.ini": b"x"}
    session = _session(tmp_path, monkeypatch, contents)
    result = ops.run_prefetch(session, types.SimpleNamespace(path=None), lambda m: None)
    found = {r["executable"]: r for r in result.rows}
    assert set(found) == {"NC.EXE", "TOR.EXE"} and result.summary == {"files": 3, "unreadable": 1}
    tor = found["TOR.EXE"]
    assert tor["compressed"] and tor["last_run"] == _iso(RUNS[0]) and len(tor["run_times"]) == 8
    assert tor["volumes"] == [{"serial": "1C2D-3E4F", "created": _iso(T0 - 10 ** 15),
                               "device_path": "\\DEVICE\\HARDDISKVOLUME1"}]
    assert any("BAD.EXE" in n for n in result.notes)
    csv = "".join(result.renderers["csv"]([tor], {}))
    header, row = list(__import__("csv").reader(csv.splitlines()))
    cell = dict(zip(header, row))
    assert json.loads(cell["run_times"])[0] == _iso(RUNS[0]) and json.loads(cell["volumes"])[0]["serial"] == "1C2D-3E4F"
    assert json.loads("".join(result.renderers["json"]([tor], {})))["run_count"] == 7
    one = ops.run_prefetch(session, types.SimpleNamespace(path=["/windows/prefetch/nc.exe-1a2b3c4d.pf"]),
                           lambda m: None)
    assert [r["executable"] for r in one.rows] == ["NC.EXE"]
    read = []
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: read.append(row["path"]) or iter([contents[row["path"]]]))
    named = ops.run_prefetch(session, types.SimpleNamespace(path=None, names=["tor*", "BAD.exe"]), lambda m: None)
    assert [r["executable"] for r in named.rows] == ["TOR.EXE"]          # BAD.EXE was picked, and does not parse
    assert sorted(read) == ["/Windows/Prefetch/BAD.EXE-00000002.pf", "/Windows/Prefetch/TOR.EXE-00000001.pf"]
    assert any("1 other file(s) not read" in n for n in named.notes)     # the round 17 ask: NC.EXE never read
    said = []
    list(ops.run_prefetch(session, types.SimpleNamespace(path=None), said.append).rows)
    assert said[1:] == ["read 1 of 3 prefetch files", "read 2 of 3 prefetch files"]   # each file (round 22)


def test_prefetch_counts_its_files_unless_asked_to_list_them(tmp_path, monkeypatch):
    """The cdexp MCP server's round 14: every row carried its whole files list (14 Hacking Case rows came to about
    40 KB). files_total counts them; --files lists them."""
    session = _session(tmp_path, monkeypatch, {"/Windows/Prefetch/NC.EXE-1A2B3C4D.pf": _scca(17)})
    (row,) = ops.run_prefetch(session, types.SimpleNamespace(path=None), lambda m: None).rows
    assert row["files"] is None and row["files_total"] > 0
    (row,) = ops.run_prefetch(session, types.SimpleNamespace(path=None, files=True), lambda m: None).rows
    assert row["files"] and len(row["files"]) == row["files_total"]


def test_prefetch_gives_the_executable_path_and_what_one_run_alone_loaded(tmp_path, monkeypatch):
    """The MCP server's round r1110, item 6: 15 RUNDLL32.EXE rows on the Hacking Case, one path among them, could not
    be told apart. executable_path is the program's own path among the files it loaded (the header has only its name,
    cut at 29 characters); loaded_only_here what a run loaded that no other prefetch file of that name did, for
    rundll32.exe the DLL or applet it ran (there: desk.cpl, ncpa.cpl, appwiz.cpl)."""
    exe, common = "\\DEVICE\\HARDDISKVOLUME1\\WINDOWS\\SYSTEM32\\RUNDLL32.EXE", "\\DEVICE\\HARDDISKVOLUME1\\NTDLL.DLL"
    desk, ncpa = "\\DEVICE\\HARDDISKVOLUME1\\WINDOWS\\SYSTEM32\\DESK.CPL", "\\DEVICE\\HARDDISKVOLUME1\\NCPA.CPL"
    long_name = "A_VERY_LONG_INSTALLER_NAME_01.EXE"           # 33 characters: the header keeps 29
    contents = {"/Windows/Prefetch/RUNDLL32.EXE-00000001.pf": _scca(17, "RUNDLL32.EXE", names=(common, exe, desk),
                                                                   pf_hash=1),
                "/Windows/Prefetch/RUNDLL32.EXE-00000002.pf": _scca(17, "RUNDLL32.EXE", names=(exe, common, ncpa, ncpa),
                                                                   pf_hash=2),
                "/Windows/Prefetch/INSTALLER.EXE-00000003.pf": _scca(17, long_name[:29],
                                                                    names=("\\X\\" + long_name,), pf_hash=3),
                "/Windows/Prefetch/LSASS.EXE-00000004.pf": _scca(17, "LSASS.EXE", names=(common,), pf_hash=4)}
    rows = {r["prefetch_hash"]: r for r in ops.run_prefetch(_session(tmp_path, monkeypatch, contents),
                                                            types.SimpleNamespace(path=None), lambda m: None).rows}
    assert rows["00000001"]["executable_path"] == rows["00000002"]["executable_path"] == exe
    assert rows["00000001"]["loaded_only_here"] == [desk] and rows["00000002"]["loaded_only_here"] == [ncpa]
    assert rows["00000003"]["executable_path"] == "\\X\\" + long_name and rows["00000003"]["loaded_only_here"] is None
    lsass = rows["00000004"]
    assert lsass["executable_path"] is None and "not among the files it loaded" in lsass["note"]
    # The MCP server's round r1203: the device split from the path, and its serial from the file's volume list, so the
    # path can be matched to a volume
    one = rows["00000001"]
    assert one["executable_volume"] == "\\DEVICE\\HARDDISKVOLUME1" and one["executable_volume_serial"] == "1C2D-3E4F"
    assert one["executable_relative"] == "\\WINDOWS\\SYSTEM32\\RUNDLL32.EXE"
    assert rows["00000003"]["executable_volume"] is None and rows["00000003"]["executable_relative"] == "\\X\\" + long_name
    assert lsass["executable_volume"] is None and lsass["executable_relative"] is None

    # Every file is read before the first row, to compare them; a cancel still gives the rows read before it
    from cdexp.gui.jobs import Cancelled

    def log(message):
        if message.startswith("read 2 of"):
            raise Cancelled()
    kept, rows = [], ops.run_prefetch(_session(tmp_path, monkeypatch, contents), types.SimpleNamespace(path=None),
                                      log).rows
    with pytest.raises(Cancelled):
        for row in rows:
            kept.append(row)
    assert len(kept) == 2


# -- UserAssist ------------------------------------------------------------------------------------------

UA7 = "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}"
UAXP = "{75048700-EF1F-11D0-9888-006097DEACF9}"


def _v5(count, focus, focus_ms, last):
    data = bytearray(72)
    struct.pack_into("<III", data, 4, count, focus, focus_ms)
    struct.pack_into("<Q", data, 60, last)
    return bytes(data)


def _ntuser(xp=False):
    root = hw.Key("ROOT")
    ua = root.key("Software").key("Microsoft").key("Windows").key("CurrentVersion").key("Explorer") \
        .key("UserAssist")
    if xp:
        count = ua.key(UAXP).key("Count", T0)
        count.value(codecs.encode("UEME_RUNPATH:C:\\Program Files\\Ethereal\\ethereal.exe", "rot-13"), hw.REG_BINARY,
                    struct.pack("<IIQ", 3, 5 + 4, T0))
        count.value(codecs.encode("UEME_CTLSESSION", "rot-13"), hw.REG_BINARY, struct.pack("<II", 1, 2))
    else:
        count = ua.key(UA7).key("Count", T0)
        count.value(codecs.encode("C:\\Tools\\nc.exe", "rot-13"), hw.REG_BINARY, _v5(3, 4, 65000, T0))
        count.value(codecs.encode("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\cmd.exe", "rot-13"), hw.REG_BINARY,
                    _v5(1, 0, 0, 0))
    return hw.hive(root)


def _open(data):
    from cdexp import registry

    return registry.open_hive(data)[0]


def test_userassist_windows_7_and_xp():
    entries, notes = execution.userassist(_open(_ntuser()))
    nc = next(e for e in entries if e["path"] == "C:\\Tools\\nc.exe")
    assert (nc["run_count"], nc["focus_count"], nc["focus_time_ms"]) == (3, 4, 65000)
    assert nc["last_run"] == (T0 - EPOCH) * 100 and nc["key"].endswith(f"{UA7}\\Count") and not notes
    assert next(e for e in entries if e["path"].endswith("cmd.exe"))["last_run"] is None
    xp, _ = execution.userassist(_open(_ntuser(xp=True)))
    assert [(e["path"], e["run_count"], e["format"]) for e in xp] == [
        ("UEME_RUNPATH:C:\\Program Files\\Ethereal\\ethereal.exe", 4, "version 3")]      # 9 stored, less 5
    # the stored count beside it, and the note says what was taken off (the MCP server's round r1218: whether the 5
    # had been taken off could not be told from the row); under 5 it is given as stored and said not to be relied on
    from cdexp import ops

    assert xp[0]["stored_count"] == 9
    assert ops._userassist_count_note(xp[0]) == \
        "version 3: run_count is the stored count, 9, less the 5 Windows starts it at"
    low = execution.userassist_value(struct.pack("<IIQ", 1, 3, 0))
    assert low["run_count"] is None and low["stored_count"] == 3
    assert "the stored count is 3, under the 5" in ops._userassist_count_note(low)
    assert ops._userassist_count_note(nc) is None


# -- Shimcache -------------------------------------------------------------------------------------------

def _win10_cache(paths, header=0x34):
    out = bytearray(header)
    struct.pack_into("<I", out, 0, header)
    for n, path in enumerate(paths):
        raw = path.encode("utf-16-le")
        body = struct.pack("<H", len(raw)) + raw + struct.pack("<QI", T0 - n * NS, 4) + b"blob"
        out += b"10ts" + struct.pack("<II", zlib.crc32(body), len(body)) + body
    return bytes(out)


def _xp_cache(paths, lru):
    out = bytearray(0x190)
    struct.pack_into("<III", out, 0, 0xDEADBEEF, 0, len(paths))
    struct.pack_into(f"<{len(lru)}i", out, 0x10, *lru)
    for n, path in enumerate(paths):
        entry = bytearray(552)
        raw = path.encode("utf-16-le")
        entry[:len(raw)] = raw
        struct.pack_into("<QQQ", entry, 528, T0 + n, 1000 + n, T0 + 99)
        out += entry
    return bytes(out)


def _win7_cache(paths, wide):
    size = 48 if wide else 32
    out = bytearray(0x80)
    struct.pack_into("<II", out, 0, 0xBADC0FEE, len(paths))
    table = bytearray()
    strings = bytearray()
    base = 0x80 + size * len(paths)
    for n, path in enumerate(paths):
        raw = path.encode("utf-16-le")
        entry = bytearray(size)
        if wide:
            struct.pack_into("<HHIQQ", entry, 0, len(raw), len(raw) + 2, 0, base + len(strings), T0 + n)
        else:
            struct.pack_into("<HHIQ", entry, 0, len(raw), len(raw) + 2, base + len(strings), T0 + n)
        table += entry
        strings += raw + b"\0\0"
    return bytes(out + table + strings)


def _win8_cache(paths, magic=b"10ts"):
    out = bytearray(0x80)
    struct.pack_into("<I", out, 0, 0x80)
    for n, path in enumerate(paths):
        raw = path.encode("utf-16-le")
        body = struct.pack("<H", len(raw)) + raw + struct.pack("<H", 0) + struct.pack("<IIQI", 0, 0, T0 + n, 0)
        out += magic + struct.pack("<II", zlib.crc32(body), len(body)) + body
    return bytes(out)


def test_shimcache_windows_10_keeps_its_order():
    what, entries = execution.shimcache(_win10_cache(["C:\\b.exe", "C:\\a.exe", "C:\\c.exe"]))
    assert what == "Windows 10/11"
    assert [(e["position"], e["path"]) for e in entries] == [(0, "C:\\b.exe"), (1, "C:\\a.exe"), (2, "C:\\c.exe")]
    assert entries[1]["last_modified"] == (T0 - NS - EPOCH) * 100
    assert execution.shimcache(_win10_cache(["C:\\x.exe"], header=0x30))[1][0]["path"] == "C:\\x.exe"


def test_shimcache_xp_in_lru_order():
    what, entries = execution.shimcache(_xp_cache(["C:\\one.exe", "C:\\two.exe", "C:\\three.exe"], [2, 0, 1]))
    assert what == "Windows XP (32-bit)"
    assert [e["path"] for e in entries] == ["C:\\three.exe", "C:\\one.exe", "C:\\two.exe"]
    assert entries[0]["size"] == 1002 and entries[0]["last_modified"] == (T0 + 2 - EPOCH) * 100


def test_shimcache_xp_entry_with_its_first_character_zeroed_keeps_its_name():
    """The MCP server's round r1218: two Hacking Case rows had an empty path. Their slots held "\\??\\C:\\Program
    Files\\WinPcap\\npf_mgm.exe" and daemon_mgm.exe with the first backslash zeroed and no time or size: the name is
    read after it, and the note says so. An all-zero slot stays empty."""
    cache = bytearray(_xp_cache(["\\??\\C:\\WinPcap\\npf_mgm.exe", "C:\\ok.exe", ""], [0, 1, 2]))
    first = 0x190
    cache[first:first + 2] = b"\0\0"                       # the leading backslash zeroed
    cache[first + 528:first + 552] = bytes(24)               # and no times or size
    _, entries = execution.shimcache(bytes(cache))
    assert entries[0]["path"] == "??\\C:\\WinPcap\\npf_mgm.exe"
    assert entries[0]["note"] == ("its first character is zero, the rest of the name read after it, and no time or "
                                  "size is recorded")
    assert entries[1]["path"] == "C:\\ok.exe" and entries[1]["note"] is None
    assert entries[2]["path"] == "" and entries[2]["note"] is None


@pytest.mark.parametrize("wide", [True, False])
def test_shimcache_windows_7_both_widths(wide):
    what, entries = execution.shimcache(_win7_cache(["C:\\p.exe", "D:\\q.exe"], wide))
    assert what == f"Windows 7 ({64 if wide else 32}-bit)"
    assert [e["path"] for e in entries] == ["C:\\p.exe", "D:\\q.exe"]
    assert entries[1]["last_modified"] == (T0 + 1 - EPOCH) * 100


@pytest.mark.parametrize("magic,what", [(b"00ts", "Windows 8.0"), (b"10ts", "Windows 8.1")])
def test_shimcache_windows_8(magic, what):
    found, entries = execution.shimcache(_win8_cache(["C:\\w.exe"], magic))
    assert found == what and entries[0]["path"] == "C:\\w.exe"


def test_shimcache_crc_mismatch_is_said():
    data = bytearray(_win10_cache(["C:\\a.exe"]))
    data[-1] ^= 1
    assert execution.shimcache(bytes(data))[1][0]["note"] == "CRC32 mismatch"


@pytest.mark.parametrize("data", [b"", b"\xef\xbe\xad\xde" + bytes(8), struct.pack("<II", 0xDEADBEEF, 0) +
                                  struct.pack("<I", 5000), struct.pack("<II", 0xBADC0FEE, 10 ** 6),
                                  struct.pack("<II", 0xBADC0FEE, 3) + bytes(200), b"\x34" + bytes(51) + b"10ts" +
                                  struct.pack("<II", 0, 10 ** 9), _win10_cache(["C:\\a"])[:70], b"nothing known" * 20,
                                  _win7_cache(["C:\\p.exe"], True)[:0x80 + 48]])
def test_damaged_shimcache_never_raises_anything_else(data):
    try:
        execution.shimcache(data)
    except execution.ExecutionError:
        pass


# -- Amcache ---------------------------------------------------------------------------------------------

SHA1 = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"


def _amcache():
    root = hw.Key("ROOT")
    inv = root.key("Root").key("InventoryApplicationFile")
    nc = inv.key("nc.exe|5d3e1a2b3c4d5e6f", T0)
    nc.value("LowerCaseLongPath", hw.REG_SZ, "c:\\tools\\nc.exe").value("FileId", hw.REG_SZ, "0000" + SHA1)
    nc.value("Size", 11, struct.pack("<Q", 59392)).value("LinkDate", hw.REG_SZ, "12/30/2004 23:01:45")
    nc.value("ProductName", hw.REG_SZ, "netcat")
    old = root.subkeys[0].key("File").key("{11111111-2222-3333-4444-555555555555}").key("0001", T0 + NS)
    old.value("15", hw.REG_SZ, "C:\\Old\\tool.exe").value("101", hw.REG_SZ, "0000" + SHA1)
    old.value("6", hw.REG_DWORD, 4096).value("f", hw.REG_DWORD, 1104447705)
    return hw.hive(root)


def test_amcache_both_layouts():
    found, notes = execution.amcache(_open(_amcache()))
    new, old = found
    assert (new["path"], new["sha1"], new["size"], new["link_date"]) == \
        ("c:\\tools\\nc.exe", SHA1, 59392, "12/30/2004 23:01:45")
    assert new["written"] == (T0 - EPOCH) * 100 and new["product"] == "netcat" and not notes
    assert (old["path"], old["sha1"], old["size"], old["link_date"]) == \
        ("C:\\Old\\tool.exe", SHA1, 4096, "2004-12-30T23:01:45Z")
    assert old["key"] == "Root\\File\\{11111111-2222-3333-4444-555555555555}\\0001"


def test_amcache_of_another_hive_says_so():
    found, notes = execution.amcache(_open(_ntuser()))
    assert found == [] and "not an Amcache.hve" in notes[0]


# -- the execution command over an index ----------------------------------------------------------------

def _system(cache, xp=False):
    root = hw.Key("SYSTEM")
    root.key("Select").value("Current", hw.REG_DWORD, 2)
    root.key("ControlSet001").key("Control").key("Session Manager").key("AppCompatCache") \
        .value("AppCompatCache", hw.REG_BINARY, _win10_cache(["C:\\stale.exe"]))      # not the current set
    sm = root.key("ControlSet002").key("Control").key("Session Manager")
    sm.key("AppCompatibility" if xp else "AppCompatCache").value("AppCompatCache", hw.REG_BINARY, cache)
    return hw.hive(root)


SID = "S-1-5-21-1922950831-2885433235-3376031405-1001"


def _bam_entry(when, packaged):
    """A BAM value as Windows 11 (build 26200) writes it, seen in a VM: FILETIME, 8 zero bytes, 1 for a packaged app
    (0 for a path), 2."""
    return struct.pack("<QQII", when, 0, 1 if packaged else 0, 2)


def _bam_system():
    root = hw.Key("SYSTEM")
    root.key("Select").value("Current", hw.REG_DWORD, 1)
    services = root.key("ControlSet001").key("Services")
    bam = services.key("bam")
    user = bam.key("State").key("UserSettings").key(SID)
    user.value("Version", hw.REG_DWORD, 1)
    user.value("SequenceNumber", hw.REG_DWORD, 5)
    user.value("\\Device\\HarddiskVolume4\\Tools\\nc.exe", hw.REG_BINARY, _bam_entry(T0, False))
    user.value("Microsoft.WindowsCalculator_8wekyb3d8bbwe", hw.REG_BINARY, _bam_entry(T0 + NS, True))
    user.value("\\Device\\HarddiskVolume4\\short.exe", hw.REG_BINARY, b"\1\2\3")              # damaged: said
    old = bam.key("UserSettings").key("S-1-5-18")                             # Windows 10 1709-1803
    old.value("\\Device\\HarddiskVolume2\\Windows\\old.exe", hw.REG_BINARY, struct.pack("<QQ", T0 + 2 * NS, 0))
    services.key("dam").key("State").key("UserSettings").key(SID) \
        .value("\\Device\\HarddiskVolume4\\Windows\\explorer.exe", hw.REG_BINARY, _bam_entry(T0 + 3 * NS, False))
    return hw.hive(root)


def test_bam_and_dam_both_layouts():
    from cdexp import registry

    hive = registry.open_hive(_bam_system())[0]
    entries, notes = execution.bam(hive)
    assert [(e["service"], e["sid"], e["path"], e["packaged"]) for e in entries] == [
        ("BAM", SID, "\\Device\\HarddiskVolume4\\Tools\\nc.exe", False),
        ("BAM", SID, "Microsoft.WindowsCalculator_8wekyb3d8bbwe", True),
        ("BAM", "S-1-5-18", "\\Device\\HarddiskVolume2\\Windows\\old.exe", False),
        ("DAM", SID, "\\Device\\HarddiskVolume4\\Windows\\explorer.exe", False)]
    assert entries[0]["last_run"] == (T0 - EPOCH) * 100 and entries[1]["last_run"] == (T0 + NS - EPOCH) * 100
    assert entries[0]["key"] == f"ControlSet001\\Services\\bam\\State\\UserSettings\\{SID}"
    assert notes == [f"ControlSet001\\Services\\bam\\State\\UserSettings\\{SID}: value "
                     "'\\\\Device\\\\HarddiskVolume4\\\\short.exe' is not a BAM entry"]
    assert execution.bam(registry.open_hive(_system(_win10_cache(["C:\\x.exe"])))[0]) == (
        [], ["no BAM key in ControlSet002 (Windows 10 1709 and later keep one)"])


def test_the_bam_source(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {"/Windows/System32/config/SYSTEM": _bam_system()})
    result = ops.run_execution(session, types.SimpleNamespace(sources=["bam"]), lambda m: None)
    found = list(result.rows)
    assert result.summary == {"bam": 4, "problems": 1}
    calc = next(r for r in found if "Calculator" in r["path"])
    assert calc["user"] == SID and calc["time_is"] == "last run" and calc["time"] == _iso(T0 + NS)
    assert calc["note"] == "a packaged app" and calc["artifact"] == "/Windows/System32/config/SYSTEM"
    assert next(r for r in found if r["path"].endswith("explorer.exe"))["note"] == "DAM (Desktop Activity Moderator)"


def test_the_execution_command(tmp_path, monkeypatch):
    contents = {"/Documents and Settings/Mr. Evil/NTUSER.DAT": _ntuser(xp=True),
                "/Users/borch/NTUSER.DAT": _ntuser(),
                "/Users/broken/NTUSER.DAT": b"regf" + bytes(100),
                "/WINDOWS/system32/config/system": _system(_xp_cache(["C:\\a.exe", "C:\\b.exe"], [1, 0]), xp=True),
                "/Windows/AppCompat/Programs/Amcache.hve": _amcache()}
    session = _session(tmp_path, monkeypatch, contents)
    result = ops.run_execution(session, types.SimpleNamespace(sources=None), lambda m: None)
    found = list(result.rows)
    assert result.summary == {"userassist": 3, "shimcache": 2, "amcache": 2, "bam": 0, "recentfilecache": 0,
                              "problems": 2}   # XP: no BAM
    evil = next(r for r in found if r["user"] == "Mr. Evil")
    assert evil["run_count"] == 4 and evil["time_is"] == "last run" and evil["time"] == _iso(T0)
    shim = [r for r in found if r["source"] == "shimcache"]
    assert [(r["position"], r["path"]) for r in shim] == [(0, "C:\\b.exe"), (1, "C:\\a.exe")]
    assert shim[0]["key"] == "ControlSet002\\Control\\Session Manager\\AppCompatibility\\AppCompatCache"
    assert shim[0]["time_is"] == "file last modified" and "Windows XP" in shim[0]["note"]
    amc = next(r for r in found if r["source"] == "amcache" and r["path"] == "c:\\tools\\nc.exe")
    assert amc["sha1"] == SHA1 and amc["time_is"] == "key written"
    assert any("/Users/broken/NTUSER.DAT" in n for n in result.notes)
    assert "".join(result.renderers["csv"]([amc], {})).startswith("source,path,time,time_is,")
    assert not any("no Amcache.hve" in n for n in result.notes)
    del contents["/Windows/AppCompat/Programs/Amcache.hve"]
    contents["/Windows/AppCompat/Programs/RecentFileCache.bcf"] = b"\xfe\xff\xee\xff"
    (tmp_path / "w7").mkdir()
    win7 = ops.run_execution(_session(tmp_path / "w7", monkeypatch, contents), types.SimpleNamespace(sources=["amcache"]),
                             lambda m: None)
    assert list(win7.rows) == [] and win7.summary == {"amcache": 0, "problems": 0, "no_rows": "not found"}    # round 17
    assert any("no Amcache.hve" in n and "RecentFileCache.bcf is here" in n for n in win7.notes)
    only = ops.run_execution(session, types.SimpleNamespace(sources=["shimcache"]), lambda m: None)
    assert {r["source"] for r in only.rows} == {"shimcache"} and set(only.summary) == {"shimcache", "problems"}


def test_cli_and_gui_registration():
    from cdexp.gui import analysis, server

    args = cli.build_parser().parse_args(["execution", "--source", "amcache", "--source", "userassist", "d"])
    assert args.sources == ["amcache", "userassist"] and args.func is cli.cmd_execution
    args = cli.build_parser().parse_args(["prefetch", "--format", "json", "d", "/Windows/Prefetch/X.pf"])
    assert args.path == ["/Windows/Prefetch/X.pf"] and args.func is cli.cmd_prefetch
    assert analysis.KINDS["prefetch"][0] is None and analysis.KINDS["execution"][0] is None
    assert {"prefetch", "execution", "prefetch-names"} <= set(server.FEATURES)
    assert cli.build_parser().parse_args(["prefetch", "--name", "a*", "--name", "b", "d"]).names == ["a*", "b"]
    assert analysis.Analyses._options("prefetch", {"name": "eraser*"}).names == ["eraser*"]
    assert analysis.Analyses._options("prefetch", {"name": ["a", "b"]}).names == ["a", "b"]
    assert analysis.Analyses._options("prefetch", {}).names is None
    opts = analysis.Analyses._options("execution", {"sources": ["amcache"]})
    assert opts.sources == ["amcache"]
    with pytest.raises(Exception):
        analysis.Analyses._options("execution", {"sources": ["bogus"]})
    assert analysis.Analyses._options("prefetch", {"path": "/x"}).path == ["/x"]


def test_a_program_run_from_another_volume_is_said_not_given_a_path():
    """The MCP server's round r1112 (the Hacking Case's two installers run from a CD): the prefetch file names one
    volume, every file it lists is there, and the program's own is not among them. There is no CD path in the file
    to give: the note says it may have been started from another volume, and (round r1218) that a program on this
    volume can be missing from its own list too, so where it ran from is not known from the file."""
    def parsed(names):
        return prefetch.parse(_scca(17, name="CAIN25B45.EXE", names=names))

    on_disk = ("\\DEVICE\\HARDDISKVOLUME1\\WINDOWS\\SYSTEM32\\NTDLL.DLL",
               "\\DEVICE\\HARDDISKVOLUME1\\WINDOWS\\SYSTEM32\\KERNEL32.DLL")
    path, note = prefetch.executable_path(parsed(on_disk))
    assert path is None and "may have been started from another volume" in note and "likely" not in note
    assert "\\DEVICE\\HARDDISKVOLUME1" in note and "where it ran from is not known from this file" in note
    # a file on a volume the prefetch file does not name: nothing is inferred
    path, note = prefetch.executable_path(parsed(on_disk + ("\\DEVICE\\CDROM0\\README.TXT",)))
    assert path is None and note == "the executable's own path is not among the files it loaded"
    # and the path, when it is there, wherever it is
    path, note = prefetch.executable_path(parsed(on_disk + ("\\DEVICE\\CDROM0\\CAIN25B45.EXE",)))
    assert path == "\\DEVICE\\CDROM0\\CAIN25B45.EXE" and note is None


def test_prefetch_list_names_the_programs_and_reads_no_file(tmp_path, monkeypatch):
    """The MCP server's rounds to r1113: a whole read of Windows 10's Prefetch folder was refused for its cost, and
    the runs guessed --name patterns. --list gives which programs have a prefetch file from the index alone."""
    contents = {"/Windows/Prefetch/RUNDLL32.EXE-00000001.pf": _scca(17, "RUNDLL32.EXE"),
                "/Windows/Prefetch/NETSH.EXE-0A1B2C3D.pf": _scca(17, "NETSH.EXE"),
                "/Windows/Prefetch/odd name.pf": b"not a prefetch file"}
    session = _session(tmp_path, monkeypatch, contents)

    def refuse(*args, **kwargs):
        raise AssertionError("a file was read")
    monkeypatch.setattr(files, "stream", refuse)
    monkeypatch.setattr(files, "open_entry", refuse)
    result = ops.run_prefetch(session, types.SimpleNamespace(path=None, list_only=True), lambda m: None)
    rows = list(result.rows)
    assert [(r["executable"], r["prefetch_hash"]) for r in rows] == [
        ("NETSH.EXE", "0A1B2C3D"), ("RUNDLL32.EXE", "00000001"), ("odd name", None)]
    assert set(rows[0]) == set(ops.PREFETCH_LIST_COLUMNS) and rows[0]["file"] == "/Windows/Prefetch/NETSH.EXE-0A1B2C3D.pf"
    assert result.summary == {"files": 3, "listed_only": True} and "none read" in result.notes[0]
    only = ops.run_prefetch(session, types.SimpleNamespace(path=None, list_only=True, names=["net*"]), lambda m: None)
    assert [r["executable"] for r in only.rows] == ["NETSH.EXE"] and only.summary["skipped_by_name"] == 2
    from cdexp.gui import analysis
    from cdexp.gui.state import ApiError

    assert analysis.Analyses._options("prefetch", {"list": True}).list_only is True
    for bad in ({"list": "yes"}, {"list": True, "files": True}):
        with pytest.raises(ApiError):
            analysis.Analyses._options("prefetch", bad)
    args = cli.build_parser().parse_args(["prefetch", "disk", "--list"])
    assert args.list_only is True
    # The MCP server's round r1203: --run-counts reads each file for its run count and last run, the rows staying a
    # list's; a file that is not read says why
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    counted = ops.run_prefetch(session, types.SimpleNamespace(path=None, list_only=True, run_counts=True),
                               lambda m: None)
    rows = list(counted.rows)
    assert [(r["executable"], r["run_count"]) for r in rows] == [("NETSH.EXE", 7), ("RUNDLL32.EXE", 7),
                                                                 ("odd name", None)]
    assert rows[0]["last_run"] is not None and rows[2]["note"].startswith("not read")
    assert counted.summary == {"files": 3, "listed_only": False, "unreadable": 1}
    assert analysis.Analyses._options("prefetch", {"list": True, "run_counts": True}).run_counts is True
    with pytest.raises(ApiError, match="run_counts adds run counts to list"):
        analysis.Analyses._options("prefetch", {"run_counts": True})
    with pytest.raises(SystemExit, match="--run-counts adds"):
        cli.cmd_prefetch(cli.build_parser().parse_args(["prefetch", "disk", "--run-counts"]))


def test_launched_says_why_a_first_run_is_later_than_the_last(monkeypatch):
    """The MCP server's round r1225: Windows writes a prefetch file about 10 s after the program starts, so a program
    run once has a prefetch_first later than its last_run."""
    def note(*created, last="2015-03-25T15:14:00.0000000Z"):
        """`last`: the first program's last run."""
        prefetch = [{"executable": f"P{n}.EXE", "run_count": 1,
                     "last_run": last if n == 0 else "2015-03-25T15:14:00.0000000Z",
                     "file_created": f"2015-03-25T{time}.0000000Z"} for n, time in enumerate(created)]
        monkeypatch.setattr(ops, "run_execution", lambda s, o, l: types.SimpleNamespace(rows=[], notes=[]))
        monkeypatch.setattr(ops, "run_prefetch", lambda s, o, l: types.SimpleNamespace(rows=prefetch))
        monkeypatch.setattr(ops, "run_jumplists", lambda s, o, l: types.SimpleNamespace(rows=[]))
        result = ops.run_launched(types.SimpleNamespace(), types.SimpleNamespace(), lambda m: None)
        assert len(list(result.rows)) == len(created)
        return [n for n in result.notes if n.startswith("prefetch_first is later than last_run")]
    said, = note("15:14:10", "15:14:04", "15:13:00")
    assert "on 2 row(s), by 10 s at most" in said and "does not explain" not in said
    said, = note("15:14:10", "16:14:00")
    assert "1 of them by more than 60 s, which that delay does not explain" in said
    assert note("15:13:00", "15:14:00") == []
    # a planted prefetch file whose time is no date: its row is listed, and it stops no others (the commit security
    # review of 64f67037)
    said, = note("15:14:10", "15:14:05", last="(out of range: 9 ns since 1970)")
    assert "on 1 row(s), by 5 s at most" in said


def _launched_note(monkeypatch, last, created, modified, changes=(), summary=None):
    """The note of a program run once, its prefetch file made at `created`; and how often the event logs were read."""
    asked = []

    def clock(session, opts, log):
        asked.append(1)
        return types.SimpleNamespace(rows=list(changes), summary={"logs": 2} if summary is None else summary)
    prefetch = [{"executable": f"{name}.EXE", "run_count": 1, "last_run": last, "file_created": created,
                 "file_modified": modified} for name in ("ONE", "TWO")]
    monkeypatch.setattr(ops, "run_execution", lambda s, o, l: types.SimpleNamespace(rows=[], notes=[]))
    monkeypatch.setattr(ops, "run_prefetch", lambda s, o, l: types.SimpleNamespace(rows=prefetch))
    monkeypatch.setattr(ops, "run_jumplists", lambda s, o, l: types.SimpleNamespace(rows=[]))
    monkeypatch.setattr(ops, "run_clock_changes", clock)
    rows = list(ops.run_launched(types.SimpleNamespace(), types.SimpleNamespace(), lambda m: None).rows)
    assert rows[0]["note"] == rows[1]["note"]
    return rows[0]["note"], len(asked)


def test_launched_says_in_the_row_why_its_first_run_is_later(monkeypatch):
    """Only a note of the whole result said it, not the row. On a Windows 7 image one file was made 2,650.6 s after the
    run it holds: the System log has the clock set 2,640.4 s forward in between, which leaves the usual 10 s."""
    ran, made = "2015-03-25T13:29:36.9259729Z", "2015-03-25T14:13:47.5086009Z"
    change = {"logged": "2015-03-25T14:13:47.009900Z", "old_time": "2015-03-25T13:29:46.5667898Z",
              "new_time": "2015-03-25T14:13:47.0099002Z", "jump_seconds": 2640.443, "record": 1549,
              "source": "System log, Kernel-General 1"}
    twin = {**change, "source": "Security log, 4616", "record": 1161}
    note, asked = _launched_note(monkeypatch, ran, "2015-03-25T13:29:47.0000000Z", "2015-03-25T13:29:47.0000000Z")
    assert note.startswith("prefetch_first is 10.1 s after last_run: Windows writes") and not asked
    assert _launched_note(monkeypatch, ran, "2015-03-25T13:00:00.0000000Z", ran) == (None, 0)
    note, asked = _launched_note(monkeypatch, ran, made, made, [change, twin])      # logged twice, one change
    assert "2650.6 s" in note and "the clock was set +2640.4 s between the two" in note and "leaves 10.1 s" in note
    assert asked == 1                           # two rows needed the logs: read once
    # last written before it was created: then the logs are not needed
    note, asked = _launched_note(monkeypatch, ran, made, "2015-03-25T13:29:47.0000000Z", [change])
    assert "last modified at 2015-03-25T13:29:47.0000000Z, before it was created" in note and not asked


def test_launched_does_not_guess_at_a_gap_nothing_explains(monkeypatch):
    ran, made = "2015-03-25T13:00:00.0000000Z", "2015-03-25T14:00:00.0000000Z"
    change = {"logged": "x", "old_time": "2015-03-25T13:10:00.0000000Z", "new_time": "2015-03-25T13:20:00.0000000Z",
              "jump_seconds": 600.0, "record": 1, "source": "System log, Kernel-General 1"}
    for changes, summary, words in (
            ([], None, "no clock change is logged between them: why is not known"),
            ([change], None, "1 clock change(s) logged between them, +600.0 s in all, do not account for it"),
            ([{**change, "old_time": "2015-03-25T12:00:00.0000000Z"}], None, "no clock change is logged between"),
            ([{**change, "logged": None}], None, "no clock change is logged between"),       # not a clock change
            ([], {"logs": 0}, "could not be told (no System or Security event log was found)"),
            ([], {"logs": 2, "logs_not_read_whole": ["Security.evtx"]}, "an event log was not read whole")):
        note, _ = _launched_note(monkeypatch, ran, made, made, changes, summary)
        assert "3600.0 s after last_run, more than" in note and words in note, note


def test_launched_joins_the_sources_by_program(monkeypatch):
    """The MCP server's round r1203, ask 6: one row per program across Prefetch, UserAssist, BAM, the Shimcache,
    Amcache and jump lists. Joined by file name cut at 29 characters (Prefetch's cut); the Shimcache and Amcache
    alone are not a run; jump lists are rows of their own."""
    def ex(source, path, time=None, run_count=None, user=None):
        return {"source": source, "path": path, "time": time, "run_count": run_count, "user": user}
    long_exe = "AVeryLongProgramNameIndeed12345.exe"                      # 35 characters: Prefetch keeps 29
    execution = [ex("userassist", "{6D809377-6AF0-444B-8957-A3773F02200E}\\Eraser\\Eraser.exe",
                    "2015-03-25T15:10:00.0000000Z", 3, "informant"),
                 ex("bam", "\\Device\\HarddiskVolume2\\Program Files\\Eraser\\Eraser.exe", "2015-03-25T15:12:00.0000000Z",
                    user="S-1-5-21-1-2-3-1000"),
                 ex("shimcache", "C:\\Tools\\seen.exe", "2010-01-01T00:00:00.0000000Z"),
                 ex("amcache", "c:\\tools\\SEEN.EXE"),
                 ex("userassist", "Microsoft.Windows.Explorer", "2015-03-25T09:00:00.0000000Z", 9),   # not an .exe
                 ex("userassist", f"C:\\Apps\\{long_exe}", "2015-03-20T00:00:00.0000000Z", 1),
                 ex("shimcache", "\\??\\C:\\Program Files\\CCleaner\\CCleaner64.exe", "2014-01-01T00:00:00.0000000Z")]
    prefetch = [{"executable": "ERASER.EXE", "run_count": 2, "last_run": "2015-03-25T15:14:00.0000000Z",
                 "file_created": "2015-03-24T10:00:00.0000000Z"},
                {"executable": "ERASER.EXE", "run_count": 1, "last_run": "2015-03-01T00:00:00.0000000Z",
                 "file_created": "2015-03-01T00:00:00.0000000Z"},                # a second prefetch file: summed
                {"executable": long_exe.upper()[:29], "run_count": 4, "last_run": None, "file_created": None}]
    jumps = [{"application": "Notepad (64-bit)", "app_id": "9b9cdc69c1c24e2b", "user": "informant",
              "last_access": "2015-03-23T00:00:00.0000000Z"},
             # an AppID computed from an executable's path: joined to that program (as on the DL PC's CCleaner64)
             {"application": "CCleaner (64-bit) (computed from {6D809377-6AF0-444B-8957-A3773F02200E}\\CCleaner\\"
                             "CCleaner64.exe)", "app_id": "x", "user": "informant", "last_access": None, "times": 4}]
    monkeypatch.setattr(ops, "run_execution", lambda s, o, l: types.SimpleNamespace(rows=execution, notes=[]))
    monkeypatch.setattr(ops, "run_prefetch", lambda s, o, l: types.SimpleNamespace(rows=prefetch))
    monkeypatch.setattr(ops, "run_jumplists", lambda s, o, l: types.SimpleNamespace(rows=jumps))
    result = ops.run_launched(types.SimpleNamespace(), types.SimpleNamespace(), lambda m: None)
    rows = {r["program"]: r for r in result.rows}
    eraser = rows["Eraser.exe"]
    assert (eraser["ran"], eraser["last_run"], eraser["last_run_from"]) == ("yes", "2015-03-25T15:14:00.0000000Z", "prefetch")
    assert (eraser["prefetch_runs"], eraser["prefetch_files"], eraser["prefetch_first"]) == (3, 2, "2015-03-01T00:00:00.0000000Z")
    assert (eraser["userassist_runs"], eraser["bam_last"]) == (3, "2015-03-25T15:12:00.0000000Z")
    assert eraser["sources"] == "bam prefetch userassist" and eraser["users"] == "S-1-5-21-1-2-3-1000 | informant"
    seen = rows["seen.exe"]
    assert (seen["ran"], seen["shimcache"], seen["amcache"]) == ("no run recorded", 1, 1) and "not a run" in seen["note"]
    joined = rows[long_exe]                                          # the whole name, joined to Prefetch's cut one
    assert (joined["prefetch_runs"], joined["userassist_runs"]) == (4, 1)
    notepad = rows["Notepad (64-bit)"]
    assert notepad["sources"] == "jumplists" and notepad["ran"] == "yes" and "AppID" in notepad["note"]
    # every row has every column: a jump list's own row had no per_path since 2026-12-18, and the CSV ended with a KeyError
    assert {frozenset(r) for r in rows.values()} == {frozenset(ops.LAUNCHED_COLUMNS)}
    assert len(list(result.renderers["csv"](list(rows.values()), {}))) == len(rows) + 1
    assert list(rows)[0] == "Eraser.exe"                                          # latest first
    cleaner = rows["CCleaner64.exe"]
    assert (cleaner["ran"], cleaner["note"], cleaner["sources"]) == ("yes", None, "jumplists shimcache")
    assert cleaner["jump_list"].startswith("CCleaner (64-bit) (computed from") and "4 entries" in cleaner["jump_list"]     # a row that stands for 4 the same
    assert not any(r["program"].startswith("CCleaner (64-bit)") for r in rows.values())     # not a row of its own
    assert result.summary == {"programs": 4, "ran": 4, "jump_list_programs": 2, "left_out": {"userassist": 1},
                              "joined_folders": ["Eraser.exe"]}
    # with the Uninstall keys read: the programs that ran with none named in the summary (the MCP server's round r1219:
    # bettercap, Burp Suite and SDelete on the Windows 10 image, worked out by hand from the rows)
    from cdexp import winsys
    from cdexp.gui import server

    monkeypatch.setattr(winsys, "find_system", lambda volume, disk, index: [
        {"programs": [{"name": "Eraser 6.2", "install_location": "C:\\Program Files\\Eraser"}], "programs_not_read": ["kim", "ann"]}])
    keyed = ops.run_launched(types.SimpleNamespace(volume=None, disk=None, index=None), types.SimpleNamespace(),
                             lambda m: None)
    list(keyed.rows)
    assert keyed.summary["ran_not_installed"] == sorted([long_exe, "CCleaner64.exe"])
    # a jump list's AppID has no path to compare: that it has no Uninstall key is not known (the MCP server, 2027-01-01: Google Chrome, installed)
    assert keyed.summary["ran_not_compared"] == ["Notepad (64-bit)"] and "launched-not-compared" in server.FEATURES
    assert any(n.startswith("1 program(s) that only a jump list shows were not compared") for n in keyed.notes)
    assert any(n.startswith("2 program(s) ran with no Uninstall key matching them (summary.ran_not_installed)")
               for n in keyed.notes)
    # the accounts whose own programs were not read, and a feature for it: a client knows an older answer, where every program
    # installed for one account alone is in ran_not_installed (the MCP server, 2027-01-01)
    assert keyed.summary["programs_for_all_not_whole"] is False and keyed.summary["programs_accounts_left_out"] is False and keyed.summary["ran_installed_by_account"] == []
    assert keyed.summary["programs_not_read"] == ["ann", "kim"] and "system-user-programs" in server.FEATURES
    assert any("the NTUSER.DAT of 2 account(s) could not be read" in n and "(ann, kim)" in n for n in keyed.notes)
    # a program that only an account's own key claims leaves ran_not_installed, and is named apart
    monkeypatch.setattr(winsys, "find_system", lambda volume, disk, index: [{"programs_accounts_left_out": True, "programs_for_all_not_whole": True, "programs": [
        {"name": "Eraser", "install_location": None, "user": "u", "profile": "\\program files"}]}])
    own = ops.run_launched(types.SimpleNamespace(volume=None, disk=None, index=None), types.SimpleNamespace(), lambda m: None)
    own_rows = {r["program"]: r for r in own.rows}
    assert own.summary["ran_installed_by_account"] == ["Eraser.exe"] and "Eraser.exe" not in own.summary["ran_not_installed"]
    # the same for a program that only a jump list says ran (the commit security review of 979f3812)
    monkeypatch.setattr(winsys, "find_system", lambda volume, disk, index: [{"programs": [
        {"name": "CCleaner", "install_location": None, "user": "u", "profile": "\\program files"}]}])
    assert own_rows["CCleaner64.exe"]["sources"] == "jumplists shimcache" and "CCleaner64.exe" in own.summary["ran_not_installed"]
    jumped = ops.run_launched(types.SimpleNamespace(volume=None, disk=None, index=None), types.SimpleNamespace(), lambda m: None)
    list(jumped.rows)
    assert jumped.summary["ran_installed_by_account"] == ["CCleaner64.exe"]
    # a program that only a jump list shows, by the very name that the AppID has: for all accounts, and for one alone
    for whose, claimed in ({}, []), ({"user": "u", "profile": "\\users\\u"}, ["Notepad (64-bit)"]):
        monkeypatch.setattr(winsys, "find_system", lambda volume, disk, index, whose=whose: [{"programs": [
            {"name": "Notepad++", "install_location": None}, {"name": "NOTEPAD", "install_location": None, **whose}]}])
        named = ops.run_launched(types.SimpleNamespace(volume=None, disk=None, index=None), types.SimpleNamespace(), lambda m: None)
        row = {r["program"]: r for r in named.rows}["Notepad (64-bit)"]
        assert row["uninstall_entry"] == ("NOTEPAD (for u alone)" if whose else "NOTEPAD") and "no path was compared" in row["uninstall_match"]
        assert named.summary["ran_not_compared"] == [] and named.summary["ran_installed_by_account"] == claimed
        assert "Notepad (64-bit)" not in named.summary["ran_not_installed"]
    assert own.summary["programs_for_all_not_whole"] and any("the programs for all accounts is not whole" in n for n in own.notes)
    monkeypatch.setattr(winsys, "find_system", lambda volume, disk, index: [{"error": "/x/SOFTWARE: damaged", "programs_for_all_not_whole": True}])
    none = ops.run_launched(types.SimpleNamespace(volume=None, disk=None, index=None), types.SimpleNamespace(), lambda m: None)
    list(none.rows)
    assert none.summary["programs_for_all_not_whole"] and any("are not all known: /x/SOFTWARE: damaged" in n for n in none.notes)
    assert own.summary["programs_accounts_left_out"] and any("match only an Uninstall key of one account" in n for n in own.notes)


def test_launched_names_the_store_package_a_program_is_in():
    from cdexp.analyses import winruns

    photos, old = "microsoft.windows.photos_2020.1.0.0_x64__8wekyb3d8bbwe", "Microsoft.Windows.Photos_2019.1.0.0_x64__8wekyb3d8bbwe"
    held, registered = winruns._packages_of, {photos: {"bob", "ann"}}
    assert held([f"C:\\Program Files\\WindowsApps\\{old}\\Microsoft.Photos.exe", f"c:\\program files\\windowsapps\\{photos}\\microsoft.photos.exe"], registered) == (
        f"{old.lower()} (not registered for an account now: an earlier version, or removed) | {photos} (registered for ann, bob)")
    assert held([f"\\Device\\HarddiskVolume3\\Program Files\\WindowsApps\\{photos}\\x.exe"], registered) == (
        f"{photos} (registered for ann, bob; its path names a device, not a drive, so which volume was not checked)")
    both = [f"\\Device\\HarddiskVolume3\\Program Files\\WindowsApps\\{photos}\\x.exe", f"C:\\Program Files\\WindowsApps\\{photos}\\x.exe"]
    assert held(both, registered) == held(both[::-1], registered) == f"{photos} (registered for ann, bob)"
    for other in (f"D:\\Program Files\\WindowsApps\\{photos}\\x.exe", f"C:\\Users\\ann\\Program Files\\WindowsApps\\{photos}\\x.exe",
                  f"C:\\Program Files\\WindowsApps\\{photos}\\..\\..\\..\\Temp\\x.exe", "C:\\Program Files\\WindowsApps\\x.exe", "x.exe"):
        assert held([other], registered) is None, other
    many = held([f"C:\\Program Files\\WindowsApps\\p{i}\\x.exe" for i in range(5)], {})
    assert many.count("(not registered") == 3 and many.endswith(" and 2 more")


def test_a_makers_name_ties_no_program_to_an_uninstall_entry():
    """Found 2027-01-01 on a real Windows 10: microsoft.photos.exe was called Microsoft Visual C++'s, and so was not in ran_not_installed."""
    from cdexp.analyses import winruns

    programs = [{"name": "Microsoft Visual C++ 2019", "install_location": None}, {"name": "Nmap 7.91", "install_location": None}]
    assert winruns._uninstall_of(["C:\\x\\microsoft.photos.exe"], "microsoft.photos.exe", programs) == (None, None)
    assert winruns._uninstall_of(["C:\\x\\nmap-7.91-setup.exe"], "nmap-7.91-setup.exe", programs)[0] == "Nmap 7.91"
    inside = [{"name": "Microsoft Edge", "install_location": "C:\\Program Files\\Edge"}]        # by its folder it still is
    assert winruns._uninstall_of(["C:\\Program Files\\Edge\\microsoft.x.exe"], "microsoft.x.exe", inside)[0] == "Microsoft Edge"


def test_launched_says_which_packages_it_does_not_know(monkeypatch):
    from cdexp import winsys

    full = "Microsoft.SkypeApp_15.68.96.0_x86__kzf8qxf38zg5c"
    ran = [{"source": "bam", "path": f"\\Device\\HarddiskVolume2\\Program Files\\WindowsApps\\{full}\\Skype\\Skype.exe", "time": None, "run_count": None, "user": "u"}]
    monkeypatch.setattr(ops, "run_execution", lambda s, o, l: types.SimpleNamespace(rows=ran, notes=[]))
    monkeypatch.setattr(ops, "run_prefetch", lambda s, o, l: types.SimpleNamespace(rows=[]))
    monkeypatch.setattr(ops, "run_jumplists", lambda s, o, l: types.SimpleNamespace(rows=[]))
    monkeypatch.setattr(winsys, "find_system", lambda volume, disk, index: [
        {"programs": [{"name": "Nmap 7.91"}], "store_packages": [
            {"package": full, "user": "ann", "profile": "\\users\\ann", "hive": "/Users/ann/x/UsrClass.dat"},
            {"package": full, "user": "bob", "profile": None, "hive": "/made/bob/UsrClass.dat"}], "store_packages_not_read": ["kim"],
         "store_packages_accounts_left_out": True}])
    got = ops.run_launched(types.SimpleNamespace(volume=None, disk=None, index=None), types.SimpleNamespace(), lambda m: None)
    row, = got.rows
    assert row["store_package"] == (f"{full.lower()} (registered for an account unknown, in /made/bob/UsrClass.dat, ann; "
                                    "its path names a device, not a drive, so which volume was not checked)")
    assert got.summary["ran_not_installed"] == ["Skype.exe"]        # the account can write its registration: nothing leaves the list for it
    assert any("the packages registered for 1 account(s) could not be read, or not in full (kim)" in n for n in got.notes)
    assert any(n.startswith("more UsrClass.dat files than are read") for n in got.notes)


def test_launched_names_the_uninstall_entry_or_none(monkeypatch):
    """The MCP server's round r1204 (DL PC: CCleaner ran and left no Uninstall key): a program run is matched to the
    installed programs whose folder holds it, else by name (an inference, said), else none. InstallLocation is
    anyone's to write: only a folder one program can own counts (an allowlist), every entry holding the path is
    named, the most specific first, and drives are compared (the commit security reviews of 3193e1d3 to f82870af)."""
    import re

    from cdexp.analyses import winruns

    programs = [{"name": "Eraser 6.2.0.2962", "install_location": "C:\\Program Files\\Eraser\\"},
                {"name": "Google Chrome", "install_location": None}]
    entry, how = ops._uninstall_of(["{6D809377-6AF0-444B-8957-A3773F02200E}\\Eraser\\Eraser.exe"], "Eraser.exe",
                                   programs)
    assert entry == "Eraser 6.2.0.2962" and how.startswith("its folder")    # the known folder's GUID put back
    assert ops._uninstall_of(["\\??\\C:\\Program Files\\Eraser\\Eraser.exe"], "Eraser.exe", programs)[1].startswith(
        "its folder")
    assert ops._uninstall_of(["\\??\\C:\\Users\\u\\AppData\\Local\\Google\\Chrome\\chrome.exe"], "chrome.exe",
                             programs) == (None, None)            # "Google" is not "chrome": no guess
    assert ops._uninstall_of(["\\??\\C:\\Program Files\\CCleaner\\CCleaner64.exe"], "CCleaner64.exe",
                             programs) == (None, None)            # ran, and no Uninstall key names it
    named = ops._uninstall_of([], "eraser.exe", [{"name": "Eraser", "install_location": ""}])
    assert named[0] == "Eraser" and "an inference" in named[1]
    assert ops._uninstall_of([], "googledrivesync.exe", [{"name": "Google Chrome", "install_location": None}]) == \
        (None, None)                                              # a word that only begins the name
    assert ops._uninstall_of([], "CCleaner64.exe", [{"name": "CCleaner", "install_location": None}])[0] == "CCleaner"
    assert ops._uninstall_of(["C:\\Program Files\\EraserX\\x.exe"], "x.exe", programs) == (None, None)   # not a prefix
    tool = ["\\??\\C:\\Program Files\\Tool\\tool.exe"]
    # folders no one program owns claim nothing: a drive's root, Program Files itself, Common Files, Windows at any
    # depth, a profile's AppData, ProgramData, a device form
    for shared in ("C:\\", "C:\\Program Files", "C:\\Program Files\\Common Files", "C:\\Windows\\Installer\\{G}",
                   "C:\\Users\\bob\\AppData\\Local", "C:\\ProgramData\\Vendor\\App", "\\Device\\HarddiskVolume2"):
        place = shared + ("\\Tool" if shared.endswith(("C:\\", "Program Files")) else "")
        claims = [{"name": "Planted", "install_location": shared}]
        assert ops._uninstall_of(tool + [place + "\\x.exe"], "zz.exe", claims) == (None, None), shared
    # every entry holding the path is named, the most specific first: a deeper planted one hides none
    nested = [{"name": "Tool", "install_location": "C:\\Program Files\\Tool"},
              {"name": "Tool helper", "install_location": "C:\\Program Files\\Tool\\bin"}]
    entry, how = ops._uninstall_of(["C:\\Program Files\\Tool\\bin\\h.exe"], "h.exe", nested)
    assert entry == "Tool helper | Tool" and "held by 2 entries' InstallLocations, the most specific first" in how
    # drives compared where both are known; a device path (BAM's) matches, said as volume not checked
    eraser = [{"name": "Eraser", "install_location": "C:\\Program Files\\Eraser"}]
    assert ops._uninstall_of(["D:\\Program Files\\Eraser\\Eraser.exe"], "zz.exe", eraser) == (None, None)
    entry, how = ops._uninstall_of(["\\Device\\HarddiskVolume2\\Program Files\\Eraser\\Eraser.exe"], "zz.exe", eraser)
    assert entry == "Eraser" and "which volume was not checked" in how
    # a folder outside the standard program folders matches, said as an inference; Windows.old claims nothing
    games = [{"name": "Foo", "install_location": "C:\\Games\\Foo"}]
    entry, how = ops._uninstall_of(["C:\\Games\\Foo\\foo.exe"], "zz.exe", games)
    assert entry == "Foo" and "outside the standard program folders" in how and "an inference" in how
    assert "outside the standard" not in ops._uninstall_of(["C:\\Program Files\\Eraser\\Eraser.exe"], "zz.exe",
                                                           eraser)[1]
    old = [{"name": "Old", "install_location": "C:\\Windows.old\\Program Files"}]
    assert ops._uninstall_of(["C:\\Windows.old\\Program Files\\x.exe"], "zz.exe", old) == (None, None)
    # with no InstallLocation, the folder its uninstaller or icon is in (the MCP server's round r1224: agent.exe on a
    # Windows XP disk, whose entry has only UninstallString, was given none)
    agent = {"name": "Fort\u00e9 Agent", "install_location": None, "uninstall_command":
             'C:\\PROGRA~1\\Agent\\UNWISE.EXE C:\\PROGRA~1\\Agent\\INSTALL.LOG "Uninstall Fort\u00e9 Agent"'}
    ran = ["UEME_RUNPATH:C:\\Program Files\\Agent\\agent.exe", "\\??\\C:\\Program Files\\Agent\\agent.exe"]
    entry, how = ops._uninstall_of(ran, "agent.exe", [agent])
    assert entry == "Fort\u00e9 Agent" and "UninstallString" in how and "an inference" in how
    assert ops._uninstall_of(["D:\\Program Files\\Agent\\agent.exe"], "agent.exe", [agent]) == (None, None)
    for command, icon, path in (
            ('C:\\WINDOWS\\iun6002.exe "C:\\Program Files\\Look@LAN\\irunin.ini"', None, "C:\\Program Files\\Look@LAN\\x.exe"),
            ('"C:\\Program Files (x86)\\Nmap\\uninstall.exe"', None, "C:\\Program Files (x86)\\Nmap\\x.exe"),
            ("C:\\PROGRA~2\\Nmap\\uninstall.exe", None, "C:\\Program Files (x86)\\Nmap\\x.exe"),
            ("MsiExec.exe /X{G}", "C:\\Program Files\\Faber Toys\\Faber Toys.exe,0", "C:\\Program Files\\Faber Toys\\x.exe")):
        entry = {"name": "P", "install_location": "", "uninstall_command": command, "display_icon": icon}
        assert ops._uninstall_of([path], "x.exe", [entry])[0] == "P", command
        assert ops._uninstall_of([path], "x.exe", [{**entry, "install_location": "C:\\Other\\P"}]) == (None, None)
    # the same allowlist: an uninstaller in Windows, Common Files or Program Files itself claims nothing there
    for folder in ("C:\\Windows\\Tool", "C:\\Program Files\\Common Files\\Tool", "C:\\Program Files"):
        assert ops._uninstall_of([folder + "\\x.exe"], "x.exe", [
            {"name": "P", "install_location": None, "uninstall_command": folder + "\\un.exe"}]) == (None, None)
    both = [{"name": "Located", "install_location": "C:\\Program Files\\Agent"}, agent]
    assert ops._uninstall_of(ran, "agent.exe", both)[0] == "Located | Fort\u00e9 Agent"      # each holder named
    # a drive letter that only folds to an ASCII one (long s, dotless i, dotted I, the Kelvin sign) is no drive, and
    # never ends the run (the commit security review of c79320b4)
    for letter in "\u017f\u0131\u0130\u212a":
        crafted = letter + ":\\a\\b\\c.exe"
        assert not ops.COMMAND_FILE.search(crafted)
        assert ops._command_folders(crafted, crafted) == ()
        monkeypatch.setattr(winruns, "COMMAND_FILE", re.compile(".+"))
        # nor where the pattern lets one through (the Kelvin sign's lower case is k itself, which is a drive's)
        assert ops._command_folders(crafted + " ", None) == ((("k", "\\a\\b"),) if letter == "\u212a" else ())
        monkeypatch.undo()
    ops._command_folders.cache_clear()
    assert ops._command_folders("c:\\" * 500_000, None) == ()                             # a long one is not searched whole
    # by name, an entry whose InstallLocation holds none of its paths is not taken, and several are named
    elsewhere = [{"name": "Tool", "install_location": "D:\\Apps\\Tool"}]
    assert ops._uninstall_of(["C:\\Program Files\\Other\\tool.exe"], "tool.exe", elsewhere) == (None, None)
    two = [{"name": "Tool A", "install_location": None}, {"name": "Tool B", "install_location": None}]
    entry, how = ops._uninstall_of([], "tool.exe", two)
    assert entry == "Tool A | Tool B" and how.startswith("its name, by 2 entries alike")


def test_a_program_installed_for_one_account_claims_only_that_accounts_folders():
    """The owner, 2027-01-01: such a program counted as run with no Uninstall key."""
    def owner(path, place, user="ann", command=None, name="zz.exe", profile="\\users\\"):
        return ops._uninstall_of([path], name, [{"name": "App", "install_location": place, "uninstall_command": command, "user": user,
                                                 "profile": user and profile and profile + user}])

    local = "C:\\Users\\Ann\\AppData\\Local\\"
    entry, how = owner(local + "Discord\\app-1.0\\zz.exe", local + "Discord")
    assert entry == "App (for ann alone)" and "an inference" in how
    assert owner(local + "Programs\\cursor\\zz.exe", local + "Programs\\cursor")[0] == "App (for ann alone)"
    assert owner(local + "slack\\zz.exe", None, command=f'"{local}slack\\Update.exe" --uninstall')[0] == "App (for ann alone)"
    assert owner(local + "Google\\Chrome\\zz.exe", local + "Google\\Chrome")[0] == "App (for ann alone)"
    for shared in ("", "Google", "Microsoft", "Programs", "Temp", "Temp\\x", "Packages\\x"):       # folders of many programs, or of none
        assert owner(local + shared + "\\a\\b\\zz.exe", (local + shared).rstrip("\\")) == (None, None), shared
    assert owner(local + "Discord\\zz.exe", local + "Discord", user="bob") == (None, None)            # another account's folder
    assert owner(local + "Discord\\zz.exe", local + "Discord", user=None) == (None, None)             # as before for one of SOFTWARE
    edge = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\"                                       # a web app made by Edge (a real image's)
    assert owner(edge + "zz.exe", None, command=f'"{edge}90.0\\Installer\\setup.exe" --uninstall') == (None, None)
    assert owner(edge + "zz.exe", None, user=None, command=f'"{edge}setup.exe" --uninstall')[0] == "App"
    xp = "C:\\Documents and Settings\\ann\\Local Settings\\Application Data\\"
    assert owner(xp + "App\\zz.exe", xp + "App", profile="\\documents and settings\\")[0] == "App (for ann alone)"
    # the account writes the entry itself: it claims nothing outside its own profile, by folder or by name (the commit security
    # review of c806b67f), and nothing at all where the hive is not in a profile
    for outside in ("C:\\Program Files\\Tool", "C:\\Tools\\x", "C:\\Users\\bob\\AppData\\Local\\Programs\\x"):
        assert owner(outside + "\\zz.exe", outside) == (None, None), outside
        assert owner(outside + "\\zz.exe", outside, user=None)[0] == "App", outside
    named = {"user": "ann", "profile": "\\users\\ann", "name": "Agentx", "install_location": None}
    assert ops._uninstall_of(["C:\\Windows\\Temp\\agentx.exe"], "agentx.exe", [named]) == (None, None)
    assert ops._uninstall_of([], "agentx.exe", [named]) == (None, None)
    assert ops._uninstall_of([local + "x\\agentx.exe"], "agentx.exe", [named])[0] == "Agentx (for ann alone)"
    assert ops._uninstall_of([local + "x\\agentx.exe"], "agentx.exe", [{**named, "profile": None}]) == (None, None)
    assert owner(local + "Discord\\zz.exe", local + "Discord", profile=None) == (None, None)

def test_prefetch_says_whether_the_program_was_on_this_volume_and_where(tmp_path, monkeypatch):
    """The MCP server's round r1212: a filter on \\VOLUME{...} matched nothing across files (the GUID's first half, the
    volume's creation time, differs). The row says whether the executable's volume serial is this volume's, and the
    executable's path here as the index has it."""
    from cdexp import volmeta

    exe = "\\DEVICE\\HARDDISKVOLUME1\\WINDOWS\\SYSTEM32\\RUNDLL32.EXE"
    contents = {"/Windows/Prefetch/RUNDLL32.EXE-00000001.pf": _scca(17, "RUNDLL32.EXE", names=(exe,), pf_hash=1),
                "/Windows/System32/rundll32.exe": b"MZ"}
    monkeypatch.setattr(volmeta, "read", lambda volume: {"serial": "1C2D-3E4F"})
    (row,) = [r for r in ops.run_prefetch(_session(tmp_path, monkeypatch, contents), types.SimpleNamespace(path=None),
                                          lambda m: None).rows]
    assert row["executable_on_this_volume"] is True and row["executable_path_here"] == "/Windows/System32/rundll32.exe"
    monkeypatch.setattr(volmeta, "read", lambda volume: {"serial": "AAAA-BBBB"})
    (row,) = [r for r in ops.run_prefetch(_session(tmp_path, monkeypatch, contents), types.SimpleNamespace(path=None),
                                          lambda m: None).rows]
    assert row["executable_on_this_volume"] is False and row["executable_path_here"] is None


def test_a_prefetch_volume_with_no_creation_time_says_what_to_do(tmp_path, monkeypatch):
    """The MCP server's round r1212: FILEZILLA.EXE's volume 712D-AD43 had no creation time and no explanation. Such a
    volume says the file gives none, and to match its serial against usb's and lnk's; a dated one says nothing."""
    exe = "\\VOLUME{0000000000000000-712dad43}\\FILEZILLA.EXE"
    contents = {"/Windows/Prefetch/FILEZILLA.EXE-00000001.pf": _scca(
        17, "FILEZILLA.EXE", names=(exe,), pf_hash=1,
        volumes=(("\\VOLUME{0000000000000000-712dad43}", 0x712DAD43, 0), ("\\DEVICE\\HARDDISKVOLUME1", 0x1C2D3E4F,
                                                                         T0 - 10 ** 15)))}
    (row,) = list(ops.run_prefetch(_session(tmp_path, monkeypatch, contents), types.SimpleNamespace(path=None),
                                   lambda m: None).rows)
    undated, dated = row["volumes"]
    assert undated["serial"] == "712D-AD43" and undated["created"] is None
    assert "no usable creation time" in undated["note"] and "`usb`'s and `lnk`'s volume serials" in undated["note"]
    assert dated["created"] is not None and "note" not in dated


def test_launched_says_each_folders_counts_for_one_programs_name(monkeypatch):
    """The MCP server's round r1218 (HC r1 item 5): launched joins same-named programs from different folders, so
    whois.exe from D:\\Drivers\\Whois and C:\\Program Files\\Whois had their counts added together. The row stays one
    (Prefetch names a program by its file name), and per_path gives each path, by what, with its runs."""
    def ex(source, path, run_count=None):
        return {"source": source, "path": path, "time": "2004-08-20T00:00:00.0000000Z", "run_count": run_count,
                "user": "Mr. Evil"}
    execution = [ex("userassist", "D:\\Drivers\\Whois\\whois.exe", 2),
                 ex("userassist", "C:\\Program Files\\Whois\\whois.exe", 5),
                 ex("shimcache", "C:\\Program Files\\Whois\\whois.exe")]
    prefetch = [{"executable": "WHOIS.EXE", "executable_path": "D:\\DRIVERS\\WHOIS\\WHOIS.EXE", "run_count": 3,
                 "last_run": "2004-08-20T00:00:00.0000000Z", "file_created": None}]
    monkeypatch.setattr(ops, "run_execution", lambda s, o, l: types.SimpleNamespace(rows=execution, notes=[]))
    monkeypatch.setattr(ops, "run_prefetch", lambda s, o, l: types.SimpleNamespace(rows=prefetch))
    monkeypatch.setattr(ops, "run_jumplists", lambda s, o, l: types.SimpleNamespace(rows=[]))
    result = ops.run_launched(types.SimpleNamespace(), types.SimpleNamespace(), lambda m: None)
    (row,) = list(result.rows)
    assert row["userassist_runs"] == 7                              # the joined row's sum, as before
    # and said, not left to a column a call may not ask for (the MCP server's round r1220): two folders, by name
    assert row["folders"] == 2 and result.summary["joined_folders"] == [row["program"]]
    assert any(n.startswith(f"1 row(s) join programs of one name from different folders, their counts added "
                            f"together: {row['program']} ") for n in result.notes)
    assert row["per_path"] == ("D:\\Drivers\\Whois\\whois.exe: prefetch 3 run(s), userassist 2 run(s) | "
                               "C:\\Program Files\\Whois\\whois.exe: shimcache, userassist 5 run(s)")


def test_launched_says_its_progress_as_a_job_reads_it(monkeypatch):
    """The MCP server's round r1218 (W10 r1 item 2): launched ran 315 s with no progress figure, and a 120 s wait
    expired twice. Each of its four sources is a step a GUI job (and so the MCP server) takes its progress from."""
    from cdexp.gui import analysis

    monkeypatch.setattr(ops, "run_execution", lambda s, o, l: types.SimpleNamespace(rows=[], notes=[]))
    monkeypatch.setattr(ops, "run_prefetch", lambda s, o, l: types.SimpleNamespace(rows=[]))
    monkeypatch.setattr(ops, "run_jumplists", lambda s, o, l: types.SimpleNamespace(rows=[]))
    said = []
    list(ops.run_launched(types.SimpleNamespace(), types.SimpleNamespace(), said.append).rows)
    progress = [analysis.progress_of(m) for m in said if analysis.progress_of(m) is not None]
    # by each source's share of the time, not quarters (the MCP server's round r1221: the estimate grew 431 -> 1,323 s)
    assert progress == [0.0, 0.58, 0.73, 0.86] and sum(ops.LAUNCHED_SHARES) == 100
    assert [m.split(";")[0] for m in said if m.startswith("read ")][1] == "read 58 of 100 (source 2 of 4)"


def test_prefetch_files_matching_keeps_the_runs_that_loaded_such_a_file(tmp_path, monkeypatch):
    """The MCP server's round r1218: a prefetch file's loaded files could only be taken whole. files_matching keeps the
    rows that loaded a file whose path matches a pattern (any case), with those files in files_matching, and says how
    many had none. On the Hacking Case, '*\\MIRC*' finds NOTEPAD.EXE opening mIRC's CHANNELS.TXT."""
    notes = "\\DEVICE\\HARDDISKVOLUME1\\PROGRAM FILES\\MIRC\\CHANNELS\\CHANNELS.TXT"
    common = "\\DEVICE\\HARDDISKVOLUME1\\WINDOWS\\SYSTEM32\\NTDLL.DLL"
    contents = {"/Windows/Prefetch/NOTEPAD.EXE-00000001.pf": _scca(17, "NOTEPAD.EXE", names=(common, notes), pf_hash=1),
                "/Windows/Prefetch/CALC.EXE-00000002.pf": _scca(17, "CALC.EXE", names=(common,), pf_hash=2)}
    session = _session(tmp_path, monkeypatch, contents)
    result = ops.run_prefetch(session, types.SimpleNamespace(path=None, files_matching=["*\\mirc*"]), lambda m: None)
    (row,) = list(result.rows)
    assert row["executable"] == "NOTEPAD.EXE" and row["files_matching"] == [notes] and row["files"] is None
    assert result.summary["without_a_match"] == 1 and any("1 read had none" in n for n in result.notes)
    every = list(ops.run_prefetch(session, types.SimpleNamespace(path=None), lambda m: None).rows)
    assert len(every) == 2 and all(r["files_matching"] is None for r in every)       # not asked: no filter
    assert cli.build_parser().parse_args(["prefetch", "--files-matching", "*.docx", "--files-matching", "*\\T\\*",
                                          "d"]).files_matching == ["*.docx", "*\\T\\*"]
    from cdexp.gui import analysis

    assert analysis.Analyses._options("prefetch", {"files_matching": "*.docx"}).files_matching == ["*.docx"]
    assert analysis.Analyses._options("prefetch", {"files_matching": ["a", "b"]}).files_matching == ["a", "b"]
    assert analysis.Analyses._options("prefetch", {}).files_matching is None


def test_prefetch_with_no_path_names_candidates_and_claims_no_other_volume(tmp_path, monkeypatch):
    """The MCP server's round r1218: a prefetch file with no path for its own program was said to be "likely started
    from another volume", but on the Hacking Case's XP volume WHOIS.EXE, LSASS.EXE and SVCHOST.EXE miss from their own
    lists while being on it. The note no longer says likely; executable_candidates_here names the files of that name on
    the volume (a cut 29-character name matched as a start), and none when there are none."""
    common = "\\DEVICE\\HARDDISKVOLUME1\\WINDOWS\\SYSTEM32\\NTDLL.DLL"
    long_name = "A_VERY_LONG_INSTALLER_NAME_01.EXE"
    contents = {"/Windows/Prefetch/WHOIS.EXE-00000001.pf": _scca(17, "WHOIS.EXE", names=(common,), pf_hash=1),
                "/Windows/Prefetch/GONE.EXE-00000002.pf": _scca(17, "GONE.EXE", names=(common,), pf_hash=2),
                "/Windows/Prefetch/LONG.EXE-00000003.pf": _scca(17, long_name[:29], names=(common,), pf_hash=3),
                "/Program Files/Whois/whois.exe": b"MZ", "/Downloads/" + long_name: b"MZ"}
    rows = {r["prefetch_hash"]: r for r in ops.run_prefetch(_session(tmp_path, monkeypatch, contents),
                                                            types.SimpleNamespace(path=None), lambda m: None).rows}
    whois = rows["00000001"]
    assert whois["executable_path"] is None and whois["executable_candidates_here"] == ["/Program Files/Whois/whois.exe"]
    assert "likely" not in whois["note"] and "where it ran from is not known from this file" in whois["note"]
    assert rows["00000002"]["executable_candidates_here"] == []
    assert rows["00000003"]["executable_candidates_here"] == ["/Downloads/" + long_name]


def _rfc(*paths, tail=b""):
    import struct

    out = bytes.fromhex("feffeeff11220000") + struct.pack("<III", 3, 1, 0xF14C9212)
    for path in paths:
        out += struct.pack("<I", len(path)) + path.encode("utf-16-le") + b"\x00\x00"
    return out + tail


def test_recentfilecache_bcf_is_read():
    """The MCP server's round r1221 (the Data Leakage PC): execution and launched named Windows 7's
    RecentFileCache.bcf and left it unread. Its paths are read in order (the Data Leakage PC's has 21, CCleaner's
    two among them); a wrong magic, an impossible count or a cut-off entry is said, never read past."""
    import pytest

    from cdexp import execution

    paths, notes = execution.recentfilecache(_rfc(r"c:\program files\ccleaner\ccleaner64.exe", r"c:\windows\x.exe"))
    assert paths == [r"c:\program files\ccleaner\ccleaner64.exe", r"c:\windows\x.exe"] and notes == []
    with pytest.raises(ValueError, match="not a RecentFileCache.bcf"):
        execution.recentfilecache(b"MZ" + bytes(30))
    paths, notes = execution.recentfilecache(_rfc(r"c:\a.exe", tail=(10 ** 6).to_bytes(4, "little")))
    assert paths == [r"c:\a.exe"] and notes == ["an entry at byte 42 gives 1000000 characters: read stopped there"]
    paths, notes = execution.recentfilecache(_rfc(r"c:\a.exe", tail=(50).to_bytes(4, "little") + b"c\x00"))
    assert paths == [r"c:\a.exe"] and notes[0].endswith("runs past the end of the file: read stopped there")
    # the characters fit, the closing NUL does not: still cut off
    paths, notes = execution.recentfilecache(_rfc(r"c:\a.exe", tail=(1).to_bytes(4, "little") + b"c\x00"))
    assert paths == [r"c:\a.exe"] and notes[0].endswith("runs past the end of the file: read stopped there")
    assert "recentfilecache" in __import__("cdexp.ops", fromlist=["x"]).EXECUTION_SOURCES


@pytest.mark.parametrize("folder, own", [
    (r"C:\Users\ann\AppData\Local\Discord", True), (r"C:\Users\ann\AppData\Local\slack\app-4.1", True),
    (r"C:\Users\ann\AppData\Local\Google\Chrome", True), (r"C:\Users\ann\AppData\Local\Microsoft\OneDrive", True),
    (r"C:\Users\ann\AppData\Local\Discord\..\Programs", False), (r"C:\Users\ann\AppData\Local\Discord\..\..\..\..\bob\AppData\Local\Slack", False),
    (r"C:\Users\ann\AppData\Local\x\..\Microsoft\.\WindowsApps", False), (r"C:\Users\ann\AppData\Local\Microsoft\WindowsApps", False),
    (r"C:\Users\ann\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup", False),
    (r"C:\Users\ann\AppData\Local\Programs\Common", False), (r"C:\Users\ann\AppData\Local\Programs\Common\Tool", True),
    (r"C:\Users\ann\AppData\Roaming\npm\node_modules", False), (r"C:\Users\ann\AppData\Roaming\npm\node_modules\x", True),
    (r"C:\Users\ann\AppData\Local\VirtualStore\Program Files (x86)", False)])
def test_which_folders_an_accounts_entry_can_claim(folder, own):
    """From the engineering review of 2027-01-01: `..` was compared as it is written, and folders that programs share two levels
    below AppData were taken for one program's, so that an account's entry could put its name to another program's run."""
    place = winruns._windows_path(folder)
    assert winruns._own_folder(place[1], r"\users\ann", True) is own


def test_a_path_with_dots_is_the_one_that_windows_opens():
    assert winruns._windows_path(r"C:\Windows\Temp\..\System32\cmd.exe") == ("c", r"\windows\system32\cmd.exe")
    assert winruns._windows_path(r"\Device\HarddiskVolume3\a\..\..\b\c.exe") == (None, r"\b\c.exe")
    assert winruns._windows_path("C:") == winruns._windows_path("C:\\") == ("c", "\\") and winruns._windows_path(r"C:\a\\b\ "[:-1]) == ("c", r"\a\b")


def test_an_entry_that_windows_leaves_out_of_its_list_is_said_to_be(monkeypatch):
    entry = {"name": "Helper", "install_location": "C:\\Program Files\\Helper", "system_component": True}
    for program, words in ((entry, "Helper (Windows leaves it out of its own list of apps)"), ({**entry, "system_component": False}, "Helper")):
        assert winruns._uninstall_of(["C:\\Program Files\\Helper\\h.exe"], "h.exe", [program])[0] == words
