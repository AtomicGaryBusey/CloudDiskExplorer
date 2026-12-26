"""macOS unified logs (cdexp/unifiedlog.py), stage 1: the tracev3 structure (chunks, header, catalog, chunksets,
firehose tracepoints) and LZBITMAP version 12, which macOS 27's logd compresses chunksets with. Real data stays out
of the repo (a VM's logs name its hardware); the reading was checked on a macOS 27.0.1 VM's logs, every chunkset
decoded the same as macOS's libcompression, and these crafted ones pin the layouts."""

import struct
import uuid

import pytest

from cdexp import lzbitmapfix, unifiedlog as ul


def _lzbitmap12(literals: bytes, groups) -> bytes:
    """A version 12 stream of one chunk: `groups` of (token index, bitmap byte for indexes 0-2, distance byte or
    None); token map entries 3..15 given below, 15 a literal then 7 matches at a new 1-byte distance."""
    entries = {3: (0x00, 0), 9: (0xFF, 0), 15: (0x01, 1)}
    bits = 0
    for i in range(15, 2, -1):
        bitmap, kind = entries.get(i, (0, 0))
        bits = (bits << 10) | (kind << 8) | bitmap
    token_map = bits.to_bytes(17, "little")
    distances = bytes(d for _, _, d in groups if d is not None)
    bitmaps = bytes(b for i, b, _ in groups if i < 3)
    nibbles = [i for i, _, _ in groups] + ([0] if len(groups) % 2 else [])
    tokens = bytes(nibbles[k] | nibbles[k + 1] << 4 for k in range(0, len(nibbles), 2))
    size = 8 * len(groups)
    dist_at = 15 + len(literals)
    bitmap_at = dist_at + len(distances)
    token_at = bitmap_at + len(bitmaps)
    total = token_at + len(tokens) + 17
    head = b"".join(v.to_bytes(3, "little") for v in (total, size, dist_at, bitmap_at, token_at))
    chunk = head + literals + distances + bitmaps + tokens + token_map
    return b"ZBM\x0c" + chunk + (6).to_bytes(3, "little") + (0).to_bytes(3, "little")


def test_lzbitmap_version_12_reads_0xf_as_a_token():
    # 8 literals (token 9), then token 15: a literal and 7 bytes from 8 back (a new 1-byte distance), then token 3:
    # 8 bytes from that distance again. In version 9, 0xF would have been a repeat count.
    stream = _lzbitmap12(b"ABCDEFGH" + b"Z", [(9, None, None), (15, None, 8), (3, None, None)])
    assert lzbitmapfix.decompress(stream) == b"ABCDEFGH" + b"ZBCDEFGH" + b"ZBCDEFGH"
    with pytest.raises(ValueError, match="distance"):                 # a distance past the output is refused
        lzbitmapfix.decompress(_lzbitmap12(b"A", [(15, None, 9)]))
    with pytest.raises(ValueError, match="Not a valid"):
        lzbitmapfix.decompress(b"ZBM\x0b" + b"\0" * 12)


def _chunk(tag, subtag, data: bytes) -> bytes:
    raw = struct.pack("<IIQ", tag, subtag, len(data)) + data
    return raw + bytes(-len(raw) % 8)


def _header() -> bytes:
    data = bytearray(208)
    struct.pack_into("<IIQiIIiI", data, 0, 125, 3, 83634111, 1792518369, 0, 0, 480, 1)
    struct.pack_into("<II", data, 56 - 16, 0x6101, 48)
    data[72 - 16 + 16:72 - 16 + 22] = b"26A434"
    data[72 - 16 + 32:72 - 16 + 45] = b"VirtualMac2,1"
    data[136 - 16 + 8:136 - 16 + 24] = uuid.UUID("C77F3B16-754E-4A91-B96F-814339F0D1DF").bytes
    struct.pack_into("<I", data, 136 - 16 + 24, 27)
    zone = b"/var/db/timezone/zoneinfo/US/Pacific"
    data[168 - 16 + 8:168 - 16 + 8 + len(zone)] = zone
    return _chunk(ul.HEADER, 0x11, bytes(data))


MAIN = uuid.UUID("D339377B-2AD6-3AED-8AF7-2A437F8C71FE")


def _catalog(spans=()) -> bytes:
    uuids = MAIN.bytes + uuid.UUID(int=7).bytes
    strings = b"com.example.sub\0general\0"
    proc = struct.pack("<HHHHQIIIIII", 0, 0, 0, 1, 0x1234, 7, 1, 501, 0, 1, 0)
    proc += struct.pack("<IIHIH", 0x4000, 0, 0, 0x1000, 0)
    proc += struct.pack("<II", 1, 0) + struct.pack("<HHH", 3, 0, 16)
    proc += bytes(-(len(proc)) % 8)
    sub = b""
    for start, end in spans:                       # each following chunkset's earliest and latest Mach time
        sub += struct.pack("<QQIII", start, end, 0, 0x100, 0) + struct.pack("<I", 0)
        sub += bytes(-(len(uuids) + len(strings) + len(proc) + len(sub)) % 8)
    head = struct.pack("<HHHHH", 32, 32 + len(strings), 1, 32 + len(strings) + len(proc), len(spans)) + bytes(6) + \
        struct.pack("<Q", 0)
    return _chunk(ul.CATALOG, 0x11, head + uuids + strings + proc + sub)


def _firehose(points) -> bytes:
    body = b""
    for kind, log_type, flags, ref, thread, delta, data in points:
        record = struct.pack("<BBHIQIHH", kind, log_type, flags, ref, thread, delta & 0xFFFFFFFF, delta >> 32,
                             len(data)) + data
        body += record + bytes(-len(record) % 8)
    head = struct.pack("<QIBBHHHHBBQ", 0x1234, 7, 0, 0, 0, len(body) + 16, 4096, 0, 0, 0, 1000)
    return _chunk(ul.FIREHOSE, 0, head + body)


def _chunkset(inner: bytes) -> bytes:
    stored = b"bv4-" + struct.pack("<I", len(inner)) + inner + b"bv4$"
    return _chunk(ul.CHUNKSET, 0, stored)


def test_a_tracev3_file_walked():
    points = [(4, 0, 0x0002, 0x100, 42, 5, b"\x00\x00"), (2, 1, 0, 0x200, 43, (1 << 32) + 6, b"\x01" * 8)]
    data = _header() + _catalog() + _chunkset(_firehose(points))
    found = list(ul.walk(data))
    assert len(found) == 1
    header, catalog, tag, chunk = found[0]
    assert (header.build, header.hardware, header.boot_uuid, header.logd_pid, header.timezone) == \
        ("26A434", "VirtualMac2,1", "C77F3B16-754E-4A91-B96F-814339F0D1DF", 27, "/var/db/timezone/zoneinfo/US/Pacific")
    assert (header.numerator, header.denominator, header.tz_minutes, header.dst) == (125, 3, 480, 1)
    process = catalog.processes[(0x1234, 7)]
    assert (process.pid, process.euid, process.main_uuid) == (1, 501, str(MAIN).upper())
    assert process.subsystems == {3: ("com.example.sub", "general")}
    assert process.images == [(0x1000, 0x4000, str(MAIN).upper())]
    tps = list(ul.firehose(chunk, 16))
    assert [(t.kind, t.thread, t.time, t.format_ref) for t in tps] == [("log", 42, 1005, 0x100),
                                                                      ("activity", 43, 1000 + (1 << 32) + 6, 0x200)]


def test_damaged_files_raise_not_loop():
    with pytest.raises(ul.LogError, match="runs past the end"):
        list(ul.chunks(struct.pack("<IIQ", ul.HEADER, 0, 10 ** 9)))
    with pytest.raises(ul.LogError, match="unknown block"):
        ul.decompress(b"xxxx" + bytes(12), 0, 16)
    assert list(ul.chunks(b"\0" * 8)) == []


BOOT = uuid.UUID("C77F3B16-754E-4A91-B96F-814339F0D1DF")


def test_mach_time_to_wall_clock():
    # a boot record, then sync records: the time is the last sync's at or before it, plus ticks scaled 125/3 (Apple
    # silicon's 24 MHz timebase), as log show gives it (all 42,693 timed events of a minute of a VM's log, within
    # 1.2 us, the precision the reference was compared at)
    raw = struct.pack("<HHI", 0xBBB0, 48, 0) + BOOT.bytes + struct.pack("<IIQiI", 125, 3, 1792518367 * 10 ** 9, 480, 1)
    raw += struct.pack("<HHIQQiI", 0x7354, 32, 0, 0, 1792518367 * 10 ** 9, 480, 1)
    raw += struct.pack("<HHIQQiI", 0x7354, 32, 0, 3_000_000, 1792518400 * 10 ** 9, 480, 1)
    boots = {}
    ul.read_timesync(raw, boots)
    boot = str(BOOT).upper()
    assert ul.wall_ns(boots, boot, 24) == 1792518367 * 10 ** 9 + 1000
    assert ul.wall_ns(boots, boot, 3_000_024) == 1792518400 * 10 ** 9 + 1000      # from the later sync
    assert ul.wall_ns(boots, "00000000-0000-0000-0000-000000000000", 5) is None
    with pytest.raises(ul.LogError, match="unknown record"):
        ul.read_timesync(b"\x01\x02\x03\x04", {})


def _uuidtext(ranges, path=b"/usr/libexec/demo") -> bytes:
    head = b"\x99\x88\x77\x66" + struct.pack("<III", 2, 1, len(ranges))
    head += b"".join(struct.pack("<II", start, len(data)) for start, data in ranges)
    return head + b"".join(data for _, data in ranges) + path + b"\0"


def _dsc(ranges, images) -> bytes:
    """Version 2: ranges (offset, data, image index); images (uuid, path)."""
    head = b"hcsd" + struct.pack("<HHII", 2, 0, len(ranges), len(images))
    table_end = 16 + 24 * len(ranges) + 32 * len(images)
    blob, placed = b"", []
    for offset, data, index in ranges:
        placed.append(struct.pack("<QIIQ", offset, table_end + len(blob), len(data), index))
        blob += data
    paths = []
    for image, path in images:
        paths.append(table_end + len(blob))
        blob += path + b"\0"
    descs = b"".join(struct.pack("<QI", 0, 0) + image.bytes + struct.pack("<I", at) for (image, _), at in
                     zip(images, paths))
    return head + b"".join(placed) + descs + blob


def test_format_strings_from_uuidtext_and_the_shared_cache():
    text = ul.read_uuidtext(_uuidtext([(0x100, b"hello %s\0"), (0x4000, b"x\0count %d\0")]))
    assert text.string(0x100) == "hello %s" and text.string(0x4002) == "count %d" and text.string(0x50) is None
    assert text.path == "/usr/libexec/demo"
    lib = uuid.UUID(int=9)
    cache = ul.read_dsc(_dsc([(0x10000, b"from the cache %{public}s\0", 0)], [(lib, b"/usr/lib/libdemo.dylib")]))
    assert cache.lookup(0x10000) == ("from the cache %{public}s", str(lib).upper(), "/usr/lib/libdemo.dylib")
    assert cache.lookup(0x0FFFF) is None
    files = {"D3/39377B2AD63AED8AF72A437F8C71FE": _uuidtext([(0x100, b"main %d\0")]),
             f"dsc/{str(lib).upper().replace('-', '')}": _dsc([(0x200, b"shared %s\0", 0)],
                                                                [(lib, b"/usr/lib/libdemo.dylib")])}
    strings = ul.Strings(files.get)
    process = ul.Process(str(MAIN).upper(), str(lib).upper(), (1, 2), 5, 0, [(0x1000, 0x4000, str(MAIN).upper())])
    main = ul.LogRecord(ul.Located("main_exe", 0x100, False), None, None, None, None, None, b"")
    shared = ul.LogRecord(ul.Located("shared_cache", 0x200, False), None, None, None, None, None, b"")
    dynamic = ul.LogRecord(ul.Located("main_exe", 0x80000100, True), None, None, None, None, None, b"")
    absolute = ul.LogRecord(ul.Located("absolute", 0x100, False, alt_index=0), None, None, None, None, None, b"",
                            pc=0x1100)
    assert strings.resolve(main, process) == ("main %d", str(MAIN).upper(), "/usr/libexec/demo")
    assert strings.resolve(shared, process) == ("shared %s", str(lib).upper(), "/usr/lib/libdemo.dylib")
    assert strings.resolve(dynamic, process)[0] == "%s" and strings.resolve(absolute, process)[0] == "main %d"
    gone = ul.LogRecord(ul.Located("uuid_relative", 0x100, False, uuid=str(uuid.UUID(int=3)).upper()), None, None,
                        None, None, None, b"")
    assert strings.resolve(gone, process)[0] is None and strings.missing == {f"uuidtext {str(uuid.UUID(int=3)).upper()}"}


def test_a_log_records_fields_by_its_flags():
    # current activity (0x1), private range (0x100), shared cache with a large offset (0x4 | 0x20), subsystem
    # (0x200), TTL (0x400): read in that order, the items after them
    body = struct.pack("<II", 77, 0x80000000) + struct.pack("<HH", 0x0F00, 8) + struct.pack("<I", 0xABCD)
    body += struct.pack("<H", 1) + struct.pack("<H", 3) + bytes([14]) + b"\x00\x02"
    tp = ul.Tracepoint("log", 0, 0x1 | 0x100 | 0x4 | 0x20 | 0x200 | 0x400, 0x1234, 1, 0, body, (1, 2), 0)
    rec = ul.log_record(tp)
    assert (rec.activity, rec.private_range, rec.pc, rec.subsystem, rec.ttl) == (77, (0x0F00, 8), 0xABCD, 3, 14)
    assert rec.located == ul.Located("shared_cache", (1 << 31) + 0x1234, False) and rec.items == b"\x00\x02"
    with pytest.raises(ul.LogError, match="not known"):
        ul.log_record(ul.Tracepoint("log", 0, 0x6, 0, 1, 0, struct.pack("<I", 0), (1, 2), 0))


def test_a_chunkset_past_the_cap_is_refused_before_it_is_decoded(monkeypatch):
    # a block header claiming more than the cap: refused from its header, nothing decoded (the security review)
    monkeypatch.setattr(ul, "MAX_DECOMPRESSED", 1 << 20)
    huge = b"bv41" + struct.pack("<II", 2 << 20, 4) + b"\0" * 4 + b"bv4$"
    with pytest.raises(ul.LogError, match="more than it may"):
        ul.decompress(huge, 0, len(huge))
    big = _lzbitmap12(b"A", [(15, None, 1)]).replace((8).to_bytes(3, "little"), (0xFFFFFF).to_bytes(3, "little"), 1)
    with pytest.raises(ul.LogError, match="more than"):
        ul.decompress(big, 0, len(big))


def test_crafted_values_do_not_run_away():
    big = ul.Item(0x00, 10 ** 9, size=4)
    assert ul.format_message("[%*d]", [big, ul.Item(0x00, 7, size=4)]) == "[7]"          # a width past 4096 not applied
    assert ul.format_message("%{errno}d", [ul.Item(0x00, 1 << 70, size=8)]).startswith("<decode:")
    assert ul.format_message("%f", [ul.Item(0x00, 1 << 70, size=8)]).startswith("<decode:")
    assert ul.format_message("%s %s", [ul.Item(0x20, b"")]) == "(null) <decode: missing data>"
    rec = ul.LogRecord(ul.Located("main_exe", 0, False), None, None, None, None, None, b"\x00\x02\x00\x08")
    with pytest.raises(ul.LogError, match="run past"):
        ul.items(rec)


def _n(value, size=4, kind=0x00):
    return ul.Item(kind, value, size=size)


def _s(text: bytes, kind=0x22):
    return ul.Item(kind, text, size=4)


@pytest.mark.parametrize("fmt, values, want", [
    # each as log show printed it on a macOS 27.0.1 VM
    ("flags=%{network:tcp_flags}x state=%{network:tcp_state}x", [_n(0x19), _n(4)], "flags=[FP.] state=ESTABLISHED"),
    ("flags=%{network:tcp_flags}x", [_n(0xC2)], "flags=[SEC]"),
    ("name hash: %{public, mdns:dn_hash}u", [_n(4266081422)], "name hash: <dn:/kc8jg>"),
    ("%{mdns:dns.idflags}08lX, counts: %{mdns:dns.counts}016llX", [_n(0xB2388183, 8), _n(0x0001000000000000, 8)],
     "id: 0xB238 (45624), flags: 0x8183 (R/Query, RD, RA, NXDomain), counts: 1/0/0/0"),
    ("event: %{mdns:addrmv}d, type: %{mdns:rrtype}d, expired: %{mdns:yesno}d", [_n(1), _n(65), _n(0)],
     "event: add, type: HTTPS, expired: no"),
    ("options: %{mdns:gaiopts}X", [_n(0xC)], "options: 0xC {in-app-browser, use-failover}"),
    ("over %{mdns:protocol}d, duration: %{mdns:time_duration}u", [_n(1), _n(1)], "over UDP, duration: 1s"),
    ("domain: %{public, mdnsresponder:domain_name}.*P", [_n(25, 2, 0x10),
     _s(b"\x010\x0255\x03211\x0210\x07in-addr\x04arpa\x00", 0xF2)], "domain: 0.55.211.10.in-addr.arpa."),
    ("key <(%{private, mask.hash}@)>", [_s(bytes.fromhex("731c52e7815ecb3911b78f9c98764027"), 0xF2)],
     "key <(<mask.hash: 'cxxS54FeyzkRt4+cmHZAJw=='>)>"),
    ("for %{sensitive, mask.hash}@", [_s(b"", 0xF2)], "for <mask.hash: (null)>"),
    ('"Msg":%{public, location:escape_only}@', [_s(b"LocationManager/kCLConnectionMessageRegistration")],
     '"Msg":"LocationManager\\/kCLConnectionMessageRegistration"'),
    ("needing %{bytes}ld", [_n(154800, 8)], "needing 154 kB"),
    ("%25s:%-5d %s", [_s(b"AUHAL.cpp"), _n(416), _s(b"AUHAL")], "                AUHAL.cpp:416   AUHAL"),
    ("error: %@ and %s", [_s(b""), _s(b"x")], "error: (null) and x"),
    ("asset %s", [ul.Item(0x21, None, size=4)], "asset <private>"),
    ("kernel says hi\n", [], "kernel says hi"),
    ("%{BOOL}d %{bool}d %{public,uuid_t}.16P", [_n(1), _n(0), _n(16, 2, 0x10),
     _s(bytes.fromhex("c77f3b16754e4a91b96f814339f0d1df"), 0xF2)], "YES false C77F3B16-754E-4A91-B96F-814339F0D1DF"),
])
def test_messages_as_log_show_prints_them(fmt, values, want):
    assert ul.format_message(fmt, values) == want


def test_a_value_cut_short_and_values_after_a_backtrace():
    # an item whose length has 0x8000 set was cut short (log show appends <…>); with a backtrace (0x1000) the value
    # offsets still count from the values' start, the backtrace included
    backtrace = b"\x01\x00\x12" + bytes([1]) + struct.pack("<H", 1) + uuid.UUID(int=5).bytes + \
        struct.pack("<I", 0x10) + b"\x00"
    backtrace += bytes(-len(backtrace) % 4)
    values = backtrace + b"cut\x00whole\x00"
    at = len(backtrace)
    raw = b"\x22\x02" + b"\x42\x04" + struct.pack("<HH", at, 0x8000 | 3) + b"\x42\x04" + struct.pack("<HH", at + 4, 6)
    rec = ul.LogRecord(ul.Located("main_exe", 0, False), None, None, None, None, None, raw + values)
    got, trace = ul.items(rec)
    assert [(i.value, i.truncated) for i in got] == [(b"cut", True), (b"whole\x00", False)]
    assert trace == [(str(uuid.UUID(int=5)).upper(), 0x10)]
    assert ul.format_message("%{public}@ and %{public}@", got) == "cut<…> and whole"


@pytest.mark.parametrize("flags, fields, created, parent", [
    (0x4, [(0x101, 0x80000000)], 0x101, None),                                       # the first ID
    (0x15, [(0x6EC5, 0x80000000), "pid", (0xC904, 0x80000000)], 0xC904, None),        # the current one (0x1)
    (0x215, [(0xD8F2, 0x80000000), "pid", (0xD8F2, 0x80000000), (0xD8F3, 0x80000000)], 0xD8F3, 0xD8F2),
])
def test_the_activity_created(flags, fields, created, parent):
    # as log show named them on a macOS 27 VM (flags 0x4, 0x15 and 0x215)
    body = b"".join(struct.pack("<Q", 0x2BD) if f == "pid" else struct.pack("<II", *f) for f in fields)
    body += struct.pack("<I", 0x1234)                                                   # pc; shared cache: no more
    act = ul.activity_record(ul.Tracepoint("activity", 1, flags, 0x500, 1, 0, body, (1, 2), 0))
    assert (act.new_id, act.parent, act.pc) == (created, parent, 0x1234)


def test_a_signpost_name_in_the_large_shared_cache():
    # flags 0x822c: large offset and large shared cache for the format, then the name's reference and its own large
    # shared cache value: (2 // 2) << 32 + reference, as log show resolved "configuration" on a macOS 27 VM
    body = struct.pack("<I", 0x030131DC) + struct.pack("<HH", 1, 2) + struct.pack("<H", 0x2D)
    body += struct.pack("<Q", 0x21EED282D1CC4EE0) + struct.pack("<I", 0x0303CB31) + struct.pack("<H", 2) + b"\x00\x00"
    sp = ul.signpost_record(ul.Tracepoint("signpost", 0x81, 0x822C, 0x0303CD40, 1, 0, body, (1, 2), 0))
    assert sp.located.offset == (1 << 32) + 0x0303CD40 and sp.name.offset == (1 << 32) + 0x0303CB31
    assert (sp.subsystem, sp.signpost_id) == (0x2D, 0x21EED282D1CC4EE0)
    assert (ul.SIGNPOST_TYPES[0x81 & 3], ul.SIGNPOST_SCOPES[0x81 & 0xC0]) == ("begin", "process")


def test_damage_inside_a_file_loses_only_the_damaged_part():
    # a firehose chunk cut short after its first record, then a good chunk: the first record and the good chunk are
    # read, the damage noted (an event cannot vanish behind a damaged one: the security review)
    good = _firehose([(4, 0, 0x2, 0x100, 42, 5, b"\x00\x00")])
    cut = bytearray(_firehose([(4, 0, 0x2, 0x100, 41, 1, b"\x00\x00"), (4, 0, 0x2, 0x100, 41, 2, b"\x00\x00")]))
    struct.pack_into("<H", cut, 16 + 16, 0xFFF)                       # its public size claims far more than it has
    data = _header() + _catalog() + _chunkset(bytes(cut) + good)
    notes = []
    got = [e["thread"] for e in ul.events(data, {}, ul.Strings(lambda rel: None), notes)]
    assert 42 in got and 41 in got
    huge = {"a": ["x" * 1000] * 5000}
    import plistlib
    text = ul._bounded_repr(plistlib.loads(plistlib.dumps(huge, fmt=plistlib.FMT_BINARY)))
    assert len(text) < ul.MAX_DUMP_TEXT + 100 and text.endswith("<…cut>")


def test_the_unified_log_command(tmp_path, monkeypatch):
    import types

    from cdexp import cli, files, ops

    from test_execution import _index

    # one log record: main executable's format "hello %d" (flags 0x2), one 4-byte number; a timesync putting Mach
    # time 0 at 2026-10-31T00:00:00Z
    body = struct.pack("<I", 0) + b"\x00\x01" + b"\x00\x04" + struct.pack("<i", 42)
    points = [(4, 0x10, 0x2, 0x100, 7, 24, body)]                        # an Error
    tracev3 = _header() + _catalog() + _chunkset(_firehose(points))
    sync = struct.pack("<HHI", 0xBBB0, 48, 0) + BOOT.bytes + struct.pack("<IIQiI", 125, 3, 0, 0, 0)
    sync += struct.pack("<HHIQQiI", 0x7354, 32, 0, 0, 1793404800 * 10 ** 9, 0, 0)
    contents = {"/private/var/db/diagnostics/Persist/0000000000000001.tracev3": tracev3,
                "/private/var/db/diagnostics/timesync/0000000000000001.timesync": sync,
                "/private/var/db/uuidtext/D3/39377B2AD63AED8AF72A437F8C71FE": _uuidtext([(0x100, b"hello %d\0")])}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=False, matcher=lambda regex: regex, disk=None,
                                    volume=types.SimpleNamespace(fs_type="apfs", label="1:apfs4"))
    opts = types.SimpleNamespace(path=None, after=None, before=None, grep=None, process=None, subsystem=None,
                                 kinds=None, levels=None)
    result = ops.run_unified_log(session, opts, lambda m: None)
    rows = list(result.rows)
    assert len(rows) == 1 and result.summary["events"] == 1
    row = rows[0]
    # the chunk's base (1000) and the record's delta (24): 1,024 ticks of 125/3 ns, 42,666 ns after the sync
    assert (row["time"], row["kind"], row["level"], row["message"]) == ("2026-10-31T00:00:00.000042666Z", "log",
                                                                        "Error", "hello 42")
    assert (row["process"], row["pid"], row["euid"]) == ("/usr/libexec/demo", 1, 501)
    for filtered in ({"grep": "nothing"}, {"levels": ["Fault"]}, {"after": "2026-11-01T00:00:00Z"},
                     {"process": "launchd"}):
        assert list(ops.run_unified_log(session, types.SimpleNamespace(**{**vars(opts), **filtered}),
                                        lambda m: None).rows) == []
    assert cli.build_parser().parse_args(["unified-log", "--level", "Error", "d"]).func is cli.cmd_unified_log
    from cdexp.gui import analysis, server
    assert "unified-log" in server.FEATURES
    assert analysis.Analyses._options("unified-log", {"process": "Safari", "levels": ["Error"]}).process == "Safari"
    with pytest.raises(Exception, match="grep"):
        analysis.Analyses._options("unified-log", {"grep": "("})
    # a bad time is the API's 400, never a SystemExit out of the handler thread (the engineering review's D-806)
    from cdexp.gui.state import ApiError

    with pytest.raises(ApiError) as refused:
        analysis.Analyses._options("unified-log", {"after": "yesterday-ish"})
    assert refused.value.status == 400 and str(refused.value).startswith("after: not an ISO 8601 time")


def test_a_catalog_that_lies_about_times_hides_nothing_unless_fast():
    # the catalog dates the chunkset a day later than its record (a crafted file): read in full by default; with a
    # window (--fast) it is skipped and the skip is noted; a catalog whose date count does not match its chunksets is
    # not trusted at all (the security review)
    sync = struct.pack("<HHI", 0xBBB0, 48, 0) + BOOT.bytes + struct.pack("<IIQiI", 125, 3, 0, 0, 0)
    sync += struct.pack("<HHIQQiI", 0x7354, 32, 0, 0, 1793404800 * 10 ** 9, 0, 0)
    boots = {}
    ul.read_timesync(sync, boots)
    day = 86400 * 10 ** 9 * 3 // 125
    point = [(4, 0, 0x2, 0x100, 42, 5, b"\x00\x00")]
    lying = _header() + _catalog([(day, day + 10)]) + _chunkset(_firehose(point))
    window = (1793404800 * 10 ** 9, 1793404801 * 10 ** 9)
    strings = ul.Strings(lambda rel: None)
    assert [e["thread"] for e in ul.events(lying, boots, strings)] == [42]
    notes = []
    assert list(ul.events(lying, boots, strings, notes, window=window)) == []
    assert any("1 chunkset(s) not read" in n for n in notes)
    mismatched = _header() + _catalog([(day, day + 10), (day, day + 10)]) + _chunkset(_firehose(point))
    assert [e["thread"] for e in ul.events(mismatched, boots, strings, window=window)] == [42]


def test_a_short_uuid_a_truncated_cache_and_hex_floats():
    """The engineering review's D-427 (2026-12-15): a log record whose UUID-relative string reference (flags 0xA) has
    too few bytes raised ValueError from uuid.UUID, which the per-record guard did not catch, so the rest of the file
    was lost; a truncated dsc raised struct.error, which Strings did not cache, so it was re-read for each record;
    and %a printed Python's ascii() rather than C's hexadecimal float."""
    pc = struct.pack("<I", 0x1100)
    short = _firehose([(4, 0, 0xA, 0x100, 41, 1, pc + b"\x01\x02"), (4, 0, 0x2, 0x100, 42, 2, pc + b"\x00\x00")])
    data = _header() + _catalog() + _chunkset(short)
    got = [e["thread"] for e in ul.events(data, {}, ul.Strings(lambda rel: None), [])]
    assert 42 in got
    reads = []
    lib = uuid.UUID(int=9)
    truncated = _dsc([(0x200, b"shared %s\0", 0)], [(lib, b"/usr/lib/libdemo.dylib")])[:40]
    strings = ul.Strings(lambda rel: reads.append(rel) or truncated)
    assert strings.dsc(str(lib).upper()) is None and strings.dsc(str(lib).upper()) is None and len(reads) == 1
    assert ul.format_message("%a %A %a", [ul.Item(0x00, struct.unpack("<q", struct.pack("<d", 1.5))[0], size=8),
                                         ul.Item(0x00, struct.unpack("<q", struct.pack("<d", 1.5))[0], size=8),
                                         ul.Item(0x00, struct.unpack("<q", struct.pack("<d", 0.1))[0], size=8)]) \
        == "0x1.8p+0 0X1.8P+0 0x1.999999999999ap-4"      # as macOS's own printf writes them


def _records(first, count):
    return _firehose([(4, 0, 0x2, 0x100, first + i, i, b"\x00\x00") for i in range(count)])


def _threads(data, notes=None, **kw):
    return [e["thread"] for e in ul.events(data, {}, ul.Strings(lambda rel: None), notes, **kw)]


def test_a_damaged_file_gives_every_event_that_can_still_be_read():
    """A log cut short, or with one damaged chunk header, gave no event at all: the chunk list was built whole before
    the first event. Each kind of damage now costs itself, and is said."""
    sets = [_chunkset(_records(100 * k, 10)) for k in range(4)]
    head = _header() + _catalog([(0, 1)] * 4)
    whole = head + b"".join(sets)
    every = [100 * k + i for k in range(4) for i in range(10)]
    notes = []
    assert _threads(whole, notes) == every and notes == []                    # undamaged: all, and nothing to say

    def damaged(at, raw):
        data = bytearray(whole)
        data[at:at + len(raw)] = raw
        notes = []
        return _threads(bytes(data), notes), "; ".join(notes)

    second = len(head) + len(sets[0])
    assert _threads(whole[:-8], notes) == every and "cut short or damaged" in notes[0]           # its last 8 bytes gone
    notes = []
    got = _threads(whole[:-150], notes)                     # cut inside the last chunkset: its first records are there
    assert got[:30] == every[:30] and 30 < len(got) < 40 and "read as far as it goes" in notes[0]
    notes = []
    assert _threads(whole + struct.pack("<IIQ", ul.CHUNKSET, 0, 1 << 20), notes) == every and len(notes) == 1
    notes = []
    assert _threads(whole + b"\x0d\x60\0\0\0\0", notes) == every and "not a whole chunk" in notes[0]
    # one chunkset's size: past the end, too large (over the next one), too small; its contents have their own end
    for size in (1 << 40, len(sets[1]) + 8, 24):
        got, said = damaged(second + 8, struct.pack("<Q", size))
        assert got == every and f"reading went on at the next chunk found by its tag, at {second + len(sets[1])}" in said
    got, said = damaged(second, b"\x77\x77")                                  # its tag: only its own events are lost
    assert got == [t for t in every if not 100 <= t < 110] and "not known" in said
    got, said = damaged(second + 16 + 8 + 8, struct.pack("<Q", 1 << 40))       # a chunk inside it: that one's size
    assert got == every and "the chunkset at" in said


def test_a_damaged_or_lost_catalog_gives_no_wrong_process():
    """A damaged catalog ended the file. Its chunksets are read with what the catalog before holds, less what can
    differ between two (a process's subsystem numbers did in real files), and that is said."""
    point = [(4, 0, 0x2 | 0x200, 0x100, 42, 5, struct.pack("<IH", 0, 3) + b"\x00\x00")]
    head = _header() + _catalog([(0, 1)]) + _chunkset(_firehose(point))
    strings = ul.Strings({"D3/39377B2AD63AED8AF72A437F8C71FE": _uuidtext([(0x100, b"hello\0")])}.get)

    def read(second):
        notes = []
        return [(e["subsystem"], e["pid"], e["euid"], e["message"]) for e in
                ul.events(head + second + _chunkset(_firehose(point)), {}, strings, notes)], notes

    own, theirs = ("com.example.sub", 1, 501, "hello"), (None, 1, None, "hello")
    assert read(_catalog([(0, 1)])) == ([own, own], [])
    bad = bytearray(_catalog([(0, 1)]))
    struct.pack_into("<I", bad, 16 + 24 + 32 + 24 + 32, 0xFFFFFF)                    # its process's image count
    got, notes = read(bytes(bad))
    assert got == [own, theirs] and "catalog at" in notes[0] and "is damaged" in notes[0]
    lost = bytearray(_catalog([(0, 1)]))
    lost[0] ^= 0x40                                                             # its tag: not seen as a catalog at all
    got, notes = read(bytes(lost))
    assert got == [own, theirs] and any("no catalog could be read" in n for n in notes)
    # one chunkset not read, its place known: those after it are still that catalog's, which counts it
    broken = bytearray(_chunkset(_firehose(point)))
    broken[0] ^= 0x40
    data = _header() + _catalog([(0, 1)] * 3) + _chunkset(_firehose(point)) + bytes(broken) + _chunkset(_firehose(point))
    notes = []
    assert [e["subsystem"] for e in ul.events(data, {}, strings, notes)] == ["com.example.sub"] * 2 and len(notes) == 1
    notes = []                                                                  # and none before it
    data = _header() + _chunkset(_firehose(point))
    assert [(e["thread"], e["pid"]) for e in ul.events(data, {}, strings, notes)] == [(42, None)]
    assert any("no catalog could be read" in n for n in notes)
    notes = []
    data = _chunk(ul.HEADER, 0x11, b"short") + _catalog([(0, 1)]) + _chunkset(_firehose(point))
    assert [e["thread"] for e in ul.events(data, {}, strings, notes)] == [42] and "no header" in " ".join(notes)


def test_a_chunkset_cut_short_or_damaged_inside():
    from dissect.util.compression import lz4

    # LZ4: a literal run, then a match of 40 bytes 4 back, then the last literals; cut in the last run
    block = bytes([0x4F]) + b"abcd" + b"\x04\x00" + bytes([21]) + bytes([0x80]) + b"the end."
    plain = b"abcd" * 11 + b"the end."
    assert lz4.decompress(block, len(plain)) == plain
    for cut in range(len(block) + 1):
        start = ul._lz4_start(block[:cut], len(plain))
        assert plain.startswith(start) and (cut < 8 or len(start) >= 44)
    good = b"bv41" + struct.pack("<II", len(plain), len(block)) + block
    out = bytearray()
    with pytest.raises(ul.LogError, match="cut short"):
        ul._decompress((good + good)[:-3], 0, 2 * len(good) - 3, out, [0])
    assert out == plain + plain[:-3]
    out = bytearray()
    with pytest.raises(ul.LogError, match="unknown block"):
        ul._decompress(good + b"xxxx" + good, 0, 2 * len(good) + 4, out, [0])
    assert out == plain
    # LZBITMAP: the whole chunks before the damaged one, nothing of it
    stream = _lzbitmap12(b"ABCDEFGH", [(9, None, None)])
    stream = stream[:-6] + _lzbitmap12(b"A", [(15, None, 99)])[4:]                  # a distance past the output
    out = bytearray(b"")
    with pytest.raises(ul.LogError, match="distance"):
        ul._decompress(stream, 0, len(stream), out, [0])
    assert out == b"ABCDEFGH"


def test_a_record_cut_short_says_so():
    values = struct.pack("<I", 0) + b"\x00\x01" + b"\x22\x04" + struct.pack("<HH", 0, 30) + b"x" * 30
    inner = _firehose([(4, 0, 0x2, 0x100, 41, 1, values), (4, 0, 0x2, 0x100, 42, 2, values)])
    data = _header() + _catalog([(0, 1)]) + _chunkset(inner)
    strings = ul.Strings({"D3/39377B2AD63AED8AF72A437F8C71FE": _uuidtext([(0x100, b"%s\0")])}.get)
    got = [e["message"] for e in ul.events(data[:-30], {}, strings)]
    assert got[0] == "x" * 30 and got[1].endswith(ul.CUT) and "x" * 30 not in got[1]


def test_a_catalogs_names_are_kept_once_and_bounded(monkeypatch):
    long = b"A" * 60000
    proc = struct.pack("<HHHHQIIIIII", 0, 0, 0, 0xFFFF, 1, 7, 1, 501, 0, 0, 0) + struct.pack("<II", 5000, 0)
    raw = struct.pack("<HHHHH", 0, len(long), 1, 0, 0) + bytes(14) + long
    same = raw + proc + b"".join(struct.pack("<HHH", i, 0, 0) for i in range(5000))
    names = {id(n) for pair in ul.read_catalog(same, 0, len(same)).processes[(1, 7)].subsystems.values() for n in pair}
    assert len(names) == 1
    apart = raw + proc + b"".join(struct.pack("<HHH", i, i, i) for i in range(5000))       # offsets into one string
    damage = []
    subs = ul.read_catalog(apart, 0, len(apart), damage).processes[(1, 7)].subsystems
    assert sum(len(a) for a, _ in subs.values()) < ul.MAX_NAMES + 60000 + 5000 * 10 and "not read" in damage[0]
    monkeypatch.setattr(ul, "MAX_ENTRIES", 4999)
    with pytest.raises(ul.LogError, match="more than 4999"):
        ul.read_catalog(same, 0, len(same))


def test_a_uuidtext_offset_is_found_as_a_search_from_the_first_range_finds_it():
    import random

    rnd = random.Random(3)
    for _ in range(200):
        ranges = [(rnd.randrange(40), rnd.randrange(12)) for _ in range(rnd.randrange(8))]
        at, entries = 0, []
        for start, size in ranges:
            entries.append((start, size, at))
            at += size
        data = bytes(rnd.randrange(65, 91) for _ in range(at)) + b"\0"
        text = ul.UuidText(entries, data, "")
        for offset in range(-1, 60):
            want = next((ul._cstring(data, a + offset - s) for s, n, a in entries if s <= offset < s + n), None)
            assert text.string(offset) == want


def test_a_uuidtext_of_many_ranges_is_not_searched_for_each_record():
    class Counted(list):
        reads = 0

        def __iter__(self):
            Counted.reads += 1
            return super().__iter__()

    text = ul.UuidText(Counted((k * 10, 10, 0) for k in range(1000)), b"x\0", "")
    before = Counted.reads
    for k in range(50):
        text.string(k)
    assert Counted.reads == before


def test_the_memory_a_file_takes_is_bounded_and_nothing_is_lost_by_it(monkeypatch):
    """Every chunkset of a file was held at once, with no limit on their sum. Those past the limit are decompressed
    again when reached: the same events."""
    data = _header() + _catalog([(0, 1)] * 6) + b"".join(_chunkset(_records(100 * k, 5)) for k in range(6))
    want, notes = _threads(data), []
    calls = []
    real = ul._decompress
    monkeypatch.setattr(ul, "_decompress", lambda d, at, size, out, work: calls.append(at) or real(d, at, size, out, work))
    monkeypatch.setattr(ul, "MAX_HELD", 500)
    assert _threads(data, notes) == want and notes == []
    assert 6 < len(calls) <= 11                                        # the first held, the rest read a second time
    monkeypatch.setattr(ul, "MAX_FILE_CONTENTS", 500)
    got = _threads(data, notes)
    assert got == want[:len(got)] and 0 < len(got) < 30 and "the most read of a file" in notes[0]


def test_oversize_records_kept_are_bounded(monkeypatch):
    big = b"".join(_chunk(ul.OVERSIZE, 0, struct.pack("<QIBBHQIHH", 1, 7, 0, 0, 0, 0, k, 8, 0) + bytes(8))
                   for k in range(10))
    data, notes = _header() + _catalog([(0, 1)]) + _chunkset(big + _records(0, 2)), []
    assert _threads(data, notes) == [0, 1] and notes == []
    monkeypatch.setattr(ul, "MAX_OVERSIZE", 1000)
    assert _threads(data, notes) == [0, 1] and "7 oversize record(s) not kept" in notes[0]


def test_a_files_notes_are_bounded(monkeypatch):
    monkeypatch.setattr(ul, "MAX_NOTES", 3)
    bad = _chunk(ul.CHUNKSET, 0, b"xxxx")
    notes = []
    assert _threads(_header() + _catalog([(0, 1)] * 9) + bad * 8 + _chunkset(_records(0, 1)), notes) == [0]
    assert len(notes) == 4 and "5 more" in notes[-1]


def test_a_block_that_gives_its_contents_as_nothing_is_not_decompressed(monkeypatch):
    """The review of this branch: a size of 0 passes any limit, and dissect's Python LZ4 decoder takes it for "find the
    size yourself"; the native one refuses it. A result of another length than the block says is refused too."""
    from dissect.util.compression import lz4

    asked = []
    monkeypatch.setattr(lz4, "decompress", lambda block, size: asked.append(size) or b"longer than it says")
    empty = b"bv41" + struct.pack("<II", 0, 9) + bytes(9) + b"bv4$"
    with pytest.raises(ul.LogError, match="as 0 bytes"):
        ul.decompress(empty, 0, len(empty))
    assert asked == []
    other = b"bv41" + struct.pack("<II", 4, 9) + bytes(9) + b"bv4$"
    with pytest.raises(ul.LogError, match="gives 19 bytes, not the 4"):
        ul.decompress(other, 0, len(other))


def test_many_damaged_chunks_do_not_crowd_out_what_is_said_once(monkeypatch):
    monkeypatch.setattr(ul, "MAX_NOTES", 2)
    monkeypatch.setattr(ul, "MAX_OVERSIZE", 1)
    big = b"".join(_chunk(ul.OVERSIZE, 0, struct.pack("<QIBBHQIHH", 1, 7, 0, 0, 0, 0, k, 8, 0) + bytes(8))
                   for k in range(3))
    monkeypatch.setattr(ul, "MAX_FILE_CONTENTS", 200)
    data = _catalog([(0, 1)] * 9) + _chunk(ul.CHUNKSET, 0, b"xxxx") * 5 + _chunkset(big) * 3          # and no header
    notes = []
    _threads(data, notes)
    said = " ".join(notes)
    assert "no header could be read" in said and "oversize record(s) not kept" in said and "the most read of" in said
    assert "3 more notes" in said


def test_a_tag_is_searched_for_once_however_many_places_are_damaged(monkeypatch):
    class Counted(bytes):
        searched = 0

        def find(self, what, start=0, *rest):
            found = bytes.find(self, what, start, *rest)
            Counted.searched += (found if found >= 0 else len(self)) - start
            return found

    one = struct.pack("<IIQ", 0x77, 0, 1 << 40) + _chunkset(bytes(64))
    data = Counted(_header() + _catalog() + one * 300 + _catalog())       # one tag nowhere, one far ahead
    notes = []
    got = list(ul.readable_chunks(data, ul.FILE_TAGS, lambda *n: notes.append(n), "the file"))
    assert len(got) == 303 and Counted.searched <= 3 * len(data)
    monkeypatch.setattr(ul, "MAX_RECOVERIES", 50)
    notes = []
    got = list(ul.readable_chunks(data, ul.FILE_TAGS, lambda *n: notes.append(n), "the file"))
    assert len(got) == 51 and "more than 50 damaged places" in notes[-1][0] and notes[-1][1]


def test_a_chunkset_that_fails_late_is_charged_for_its_decoding(monkeypatch):
    big = bytes(3000)
    late = _chunk(ul.CHUNKSET, 0, b"bv41" + struct.pack("<II", 3000, 4) + b"\xff\xff\xff\xff" + b"bv4$")
    bitmap = _lzbitmap12(b"ABCDEFGH" * 2, [(9, None, None)] * 2 + [(15, None, 99)])              # fails after 16 bytes
    work, out = [0], bytearray()
    with pytest.raises(ul.LogError):
        ul._decompress(bitmap, 0, len(bitmap), out, work)
    assert out == b"" and work[0] >= 16
    monkeypatch.setattr(ul, "MAX_FILE_CONTENTS", 10_000)
    notes = []
    assert _threads(_header() + _catalog([(0, 1)] * 9) + late * 8 + _chunkset(_records(0, 1)), notes) == []
    assert any(n.startswith("5 chunkset(s) from") for n in notes) and len(big) * 4 > 10_000
