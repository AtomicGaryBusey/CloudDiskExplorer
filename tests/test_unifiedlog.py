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
    session = types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=False, disk=None,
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
