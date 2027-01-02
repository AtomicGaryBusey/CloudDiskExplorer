"""EXIF and GPS from photos (cdexp/exif.py; cdexp exif, the exif analysis and stat).

The fixtures are built here byte by byte (CIPA DC-008: a JPEG APP1 "Exif" segment holding a little-endian TIFF with
IFD0, the EXIF IFD and the GPS IFD), so no third-party photo is needed; the damaged ones are the same bytes cut short
or with an offset or a count changed."""

import io
import json
import struct
import time
import types

import pytest
from workcount import at_most

from cdexp import cli, exif, files, ops
from cdexp.index import Index

ASCII, SHORT, LONG, RATIONAL, UNDEFINED = 2, 3, 4, 5, 7
SIZES = {ASCII: 1, SHORT: 2, LONG: 4, RATIONAL: 8, UNDEFINED: 1}


def _value(kind, value):
    if kind == ASCII:
        return value.encode() + b"\0", len(value) + 1
    if kind in (UNDEFINED, 1):
        return value, len(value)
    if kind == RATIONAL:
        return b"".join(struct.pack("<II", n, d) for n, d in value), len(value)
    fmt = {SHORT: "<H", LONG: "<I"}[kind]
    values = value if isinstance(value, list) else [value]
    return b"".join(struct.pack(fmt, v) for v in values), len(values)


def _ifd(entries, at):
    """An IFD at TIFF offset `at` with its out-of-line values after it. entries: [(tag, type, value)]; a value of
    None is a pointer filled in later (returned with its position)."""
    data_at = at + 2 + 12 * len(entries) + 4
    head, tail, pointers = struct.pack("<H", len(entries)), b"", {}
    for tag, kind, value in sorted(entries, key=lambda e: e[0]):
        raw, count = _value(kind, value)
        if len(raw) <= 4:
            head += struct.pack("<HHI", tag, kind, count) + raw.ljust(4, b"\0")
        else:
            head += struct.pack("<HHII", tag, kind, count, data_at + len(tail))
            tail += raw + b"\0" * (len(raw) & 1)
    return head + b"\0\0\0\0" + tail


def tiff(ifd0, exif_ifd=None, gps=None):
    """A little-endian TIFF: IFD0 with pointers to the EXIF and GPS IFDs when given."""
    entries = list(ifd0)
    if exif_ifd is not None:
        entries.append((0x8769, LONG, 0))
    if gps is not None:
        entries.append((0x8825, LONG, 0))
    first = _ifd(entries, 8)
    out = b"II*\0" + struct.pack("<I", 8) + first
    for tag, sub in ((0x8769, exif_ifd), (0x8825, gps)):
        if sub is None:
            continue
        where = len(out)
        # point IFD0's entry at it: entries are sorted, so find the tag's slot
        tags = sorted(e[0] for e in entries)
        slot = 8 + 2 + 12 * tags.index(tag) + 8
        out = out[:slot] + struct.pack("<I", where) + out[slot + 4:]
        out += _ifd(sub, where)
    return out


def jpeg(body):
    app1 = b"Exif\0\0" + body
    return b"\xff\xd8" + b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 + b"\xff\xd9"


IFD0 = [(0x010F, ASCII, "Canon"), (0x0110, ASCII, "Canon EOS 80D"), (0x0131, ASCII, "Firmware 1.0.2"),
        (0x0132, ASCII, "2024:05:01 10:00:00"), (0x0112, SHORT, 6)]
EXIF_IFD = [(0x9003, ASCII, "2024:05:01 09:59:58"), (0x9004, ASCII, "2024:05:01 09:59:58"),
            (0x9011, ASCII, "+02:00"), (0x9291, ASCII, "25"), (0xA002, LONG, 6000), (0xA003, LONG, 4000)]
GPS = [(0x0000, 1, b"\x02\x03\x00\x00"), (0x0001, ASCII, "S"), (0x0002, RATIONAL, [(15, 1), (25, 1), (3027, 100)]),
       (0x0003, ASCII, "E"), (0x0004, RATIONAL, [(28, 1), (17, 1), (6, 1)]), (0x0005, 1, b"\x00"),
       (0x0006, RATIONAL, [(12505, 10)]), (0x0007, RATIONAL, [(7, 1), (59, 1), (575, 10)]),
       (0x0012, ASCII, "WGS-84"), (0x001D, ASCII, "2024:05:01")]
PHOTO = jpeg(tiff(IFD0, EXIF_IFD, GPS))


def _read(data):
    return exif.read(io.BytesIO(data), len(data))


def test_a_photo_with_gps():
    p = _read(PHOTO)
    assert (p.make, p.model, p.software) == ("Canon", "Canon EOS 80D", "Firmware 1.0.2")
    assert p.datetime_original == "2024-05-01T09:59:58.25+02:00"        # with SubSecTimeOriginal and its offset
    assert p.datetime_digitized == "2024-05-01T09:59:58" and p.datetime == "2024-05-01T10:00:00"   # no offsets
    assert p.latitude == pytest.approx(-(15 + 25 / 60 + 30.27 / 3600)) and p.latitude < 0     # south
    assert p.longitude == pytest.approx(28 + 17 / 60 + 6 / 3600)
    # As stored, beside the decimal form (the cdexp MCP server's round 31)
    assert p.latitude_dms.startswith("15° 25' 30.27\" S (15/1 25/1 ")
    assert p.longitude_dms.startswith("28° 17' 6\" E (28/1 17/1 ")
    assert (p.altitude, p.gps_time, p.map_datum) == (1250.5, "2024-05-01T07:59:57.500Z", "WGS-84")
    assert (p.orientation, p.width, p.height) == ("6 (Rotated 90 CW)", 6000, 4000)
    assert any("DateTimeDigitized, DateTime: the writer's local clock (the camera's, or the software that saved it), "
               "no offset recorded" in n for n in p.notes)
    assert not p.datetime_digitized.endswith("Z")


def test_below_sea_level_west_and_north():
    gps = [(0x0001, ASCII, "N"), (0x0002, RATIONAL, [(31, 1), (30, 1), (0, 1)]), (0x0003, ASCII, "W"),
           (0x0004, RATIONAL, [(35, 1), (30, 1), (0, 1)]), (0x0005, 1, b"\x01"), (0x0006, RATIONAL, [(430, 1)])]
    p = _read(jpeg(tiff(IFD0[:1], [], gps)))
    assert (p.latitude, p.longitude, p.altitude) == (31.5, -35.5, -430.0)
    assert p.gps_time is None and p.datetime_original is None


def test_a_tiff_and_a_file_without_exif():
    p = _read(tiff(IFD0, EXIF_IFD))
    assert p.exif and p.model == "Canon EOS 80D" and p.latitude is None
    none = _read(b"\xff\xd8\xff\xe0" + b"\0" * 100)
    assert not none.exif and "no EXIF found" in none.notes


def test_values_that_are_not_valid():
    gps = [(0x0001, ASCII, "N"), (0x0002, RATIONAL, [(91, 1), (0, 1), (0, 1)]), (0x0003, ASCII, "E"),
           (0x0004, RATIONAL, [(10, 0), (0, 1), (0, 1)]), (0x0007, RATIONAL, [(25, 1), (0, 1), (0, 1)])]
    ifd0 = [(0x0132, ASCII, "0000:00:00 00:00:00")]
    p = _read(jpeg(tiff(ifd0, [(0x9003, ASCII, "2024:13:01 00:00:00"), (0x9011, ASCII, "02:00")], gps)))
    assert (p.latitude, p.longitude, p.gps_time, p.datetime, p.datetime_original) == (None,) * 5
    text = " ".join(p.notes)
    assert "outside ±90" in text and "nonzero denominators" in text and "not a valid time of day" in text
    assert "DateTime is blank or zero" in text and "not a valid date and time" in text
    zero = _read(jpeg(tiff([], [], [(0x0001, ASCII, "N"), (0x0002, RATIONAL, [(0, 1)] * 3), (0x0003, ASCII, "E"),
                                    (0x0004, RATIONAL, [(0, 1)] * 3)])))
    assert (zero.latitude, zero.longitude) == (0, 0) and any("without a fix" in n for n in zero.notes)
    # r1205: an altitude with no position (a camera with no fix writes 0): kept as the file has it, and said so
    alone = _read(jpeg(tiff([], [], [(0x0006, RATIONAL, [(0, 1)])])))
    assert (alone.latitude, alone.altitude) == (None, 0) and \
        "GPS altitude 0 m with no position (no latitude and longitude): likely not a measurement" in " ".join(alone.notes)
    placed = _read(jpeg(tiff([], [], [(0x0001, ASCII, "N"), (0x0002, RATIONAL, [(31, 1), (0, 1), (0, 1)]),
                                      (0x0003, ASCII, "E"), (0x0004, RATIONAL, [(35, 1), (0, 1), (0, 1)]),
                                      (0x0006, RATIONAL, [(0, 1)])])))
    assert placed.altitude == 0 and not any("no position" in n for n in placed.notes)    # with a position: no note


def _damaged():
    body = tiff(IFD0, EXIF_IFD, GPS)
    out = {f"truncated at {n}": jpeg(body)[:n] for n in (4, 12, 30, 60, 120, len(PHOTO) - 40)}
    # IFD0's first entry's value offset (Make, "Canon\0" is 6 bytes so it is out of line) far past the end
    out["offset out of range"] = jpeg(body[:18] + struct.pack("<I", 0x7FFFFFF0) + body[22:])
    out["IFD0 offset out of range"] = jpeg(body[:4] + struct.pack("<I", 0xFFFFFFF0) + body[8:])
    out["huge count"] = jpeg(body[:14] + struct.pack("<I", 0xFFFFFFFF) + body[18:])
    out["huge entry count"] = jpeg(body[:8] + struct.pack("<H", 0xFFFF) + body[10:])
    looped = bytearray(body)                      # IFD0's next-IFD pointer back to itself
    count, = struct.unpack_from("<H", looped, 8)
    struct.pack_into("<I", looped, 10 + 12 * count, 8)
    out["IFD loop"] = jpeg(bytes(looped))
    out["APP1 length past the end"] = PHOTO[:4] + b"\xff\xff" + PHOTO[6:]
    out["not a TIFF"] = jpeg(b"XX*\0" + body[4:])
    return out


@pytest.mark.parametrize("name", sorted(_damaged()))
def test_damaged_exif_becomes_a_note(name):
    data = _damaged()[name]
    # a count, not a time: no damaged field sends the reader round again. A few thousand lines each, and for a directory
    # claiming 65,535 entries, those there are bytes for
    with at_most(6_000_000 if name == "huge entry count" else 20_000, exif):
        p = _read(data)                       # never raises
    assert isinstance(p, exif.Photo)
    assert p.exif or p.notes
    if name == "offset out of range":         # the one value lost, the rest kept
        assert p.make is None and p.model == "Canon EOS 80D" and p.latitude is not None
    if name in ("truncated at 4", "truncated at 12"):
        assert not p.exif and any(n.startswith("EXIF not read") for n in p.notes)
    if name in ("truncated at 60", "truncated at 120"):
        assert any("runs past the end of the file" in n for n in p.notes)


def test_reads_stay_in_the_window():
    class Counting(io.BytesIO):
        most = 0

        def read(self, size=-1):
            data = super().read(size)
            Counting.most = max(Counting.most, self.tell())
            return data

    big = PHOTO + b"\0" * (exif.MAX_EXIF_READ + 1000)
    p = exif.read(Counting(big), len(big))
    assert p.model == "Canon EOS 80D" and Counting.most <= exif.MAX_EXIF_READ
    assert not any("not read" in n for n in p.notes)
    Counting.most = 0                             # a count of 4 GiB on Make: ExifRead reads it, up to the window
    huge = _damaged()["huge count"] + b"\1" * (exif.MAX_EXIF_READ + 1000)
    import tracemalloc

    tracing = tracemalloc.is_tracing()
    tracemalloc.start()
    tracemalloc.reset_peak()
    held = tracemalloc.get_traced_memory()[0]
    p = exif.read(Counting(huge), len(huge))
    peak = tracemalloc.get_traced_memory()[1] - held      # what the read itself took
    if not tracing:
        tracemalloc.stop()
    assert peak < 4 * exif.MAX_EXIF_READ, peak    # the read is sized by the window, not the count (4.1 GB before)
    assert Counting.most <= exif.MAX_EXIF_READ
    assert len(p.make or "") <= exif.MAX_EXIF_TEXT
    none = exif.read(io.BytesIO(b"\0" * (exif.MAX_EXIF_READ + 1)), exif.MAX_EXIF_READ + 1)
    assert none.notes == [f"no EXIF found in its first {exif.MAX_EXIF_READ} bytes (the rest is not read)"]


def _session(tmp_path, monkeypatch, contents):
    rows = [("/", None, "", "dir", 0, 5, 0), ("/DCIM", "/", "DCIM", "dir", 0, 6, 0)]
    for path, (data, deleted) in contents.items():
        parent, name = path.rsplit("/", 1)
        rows.append((path, parent or "/", name, "file", len(data), 10 + len(rows), deleted))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "open_entry", lambda volume, row, *a, **k: (io.BytesIO(contents[row["path"]][0]), [], 1))
    return types.SimpleNamespace(index=ix, case_insensitive=True, disk=None,
                                 volume=types.SimpleNamespace(fs_type="ntfs", label="0"))


def test_the_command_over_an_index(tmp_path, monkeypatch):
    contents = {"/DCIM/IMG_0001.JPG": (PHOTO, 0), "/DCIM/renamed.dat": (PHOTO, 0), "/DCIM/notes.txt": (b"hello", 0),
                "/DCIM/gone.jpg": (jpeg(tiff(IFD0)), 1), "/DCIM/broken.jpg": (PHOTO[:30], 0)}
    session = _session(tmp_path, monkeypatch, contents)
    result = ops.run_exif(session, types.SimpleNamespace(path=["/DCIM", "/nowhere"]), lambda m: None)
    found = {r["file"]: r for r in result.rows}
    assert sorted(found) == ["/DCIM/IMG_0001.JPG", "/DCIM/broken.jpg", "/DCIM/gone.jpg", "/DCIM/renamed.dat"]
    first = found["/DCIM/IMG_0001.JPG"]
    assert (first["latitude"], first["map_datum"], first["datetime_original"]) == (
        pytest.approx(-15.4250750), "WGS-84", "2024-05-01T09:59:58.25+02:00")
    assert found["/DCIM/renamed.dat"]["model"] == "Canon EOS 80D"            # found by its type, not its name
    assert found["/DCIM/gone.jpg"]["deleted"] is True and found["/DCIM/broken.jpg"]["latitude"] is None
    assert result.summary["files"] == 4 and result.summary["with_gps"] == 2
    assert any("not found: /nowhere" in n for n in result.notes)
    assert any("local clock" in n for n in result.notes)
    csv_text = "".join(result.renderers["csv"]([first], {}))
    assert csv_text.startswith("file,deleted,media,make,model") and "-15.425075" in csv_text
    assert json.loads("".join(result.renderers["json"]([first], {})))["gps_time"] == "2024-05-01T07:59:57.500Z"


def test_the_parser_and_stat(tmp_path, monkeypatch, capsys):
    args = cli.build_parser().parse_args(["exif", "disk.vhd", "-v", "1", "--format", "json", "/DCIM", "/x.jpg"])
    assert (args.func, args.path, args.format) == (cli.cmd_exif, ["/DCIM", "/x.jpg"], "json")
    fields = cli._exif_fields(types.SimpleNamespace(volume=None), {"name": "IMG.JPG", "size": len(PHOTO)},
                              opened=io.BytesIO(PHOTO))
    shown = dict(fields)
    assert shown["GPS position"].startswith("-15.425075, 28.285") and "WGS-84" in shown["GPS position"]
    assert shown["taken (EXIF DateTimeOriginal)"] == "2024-05-01T09:59:58.25+02:00"
    plain = dict(cli._exif_fields(None, {"name": "a.jpg", "size": 10}, opened=io.BytesIO(jpeg(tiff(IFD0)))))
    assert "GPS position" not in plain and "taken (EXIF DateTimeOriginal)" not in plain


def test_gui_kind_and_feature():
    from cdexp.gui import analysis
    from cdexp.gui import server as gui_server
    from cdexp.gui.state import ApiError

    assert "exif" in gui_server.FEATURES and analysis.KINDS["exif"][0] is None
    assert analysis.Analyses._options("exif", {"path": "/DCIM"}).path == ["/DCIM"]
    assert analysis.Analyses._options("exif", {"path": ["/a", "/b.jpg"]}).path == ["/a", "/b.jpg"]
    assert "exif-default-path" in gui_server.FEATURES
    assert analysis.Analyses._options("exif", {}).path is None and analysis.Analyses._options("exif", {"path": ""}).path is None
    with pytest.raises(ApiError):
        analysis.Analyses._options("exif", {"path": 5})


def test_no_path_reads_every_file_named_as_an_image_and_names_what_contents_found(tmp_path, monkeypatch):
    """The cdexp MCP server's round 17: a default path, and the files found by their contents named."""
    contents = {"/DCIM/IMG_0001.JPG": (PHOTO, 0), "/DCIM/renamed.dat": (PHOTO, 0), "/DCIM/gone.jpg": (PHOTO, 1),
                "/DCIM/photo.jpg.qce": (bytes(range(256)) * 8, 0)}
    session = _session(tmp_path, monkeypatch, contents)
    every = ops.run_exif(session, types.SimpleNamespace(path=None), lambda m: None)
    assert sorted(r["file"] for r in every.rows) == ["/DCIM/IMG_0001.JPG", "/DCIM/gone.jpg"]   # by name only
    assert any("with no path" in n for n in every.notes)
    under = ops.run_exif(session, types.SimpleNamespace(path=["/DCIM"]), lambda m: None)
    found = {r["file"]: r for r in under.rows}
    assert found["/DCIM/renamed.dat"]["note"].startswith("found by its contents")
    assert found["/DCIM/IMG_0001.JPG"]["note"] is None or "found by its contents" not in found["/DCIM/IMG_0001.JPG"]["note"]
    assert any("1 are images: /DCIM/renamed.dat" in n for n in under.notes)
    # and the one that is not, named with what it was read as (the MCP server's round r1221: a .qce, only counted)
    said = next(n for n in under.notes if "without an image extension" in n)
    assert said.startswith("2 file(s) without an image extension") and "; not images: /DCIM/photo.jpg.qce (" in said
    assert cli.build_parser().parse_args(["exif", "d"]).path == []


def test_a_long_walk_reports_progress_and_can_be_cancelled(tmp_path, monkeypatch):
    """The same round: over /Users it ran more than 4 minutes with no progress, and a cancel did not stop it. The
    walk and the reading now log, which is where a GUI job's cancel takes effect."""
    contents = {f"/DCIM/f{i:04}.txt": (b"text", 0) for i in range(450)}
    contents.update({f"/DCIM/p{i:03}.jpg": (PHOTO, 0) for i in range(60)})
    session = _session(tmp_path, monkeypatch, contents)
    said = []
    result = ops.run_exif(session, types.SimpleNamespace(path=["/DCIM"]), said.append)
    list(result.rows)
    assert any(m.startswith("looking for images: 200 entries seen") for m in said)
    assert any(m == "read 50 of 60 images" for m in said)

    class Cancelled(BaseException):
        pass

    def cancel(message):
        if message.startswith("looking for images"):
            raise Cancelled
    with pytest.raises(Cancelled):
        ops.run_exif(session, types.SimpleNamespace(path=["/DCIM"]), cancel)


def test_gps_edit_signs():
    """The cdexp MCP server's round 23, item 8. The Africa DFIR 2021 Windows 10 image's two GPS photos, from an LG
    phone, were saved by GIMP 2.10.18 13 minutes after they were taken, at whole-degree positions, with no GPS time."""
    assert _read(PHOTO).gps_edit_signs == []                 # a camera's own: DateTime 2 s after, minutes and seconds
    ifd0 = [(0x010F, ASCII, "LG Electronics"), (0x0110, ASCII, "LM-Q725K"), (0x0131, ASCII, "GIMP 2.10.18"),
            (0x0132, ASCII, "2021:04:29 15:33:32")]
    exif_ifd = [(0x9003, ASCII, "2021:04:29 15:20:43")]
    gps = [(0x0001, ASCII, "S"), (0x0002, RATIONAL, [(16, 1), (0, 1), (0, 1)]), (0x0003, ASCII, "E"),
           (0x0004, RATIONAL, [(23, 1), (0, 1), (0, 1)])]
    signs = _read(jpeg(tiff(ifd0, exif_ifd, gps))).gps_edit_signs
    assert signs[0].startswith("the position is in whole degrees (-16, 23)")
    assert signs[1] == "no GPS time: a receiver's fix usually records one"
    assert signs[2] == ("likely saved again after it was taken: DateTime 2021-04-29T15:33:32 is 12 min 49 s after "
                        "DateTimeOriginal 2021-04-29T15:20:43, saved by GIMP 2.10.18")


FIXTURES = __import__("pathlib").Path(__file__).parent / "fixtures"


def _video(name):
    from cdexp import mp4meta

    data = (FIXTURES / name).read_bytes()
    return mp4meta.read(io.BytesIO(data), len(data))


def test_mp4_and_quicktime_metadata_in_each_layout():
    """The cdexp MCP server's eval runs of 2026-11-04: exif skipped phone videos. The fixtures are FFmpeg's (make-mp4-
    meta.sh), each value checked against ffprobe's reading of the same file."""
    apple = _video("mp4meta-apple.mov")              # Apple's keys and ilst
    assert (apple.media, apple.make, apple.model, apple.software) == ("video", "Apple", "iPhone 15", "17.4")
    assert apple.datetime_original == "2024-03-01T23:00:00+11:00"          # the camera's own date, with its offset
    assert apple.datetime == "2024-03-01T12:00:00+00:00"                   # mvhd's modification time, UTC
    assert (apple.latitude, apple.longitude, apple.altitude) == (-33.8568, 151.2153, 5.0)
    assert (apple.width, apple.height, apple.duration) == (64, 48, 1.0)
    udta = _video("mp4meta-udta.mov")                # ©xyz, ©mak, ©mod: Android's and QuickTime's user data
    assert (udta.make, udta.model, udta.latitude, udta.longitude, udta.altitude) == (
        "TestMake", "TestModel 1", 48.8577, 2.295, 35.0)
    assert udta.datetime_original == "2024-03-01T12:00:00+00:00" and "mvhd" in " ".join(udta.notes)
    loci = _video("mp4meta-loci.mp4")                # 3GPP's loci box, 16.16 fixed point
    assert loci.latitude == pytest.approx(48.8577, abs=1e-4) and loci.longitude == pytest.approx(2.295, abs=1e-4)
    assert loci.gps_edit_signs == [] and apple.local_times == []          # no GPS time is not a sign for a video


@pytest.mark.parametrize("cut", [0, 8, 40, 100, 600, 1000])
def test_a_cut_or_crafted_video_does_not_raise(cut):
    from cdexp import mp4meta

    data = (FIXTURES / "mp4meta-apple.mov").read_bytes()[:cut]
    photo = mp4meta.read(io.BytesIO(data), len(data))
    assert photo.media == "video"
    nested = b"".join(struct.pack(">I4s", 8 + 8 * (99 - i), b"moov") for i in range(100))   # deeper than read
    huge = struct.pack(">I4s", 1, b"moov") + struct.pack(">Q", 1 << 62)                      # past the end
    many = struct.pack(">I4s", 8 + 8 * 5000, b"moov") + struct.pack(">I4s", 8, b"free") * 5000
    for crafted in (nested, huge, many):
        photo = mp4meta.read(io.BytesIO(crafted), len(crafted))
    assert any("boxes: the rest are not read" in n for n in photo.notes)
    bad = mp4meta.Photo(media="video")
    mp4meta._location("+4851.46+00217.70/", bad)                # degrees and minutes: not decimal, not given
    mp4meta._location("+12" * 4000, bad)
    assert bad.latitude is None and len(bad.notes) == 2


def test_the_command_reads_videos_and_names_those_it_cannot(tmp_path, monkeypatch):
    contents = {"/DCIM/IMG_0001.JPG": (PHOTO, 0), "/DCIM/VID_0001.MOV": ((FIXTURES / "mp4meta-apple.mov").read_bytes(), 0),
                "/DCIM/clip.bin": ((FIXTURES / "mp4meta-loci.mp4").read_bytes(), 0),
                "/DCIM/old.avi": (b"RIFF\x00\x00\x00\x00AVI LIST", 0), "/DCIM/gone.mkv": (b"\x1aE\xdf\xa3", 1)}
    session = _session(tmp_path, monkeypatch, contents)
    for path in (["/DCIM"], None):
        result = ops.run_exif(session, types.SimpleNamespace(path=path), lambda m: None)
        found = {r["file"]: r for r in result.rows}
        assert found["/DCIM/VID_0001.MOV"]["media"] == "video" and found["/DCIM/VID_0001.MOV"]["model"] == "iPhone 15"
        assert found["/DCIM/IMG_0001.JPG"]["media"] == "image"
        assert result.summary["videos_not_read"] == 2
        assert result.notes[0].startswith("not read: 2 video file(s) in formats exif does not read") and \
            "/DCIM/old.avi" in result.notes[0] and "/DCIM/gone.mkv (deleted)" in result.notes[0]
    folder = {r["file"]: r for r in ops.run_exif(session, types.SimpleNamespace(path=["/DCIM"]), lambda m: None).rows}
    assert folder["/DCIM/clip.bin"]["duration"] == 1.0       # found by its contents, its name not a video's


def test_a_quicktime_meta_that_starts_with_ilst_is_read():
    """The engineering review's D-439 (2026-12-15): _meta took a meta box for MP4's (version and flags first) unless
    its first child was hdlr or keys, so a QuickTime meta leading with ilst was read 4 bytes off and its items lost.
    Conformant files put hdlr first; this is a writer that does not."""
    import struct

    from cdexp import mp4meta

    def box(kind, body):
        return struct.pack(">I", 8 + len(body)) + kind + body

    item = box(b"\xa9mak", box(b"data", struct.pack(">II", 1, 0) + b"Acme"))
    data = box(b"ftyp", b"qt  " + bytes(4)) + box(b"moov", box(b"meta", box(b"ilst", item)))
    assert mp4meta.read(io.BytesIO(data), len(data)).make == "Acme"


@pytest.mark.parametrize("seconds, clock", [(59.9999, "07:59:59.999"), (30.9996, "07:59:31.000"),
                                            (57.5, "07:59:57.500"), (12.0, "07:59:12"), (60.9999, "07:59:60.999")])
def test_gps_seconds_are_rounded_whole_not_by_their_fraction(seconds, clock):
    """The engineering review's D-442 (2026-12-15): the fraction was formatted alone, so 59.9999 gave 59 and ".000"
    (from "1.000"): a second early. The seconds are rounded to milliseconds as a whole; at the end of a minute they
    stay in it (59.999), as carrying on could change the hour and the date."""
    import types
    from fractions import Fraction

    from cdexp import exif

    photo = exif.Photo()
    exif._gps({"GPS GPSTimeStamp": types.SimpleNamespace(values=[7, 59, Fraction(seconds).limit_denominator(100_000)])},
              photo)
    assert photo.gps_time == clock + "Z"


def _ns(text):
    from datetime import datetime, timezone
    return int(datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp()) * 10**9


def test_a_copy_that_kept_its_sources_time_is_told():
    """The MCP server's round r1224, on the Windows 10 image: 13 files copied from a phone over MTP, each modified at the
    second the camera wrote it, on the phone's clock, and created hours later. The times here are theirs."""
    photo = exif.Photo(datetime_original="2021-04-29T15:15:35.862265")
    created, modified = _ns("2021-04-30T00:18:31") + 123_456_700, _ns("2021-04-29T15:15:36")
    kept = exif.kept_time(photo, created, modified)
    assert kept["clock_gap"] == 0 and not kept["odd_second"] and "at the camera's own time, to the second" in kept["says"]
    video = exif.Photo(media="video", datetime_original="2021-04-29T20:17:50+00:00", duration=25.5)
    kept = exif.kept_time(video, created, _ns("2021-04-29T15:17:50"))
    assert kept["clock_gap"] == -5 * 3600 and "the camera's own time, as UTC, -05:00 from it" in kept["says"]
    ended = exif.kept_time(video, created, _ns("2021-04-29T20:18:15"))                  # the start in it, the end on disk
    assert ended["clock_gap"] == 0 and ended["odd_second"]
    for bad in ((photo, created, modified + 100), (photo, modified, modified), (photo, modified - 10**9, modified),
                (photo, created, modified + 4 * 10**9), (photo, created, _ns("2021-04-29T15:33:46")),
                (photo, None, modified), (photo, created, None), (exif.Photo(), created, modified),
                (exif.Photo(datetime_original="junk"), created, modified),
                (photo, _ns("2021-05-05T00:00:00"), _ns("2021-04-30T15:15:36"))):      # a day off is no zone's offset
        assert exif.kept_time(*bad) is None, bad
    for wild in (str(1 << 70), 1e30, "junk", 1 << 90):           # an index time outside 64 bits comes back so
        assert exif.kept_time(photo, created, wild) is None
        assert exif.kept_time(photo, str(1 << 80), wild) is None
    assert exif.kept_time(photo, "junk", modified) is None and exif.kept_time(photo, str(1 << 70), modified)


def test_the_command_lists_copies_and_the_phones_it_knows(tmp_path, monkeypatch):
    from cdexp import winsys

    taken = "2024-05-01T09:59:58"
    contents = {"/DCIM/a.jpg": (PHOTO, 0), "/DCIM/b.jpg": (PHOTO, 0)}
    session = _session(tmp_path, monkeypatch, contents)
    session.index.db.execute("UPDATE entries SET btime = ?, mtime = ? WHERE name = 'a.jpg'",
                             (_ns("2024-05-02T00:00:00") + 5, _ns(taken) + 10**9))
    session.index.db.execute("UPDATE entries SET btime = ?, mtime = ? WHERE name = 'b.jpg'",
                             (_ns("2024-05-02T00:00:00") + 5, _ns(taken) + 5))
    phone = {"portable_devices": [{"kind": "device (MTP)", "friendly_name": "LG Q7", "device_serial": "S1"},
                                  {"kind": "volume", "friendly_name": "STICK", "device_serial": "S2"}]}

    def run(finds):
        monkeypatch.setattr(winsys, "find_usb", finds)
        result = ops.run_exif(session, types.SimpleNamespace(path=None), lambda m: None)
        rows = {r["file"]: r for r in result.rows}
        return rows, result.summary["copies"], next((n for n in result.notes if "are copies" in n), "")
    rows, copies, note = run(lambda *a: [phone])
    assert rows["/DCIM/a.jpg"]["copied"].startswith("2024-05-02T00:00:00") and rows["/DCIM/a.jpg"]["copied_basis"]
    assert (rows["/DCIM/b.jpg"]["copied"], rows["/DCIM/b.jpg"]["copied_basis"], copies) == (None, None, 1)
    assert "1 of them were modified at an odd second" in note and "LG Q7 (serial S1)" in note and "STICK" not in note
    read = {"software": "/Windows/System32/config/SOFTWARE", "portable_devices": []}
    assert "This volume's registry names no MTP device" in run(lambda *a: [read])[2]
    for unread in ([], [{"error": "damaged"}], [read, {"error": "damaged"}], [read | {"software_error": "damaged"}],
                   [{"software": None}]):                     # said only of a registry read whole
        note = run(lambda *a, unread=unread: unread)[2]
        assert "names no MTP device" not in note and "MTP devices are not known" in note, unread
    assert "MTP devices were not read: broken" in run(lambda *a: (_ for _ in ()).throw(ValueError("broken")))[2]
    session.volume.fs_type = "exfat"                    # its times are another clock's: nothing is said of them
    assert run(lambda *a: [])[1:] == (0, "")


def test_texts_of_a_picture_that_are_no_utf_8(tmp_path, monkeypatch):
    """EXIF's texts are ASCII by its rules, and programs write their system's code page. Read as Latin-1 a Russian name was other letters."""
    from cdexp import ansi, ops

    monkeypatch.setattr(ansi.Page, "found", lambda self: {"ansi": 1251, "source": "/s", "basis": "system"})
    data = jpeg(tiff([(0x010F, UNDEFINED, b""), (0x0110, ASCII, "Ж-1 UTF-8")])).replace(b"\x0f\x01\x07\0\0\0\0\0", b"\x0f\x01\x02\0\x04\0\0\0")
    data = data.replace(b"\x0f\x01\x02\0\x04\0\0\0\0\0\0\0", b"\x0f\x01\x02\0\x04\0\0\0" + "ФЭД".encode("cp1251") + b"\0")
    result = ops.run_exif(_session(tmp_path, monkeypatch, {"/DCIM/a.jpg": (data, 0)}), types.SimpleNamespace(path=[], all=True), lambda m: None)
    row, = result.rows
    assert (row["make"], row["model"]) == ("ФЭД", "Ж-1 UTF-8") and result.summary["old_texts"] == {"texts": 1, "encoding": "cp1251", "basis": "system", "source": "/s", "rows": 1}


@pytest.mark.parametrize(("language", "raw", "text"), [
    (0, "é".encode("mac_roman"), "é"), (0, "é".encode(), "é"), (11, "カメラ".encode("cp932"), "カメラ"), (32, "ФЭД".encode("mac_cyrillic"), "ФЭД"), (25, "ł".encode("mac_latin2"), "ł"),
    (0x15C7, b"\xfe\xff" + "ФЭД".encode("utf-16-be"), "ФЭД"), (0x15C7, b"a\x8e", "a\\x8e"), (0x7FFF, b"a\x8e", "a\\x8e"), (10, b"a\x8e", "a\\x8e")])
def test_user_data_of_quicktime_in_its_character_set(language, raw, text):
    from cdexp import mp4meta

    assert mp4meta._user_data_text(struct.pack(">HH", len(raw), language) + raw + b"more") == text


def test_a_data_box_in_utf_16():
    from cdexp import mp4meta

    box = lambda kind, raw: b"\0\0\0\x20data" + struct.pack(">II", kind, 0) + raw               # noqa: E731
    assert mp4meta._user_data_text(box(2, "ФЭД".encode("utf-16-be"))) == "ФЭД" == mp4meta._user_data_text(box(1, "ФЭД".encode()))
    data = (FIXTURES / "mp4meta-apple.mov").read_bytes()
    made = data.replace(b"data\0\0\0\1\0\0\0\0" + b"17.4", b"data\0\0\0\2\0\0\0\0" + "ФЭ".encode("utf-16-be"))
    assert made != data and mp4meta.read(io.BytesIO(made), len(made)).software == "ФЭ"
