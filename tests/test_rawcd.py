"""Raw CD images (cdexp/rawcd.py): BIN/CUE, MDF/MDS, NRG and IMG/CCD; 2352/2448-byte sectors, modes 1 and 2.

The images are made at test time by tests/fixtures/make-rawcd.py from the xorriso ISO fixture (sync,
address headers, EDC and P/Q parity per ECMA-130). On 2026-10-13 CDEmu's libmirage 3.3.3 read the same
images (tests/fixtures/rawcd-libmirage.py): the expected track layouts, the ISO 9660 descriptor at sector
16 of every CD image, and EDC/ECC that libmirage verified. That cross-check corrected the generator twice:
real Nero images store track 1's pregap and need CUEX/CUES chunks (v1 with MSF times), and Alcohol records
a 150-sector pregap in the MDS.
"""

import gzip
import hashlib
import io
import struct
import random
import subprocess
import sys
from pathlib import Path

import pytest

from cdexp import cli, rawcd
from cdexp.blob import LocalDisk
from cdexp.disk import volumes

from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"
random.seed(11)
RANDOM_SHA = hashlib.sha256(random.randbytes(200 * 1024 + 3)).hexdigest()


@pytest.fixture(scope="module")
def raw(tmp_path_factory):
    work = tmp_path_factory.mktemp("rawcd")
    iso = work / "src.iso"
    iso.write_bytes(gzip.open(FIXTURES / "optical-xorriso.iso.gz").read())
    # optical-session2.iso.gz: mastered by `xorriso -as mkisofs -R -J -C 0,11700` for a second session
    session2 = work / "session2.iso"
    session2.write_bytes(gzip.open(FIXTURES / "optical-session2.iso.gz").read())
    subprocess.run([sys.executable, str(FIXTURES / "make-rawcd.py"), str(iso), str(work), str(session2), "11700"],
                   check=True, capture_output=True)
    return work


def _check(source, capfdbinary):
    capfdbinary.readouterr()
    cli.main(["cat", source, "-v", "0", "/random.bin"])
    assert hashlib.sha256(capfdbinary.readouterr().out).hexdigest() == RANDOM_SHA
    cli.main(["cat", source, "-v", "0", "/sub/rocket \U0001F680.txt"])
    assert capfdbinary.readouterr().out == b"emoji\n"


@pytest.mark.parametrize("name,size,mode", [("single.bin", 2352, "mode1"), ("xa.bin", 2352, "mode2"),
                                            ("sub.mdf", 2448, "mode1"), ("clone.img", 2352, "mode1"),
                                            ("raw.nrg", 2352, "mode1")])
def test_raw_image_alone(raw, env, name, size, mode, capfdbinary):
    vols = volumes(LocalDisk(str(raw / name)))
    assert vols[0].fs_type == "iso9660" and f"{size}-byte {mode} sectors" in vols[0].description
    _check(str(raw / name), capfdbinary)


def test_old_nero_image_alone(raw, env, capfdbinary):
    assert volumes(LocalDisk(str(raw / "old.nrg")))[0].fs_type == "iso9660"
    _check(str(raw / "old.nrg"), capfdbinary)


def test_nero_layout(raw):
    for name, size in (("raw.nrg", 2352), ("old.nrg", 2048)):
        track, = rawcd.nrg_tracks(LocalDisk(str(raw / name)))
        assert (track.mode, track.sector_size, track.offset, track.sectors) == ("mode1", size, 150 * size, 287)


def test_ccd_layout(raw):
    data, music = rawcd.parse_ccd((raw / "clone.ccd").read_text(encoding="utf-8"))
    assert (data.mode, data.offset, data.sectors) == ("mode1", 0, 287)
    assert (music.mode, music.offset) == ("audio", 287 * 2352)


def test_cooked_dvd_mdf_is_a_plain_image(raw, env, capfdbinary):
    assert volumes(LocalDisk(str(raw / "dvd.mdf")))[0].fs_type == "iso9660"
    _check(str(raw / "dvd.mdf"), capfdbinary)


@pytest.mark.parametrize("data,descriptor", [("single.bin", "single.cue"), ("mixed.bin", "mixed.cue"),
                                             ("xa.bin", "xa.cue"), ("sub.mdf", "sub.mds"), ("dvd.mdf", "dvd.mds"),
                                             ("clone.img", "clone.ccd")])
def test_with_descriptor(raw, env, data, descriptor, capfdbinary):
    _check(f"optical:{raw / data}+{raw / descriptor}", capfdbinary)


def test_cue_layout(raw):
    (name, tracks), = rawcd.parse_cue((raw / "mixed.cue").read_text(encoding="utf-8"))
    data, music = tracks
    assert name == "mixed.bin" and data.mode == "mode1" and music.mode == "audio"
    assert data.offset == 0 and data.sectors == 287  # ends where track 2's pregap (index 0) begins
    assert music.offset == (287 + 150) * 2352       # index 1, after the 2-second pregap


def test_mds_layout(raw):
    data, music = rawcd.parse_mds((raw / "sub.mds").read_bytes())
    assert (data.number, data.mode, data.sector_size, data.offset, data.sectors) == (1, "mode1", 2448, 0, 287)
    assert (music.number, music.mode, music.sectors) == (2, "audio", 300)
    dvd, = rawcd.parse_mds((raw / "dvd.mds").read_bytes())
    assert dvd.sector_size == 2048 and dvd.data_offset == 0


def test_audio_track_is_refused_with_a_reason(raw, env):
    with pytest.raises(SystemExit, match="audio track"):
        cli.open_any(f"optical:{raw / 'mixed.bin'}+{raw / 'mixed.cue'}#2")


def test_a_discjuggler_cdi_image_is_refused_by_name(tmp_path, env):
    """CDI is not read (limit cdi-not-read). Its raw sectors would pass for a BIN file's first track, so its trailer
    (the version, then where its session descriptors start) is looked for first, and the image refused by name. A
    BIN file without that trailer opens as before."""
    sectors = b"".join(rawcd.SYNC + bytes([0, 2, 0, 1]) + bytes(2048) + bytes(288) for _ in range(4))
    plain, cdi = tmp_path / "plain.bin", tmp_path / "disc.cdi"
    plain.write_bytes(sectors)
    cdi.write_bytes(sectors + struct.pack("<II", 0x80000006, 4 * 2352))
    assert rawcd.cdi_version(io.BytesIO(cdi.read_bytes())) == "3.5" and rawcd.cdi_version(io.BytesIO(sectors)) is None
    assert rawcd.detect(io.BytesIO(cdi.read_bytes())) is not None      # what it would have been taken for
    with pytest.raises(SystemExit, match=r"a DiscJuggler CDI image \(version 3.5\): CDI images are not read"):
        cli.open_any(f"optical:{cdi}")


def test_cooked_stream_reads_across_sectors():
    raw = b"".join(rawcd.SYNC + bytes([0, 2, 0, 1]) + bytes([i]) * 2048 + bytes(288) for i in range(4))
    track = rawcd.detect(io.BytesIO(raw))
    assert (track.sector_size, track.data_offset, track.sectors) == (2352, 16, 4)
    stream = rawcd.CookedStream(io.BytesIO(raw), track)
    stream.seek(2040)
    assert stream.read(16) == bytes([0]) * 8 + bytes([1]) * 8


def test_gui_adds_an_optical_source(raw, server):  # noqa: F811
    spec = f"optical:{raw / 'sub.mdf'}+{raw / 'sub.mds'}"
    server.json("POST", "/api/disks", {"name": "cd", "url": spec}, expect=201)
    server.json("POST", "/api/disks", {"name": "bad", "url": "optical: x"}, expect=400)
    layout = server.json("GET", "/api/disks/cd")
    assert layout["volumes"][0]["fs_type"] == "iso9660"


@pytest.mark.parametrize("data,descriptor", [("extra.img", "extra.ccd"), ("extra.mdf", "extra.mds"),
                                             ("extra.nrg", None), ("extra-2.bin", "extra.cue")])
def test_cd_extra_data_in_the_second_session(raw, env, data, descriptor, capfdbinary):
    """Session 1 audio, session 2 data at sector 11700, its ISO 9660 addresses counted from the start of the
    disc (libmirage read all four images with the descriptor at sector 11716: CloneCD, Alcohol, Nero with a
    CUEX and DAOX chunk per session, and a redump-style cue sheet with a FILE per track)."""
    source = f"optical:{raw / data}" + (f"+{raw / descriptor}" if descriptor else "")
    _check(source, capfdbinary)
    cli.main(["cat", source, "-v", "0", "/hello.txt"])
    assert capfdbinary.readouterr().out == b"hello extra\n"
    disk = cli.open_any(source)
    assert disk.track.lba == 11700 and isinstance(disk.view, rawcd.SessionView)


def test_cd_extra_nero_image_alone(raw, env, capfdbinary):
    """A Nero image opened as a plain file: its later-session data track is found and read in the disc's
    address space too."""
    _check(str(raw / "extra.nrg"), capfdbinary)
    track, = [t for t in rawcd.nrg_tracks(LocalDisk(str(raw / "extra.nrg"))) if t.mode != "audio"]
    assert (track.number, track.lba) == (2, 11700)


def _cue_tracks(text, sizes):
    return {t.number: t for _, ts in rawcd.parse_cue(text, sizes.get) for t in ts}


def test_cue_sessions_place_each_track_on_the_disc():
    head = 'REM SESSION 01\nFILE "a.bin" BINARY\n  TRACK 01 AUDIO\n    INDEX 01 00:00:00\n'
    sizes = {"a.bin": 300 * 2352, "b.bin": 1000 * 2352, "c.bin": 50 * 2352}
    # Without INDEX 00 or PREGAP, the pregap is not in the file: 300 + 11,250 + 150.
    tracks = _cue_tracks(head + 'REM SESSION 02\nFILE "b.bin" BINARY\n  TRACK 02 MODE1/2352\n    INDEX 01 00:00:00\n'
                         'REM SESSION 03\nFILE "c.bin" BINARY\n  TRACK 03 MODE1/2352\n    INDEX 01 00:00:00\n', sizes)
    assert [(t.session, t.lba) for t in tracks.values()] == [(1, 0), (2, 11700), (3, 11700 + 1000 + 6750 + 150)]
    # The pregap in the file (INDEX 00), or stated (PREGAP): the session's region starts at 300 + 11,250.
    stored = _cue_tracks(head + 'REM SESSION 02\nFILE "b.bin" BINARY\n  TRACK 02 MODE1/2352\n'
                         '    INDEX 00 00:00:00\n    INDEX 01 00:02:00\n', sizes)
    stated = _cue_tracks(head + 'REM SESSION 02\nFILE "b.bin" BINARY\n  TRACK 02 MODE1/2352\n'
                         '    PREGAP 00:03:00\n    INDEX 01 00:00:00\n', sizes)
    assert stored[2].lba == 11700 and stored[2].offset == 150 * 2352 and stated[2].lba == 11550 + 225
    # A single-session sheet is unchanged: no sizes needed, no addresses given.
    assert _cue_tracks(head, {})[1].lba == 0


@pytest.mark.parametrize("text,match", [
    ('REM SESSION 01\nFILE "a.bin" BINARY\n  TRACK 01 AUDIO\n    INDEX 01 00:00:00\n'
     'REM SESSION 02\n  TRACK 02 MODE1/2352\n    INDEX 01 00:04:00\n', "holds tracks of two sessions"),
    ('REM SESSION 01\nFILE "a.bin" BINARY\n  TRACK 01 AUDIO\n    INDEX 01 00:00:00\n'
     'REM SESSION 03\nFILE "b.bin" BINARY\n  TRACK 02 MODE1/2352\n    INDEX 01 00:00:00\n', "go from 1 to 3"),
    ('REM SESSION 01\nFILE "a.bin" BINARY\n  TRACK 01 AUDIO\n    INDEX 01 00:00:00\n'
     'REM SESSION 02\nFILE "gone.bin" BINARY\n  TRACK 02 MODE1/2352\n    INDEX 01 00:00:00\n'
     'REM SESSION 03\nFILE "b.bin" BINARY\n  TRACK 03 MODE1/2352\n    INDEX 01 00:00:00\n', "gone.bin is not known")])
def test_cue_sessions_that_cannot_be_placed_are_refused(text, match):
    with pytest.raises(rawcd.RawCdError, match=match):
        rawcd.parse_cue(text, {"a.bin": 300 * 2352, "b.bin": 2352}.get)


def test_cue_files_are_found_next_to_the_data_file():
    assert rawcd._sibling("https://h.example/c/disc%20(Track%2012).bin?sv=1&sig=x", "disc (Track 01).bin") == \
        "https://h.example/c/disc%20%28Track%2001%29.bin?sv=1&sig=x"
    assert rawcd._sibling("/data/cd/track12.bin", "sub\\track01.bin") == str(Path("/data/cd") / "track01.bin")


def test_session_view_mirrors_the_descriptor_area():
    cooked = io.BytesIO(b"".join(bytes([i % 251]) * 2048 for i in range(100)))
    cooked.size = 100 * 2048
    view = rawcd.SessionView(cooked, 1000)
    view.seek(16 * 2048)
    assert view.read(2048) == bytes([16]) * 2048          # the track's own descriptor area
    view.seek(1020 * 2048)
    assert view.read(2048) == bytes([20]) * 2048          # absolute sector 1020 = track sector 20
    view.seek(500 * 2048)
    assert view.read(2048) == bytes(2048)                 # session 1: not in this track


@pytest.mark.parametrize("name,size", [("single.bin", 2352), ("xa.bin", 2352), ("sub.mdf", 2448)])
@pytest.mark.parametrize("gone", [1, 16])
def test_damaged_first_sectors_do_not_hide_the_disc(raw, env, tmp_path, capfdbinary, name, size, gone):
    """The first 16 sectors hold no file system: with one of them damaged the image was no raw CD, and nothing was listed."""
    data = bytearray((raw / name).read_bytes())
    whole = rawcd.detect(io.BytesIO(data))
    data[:gone * size] = b"\xa5" * (gone * size)
    assert rawcd.detect(io.BytesIO(data)) == whole is not None
    path = tmp_path / name
    path.write_bytes(data)
    assert volumes(LocalDisk(str(path)))[0].fs_type == "iso9660"
    _check(str(path), capfdbinary)
    data[17 * size + 3] ^= 1
    assert rawcd.detect(io.BytesIO(data)) is None


def test_a_raw_disc_before_the_first_partition_does_not_hide_a_gpt(raw, tmp_path):
    """(The commit security review.) Sector 0 wiped, both copies of the GPT whole, and a raw CD image from its sector 16 in
    the gap before the first partition: the partitions are named with it."""
    import lzma

    data = bytearray(lzma.decompress((FIXTURES / "zfs" / "tank1.img.xz").read_bytes()))
    data[:512] = bytes(512)
    disc = (raw / "single.bin").read_bytes()[16 * 2352:]
    assert 16 * 2352 + len(disc) < 1 << 20
    data[16 * 2352:16 * 2352 + len(disc)] = disc
    path = tmp_path / "gap.img"
    path.write_bytes(data)
    first = volumes(LocalDisk(str(path)))[0]
    assert "tree of the raw CD image" in first.description
    assert "a GPT lists 2 partitions" in first.description and "the first starts at byte 1048576" in first.description
