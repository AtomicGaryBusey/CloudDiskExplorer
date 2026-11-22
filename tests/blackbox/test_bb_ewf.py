"""EnCase (E01) images (requirements ewf-1 to ewf-5; cli.md "EnCase images (E01)", "check-image", "read").

Ground truth: tests/fixtures/ewf/README.md: the four sets were made by ewfacquire from floppy-1440.img
(1,474,560 bytes, MD5 2977cd96072cf82fe994b925482c9bac), with case number case42, examiner "Contoso IR",
evidence number 7; ftk-split and encase6-split are stored (uncompressed) in two segment files.
make-floppy.sh says what the floppy holds (DOCS/NOTES.TXT: 9,000 numbered lines).
"""

import hashlib
import shutil

import pytest

from conftest import FIXTURES

EWF = FIXTURES / "ewf"
SETS = {"encase6-best": ["E01"], "ftk-split": ["E01", "E02"], "encase6-split": ["E01", "E02"],
        "linen6-4k": ["E01"]}
FLOPPY_MD5 = "2977cd96072cf82fe994b925482c9bac"
FLOPPY_SIZE = 1474560
NOTES = b"".join(f"line {i:05d} of the notes\r\n".encode() for i in range(9000))


def copy_set(dst_dir, name, rename=None):
    dst_dir.mkdir(parents=True, exist_ok=True)
    for ext in SETS[name]:
        shutil.copyfile(EWF / f"{name}.{ext}", dst_dir / f"{rename or name}.{ext}")
    return dst_dir / f"{rename or name}.E01"


def test_floppy_ground_truth(floppy):
    """The README's MD5 and size of the floppy the sets were made from, checked on the unpacked fixture."""
    data = floppy.read_bytes()
    assert len(data) == FLOPPY_SIZE and hashlib.md5(data).hexdigest() == FLOPPY_MD5
    assert NOTES[:64] in data


@pytest.mark.parametrize("name", list(SETS))
def test_reads_the_same_bytes_as_the_source(cdexp, floppy, name):
    """ewf-1: "Read the same bytes" (here: as the raw floppy the image was made from), "at the size it gives".
    cli.md "read": without -v, OFFSET counts from the start of the disk the image describes."""
    whole = cdexp("read", EWF / f"{name}.E01", 0, FLOPPY_SIZE)
    assert whole.returncode == 0, whole.err
    assert whole.stdout == floppy.read_bytes()
    past = cdexp("read", EWF / f"{name}.E01", FLOPPY_SIZE - 100, 1000)
    assert past.stdout == floppy.read_bytes()[-100:]


@pytest.mark.parametrize("name", list(SETS))
def test_check_image_verifies(cdexp, floppy, name):
    """ewf-2: check-image prints "md5 check: matches", "sha1 check: matches" and "verified: True"; the md5 is
    the floppy's (README), the sha1 the one computed here. README: FTK's set has no digest section, so for it
    "sha1 check: not stored in the image" (cli.md "check-image") is what the documentation leads one to expect;
    the others were acquired with `-d sha1` and hold one."""
    r = cdexp("check-image", EWF / f"{name}.E01")
    assert r.returncode == 0, r
    out = r.out
    assert f"md5: {FLOPPY_MD5}" in out
    assert f"sha1: {hashlib.sha1(floppy.read_bytes()).hexdigest()}" in out
    assert "md5 check: matches" in out
    if name == "ftk-split":
        assert "sha1 check: not stored in the image" in out
    else:
        assert "sha1 check: matches" in out
    assert "verified: True" in out
    assert "damaged chunks: 0" in out


@pytest.mark.parametrize("name", list(SETS))
def test_info_shows_the_case_details(cdexp, name):
    """cli.md "info": for an EnCase image, the case details the header records (case number, evidence
    number, examiner), the media, the stored MD5. Values from the ewfacquire command line in README.md."""
    r = cdexp("info", EWF / f"{name}.E01")
    assert r.returncode == 0, r
    assert "case42" in r.out and "Contoso IR" in r.out
    assert FLOPPY_MD5 in r.out
    assert str(len(SETS[name])) in [ln.split(":")[1].strip() for ln in r.out.splitlines()
                                    if ln.strip().startswith("segment files:")]


def damaged_ftk(tmp_path):
    """ftk-split with one byte changed inside a stored chunk that holds DOCS/NOTES.TXT's line 04000. The line is
    found in the segment files by its bytes (stored chunks hold the media as is)."""
    e01 = copy_set(tmp_path / "dmg", "ftk-split")
    needle = b"line 04000 of the notes\r\n"
    for seg in sorted(e01.parent.iterdir()):
        data = bytearray(seg.read_bytes())
        at = data.find(needle)
        if at >= 0:
            assert data.find(needle, at + 1) < 0
            data[at + 5] ^= 0xFF
            seg.write_bytes(bytes(data))
            return e01
    raise AssertionError("line not found in a segment")


def test_a_damaged_chunk_is_refused(cdexp, tmp_path, floppy):
    """ewf-3: "reading a chunk that fails its Adler-32 raises an error naming it; other chunks still read;
    check-image fails". cli.md: a chunk that fails is an error for whatever reads it (`cat` stops), never
    different bytes; check-image stops with `check-image: the image did not verify` and status 1."""
    e01 = damaged_ftk(tmp_path)
    raw = floppy.read_bytes()
    at = raw.find(b"line 04000 of the notes")
    bad = cdexp("read", e01, at, 512)
    assert bad.returncode != 0, bad
    assert bad.stdout == b"" or bad.stdout != raw[at:at + 512][:len(bad.stdout)]
    assert "chunk" in bad.err.lower(), bad
    assert "Traceback" not in bad.err
    ok = cdexp("read", e01, 0, 4096)
    assert ok.returncode == 0 and ok.stdout == raw[:4096]
    ci = cdexp("check-image", e01)
    assert ci.returncode == 1, ci
    assert "damaged chunk" in ci.out and "verified: False" in ci.out
    assert "did not verify" in ci.err
    cat = cdexp("cat", e01, "/DOCS/NOTES.TXT")
    assert cat.returncode != 0, cat
    assert cat.stdout != NOTES
    good = cdexp("cat", e01, "/README.TXT")
    assert good.returncode == 0 and good.stdout == b"hello from a floppy\r\n"


def test_check_image_names_the_files_in_a_damaged_range(cdexp, tmp_path):
    """ewf-5: "check-image names the files whose data lies in a chunk that fails" (cli.md: `files:` under each
    damaged chunk; check-image does not index volumes itself, so the volume is indexed first)."""
    e01 = damaged_ftk(tmp_path)
    idx = cdexp("index", e01)
    assert idx.returncode == 0, idx
    ci = cdexp("check-image", e01)
    assert ci.returncode == 1, ci
    after = ci.out[ci.out.find("damaged chunk"):]
    assert "NOTES.TXT" in after.upper(), ci.out
    assert "README.TXT" not in after.upper()


def test_a_missing_segment_is_refused(cdexp, tmp_path):
    """ewf-4: "segment 2 is missing". cli.md: a missing segment stops the command with the reason
    (`E01: the last segment given (case.E01) is not the end of the set: segment 2 is missing`), status 1."""
    d = tmp_path / "missing"
    d.mkdir()
    shutil.copyfile(EWF / "ftk-split.E01", d / "case.E01")
    r = cdexp("info", d / "case.E01")
    assert r.returncode == 1, r
    assert "segment 2 is missing" in r.err
    assert "E01" in r.err


def test_a_misnumbered_segment_is_refused(cdexp, tmp_path):
    """ewf-4: "is segment 1 of its set, not 2": the first segment copied in as the second."""
    d = tmp_path / "renumbered"
    d.mkdir()
    shutil.copyfile(EWF / "encase6-split.E01", d / "case.E01")
    shutil.copyfile(EWF / "encase6-split.E01", d / "case.E02")
    r = cdexp("info", d / "case.E01")
    assert r.returncode == 1, r
    assert "is segment 1 of its set, not 2" in r.err


def foreign_set(tmp_path, first, second):
    d = tmp_path / "foreign"
    d.mkdir()
    shutil.copyfile(EWF / f"{first}.E01", d / "case.E01")
    shutil.copyfile(EWF / f"{second}.E02", d / "case.E02")
    return d / "case.E01"


def test_a_segment_without_the_sets_guid_is_refused(cdexp, tmp_path):
    """ewf-4: "Refuse a set with a segment ... from another image" ("belongs to another image"). cli.md: each
    segment "must carry the next segment number and, when the writer records one, the set's GUID". The E01 here
    is EnCase 6's, which records a GUID (README: "two segment files that carry the set's GUID"); the E02 is
    FTK Imager's segment 2 of another acquisition of the same floppy, which carries none."""
    e01 = foreign_set(tmp_path, "encase6-split", "ftk-split")
    r = cdexp("info", e01)
    assert r.returncode == 1, (r.returncode, r.out, r.err)
    assert "E01" in r.err
    ci = cdexp("check-image", e01)
    assert ci.returncode == 1, ci


def test_a_mixed_set_reads_only_the_medias_bytes(cdexp, tmp_path, floppy):
    """ewf-4, the converse (documentation ambiguity A2): FTK's E01, which records no GUID, with EnCase 6's E02.
    cli.md does not say what is checked when the first segment records no GUID, so only this is asked: whatever
    is read is the media's own bytes or an error, never other data."""
    e01 = foreign_set(tmp_path, "ftk-split", "encase6-split")
    r = cdexp("read", e01, 0, FLOPPY_SIZE)
    if r.returncode == 0:
        assert r.stdout == floppy.read_bytes()
    else:
        assert r.returncode == 1 and "E01" in r.err


def test_an_extra_segment_is_refused(cdexp, tmp_path):
    """cli.md: "the last must end the set: a missing, extra or foreign segment stops the command"; an E02 after
    a single-segment image's E01 is an extra one."""
    d = tmp_path / "extra"
    d.mkdir()
    shutil.copyfile(EWF / "encase6-best.E01", d / "case.E01")
    shutil.copyfile(EWF / "ftk-split.E02", d / "case.E02")
    r = cdexp("info", d / "case.E01")
    assert r.returncode == 1, r


def test_check_image_refuses_other_sources(cdexp, floppy):
    """cli.md "check-image": other sources stop with `check-image checks EnCase (E01) images; this source is
    not one`."""
    r = cdexp("check-image", floppy)
    assert r.returncode == 1, r
    assert "this source is not one" in r.err


def test_a_truncated_segment_is_not_read_as_other_data(cdexp, tmp_path, floppy):
    """Robustness (cli.md: a chunk that fails is an error, never different bytes): the last segment cut short.
    Whatever is read must be the floppy's own bytes; what cannot be read is an error."""
    e01 = copy_set(tmp_path / "cut", "ftk-split")
    e02 = e01.with_suffix(".E02")
    data = e02.read_bytes()
    e02.write_bytes(data[: len(data) // 2])
    r = cdexp("read", e01, 0, FLOPPY_SIZE)
    raw = floppy.read_bytes()
    if r.returncode == 0:
        assert r.stdout == raw
    else:
        assert r.returncode in (1, 2) and "Traceback" not in r.err
        assert raw.startswith(r.stdout)
    ci = cdexp("check-image", e01)
    assert ci.returncode == 1, ci
