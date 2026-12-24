"""AFF images (cdexp/aff.py): files written here with each kind of page (stored, zlib, LZMA, all zeros), a page
missing, a short last page and the stored hashes; refusals (encrypted, damaged); and Digital Corpora's
ntfs1-gen0.aff (tests/fixtures; NPS's nps-2009-ntfs1 set), whose every byte was compared with the E01 beside it."""

import hashlib
import lzma
import struct
import zlib
from pathlib import Path

import pytest
from workcount import at_most

from cdexp import aff, cli, ops

FIXTURES = Path(__file__).parent / "fixtures"
PAGE = 4096


def _segment(name: str, data: bytes = b"", arg: int = 0) -> bytes:
    raw = name.encode()
    body = aff.SEGMENT + struct.pack(">III", len(raw), len(data), arg) + raw + data
    return body + aff.TAIL + struct.pack(">I", len(body) + 8)


def _quad(value: int) -> bytes:
    return struct.pack(">II", value & 0xFFFFFFFF, value >> 32)


def _lzma(data: bytes) -> bytes:
    return lzma.compress(data, format=lzma.FORMAT_ALONE)


def _image(missing=False, hashes=True, extra=b"") -> tuple[bytes, bytes]:
    """Five pages of 4 KiB and a short sixth: stored, zlib, zeros, LZMA, (missing or stored), short zlib."""
    pages = [bytes([i]) * PAGE for i in range(1, 6)] + [b"tail" * 100]
    media = b"".join(pages[:2]) + bytes(PAGE) + b"".join(pages[3:])
    if missing:
        media = media[:4 * PAGE] + bytes(PAGE) + media[5 * PAGE:]
    out = aff.MAGIC + _segment("pagesize", arg=PAGE) + _segment("imagesize", _quad(len(media)), 2)
    out += _segment("device_model", b"TEST DISK") + _segment("acquisition_date", b"2008-03-06 09:27:15\n")
    out += _segment("page0", pages[0])
    out += _segment("page1", zlib.compress(pages[1]), aff.COMPRESSED)
    out += _segment("page2", struct.pack(">I", PAGE), aff.COMPRESSED | 0x2 | aff.ALG_ZERO)
    out += _segment("page3", _lzma(pages[3]), aff.COMPRESSED | aff.ALG_LZMA)
    if not missing:
        out += _segment("page4", pages[4])
    out += _segment("page5", zlib.compress(pages[5]), aff.COMPRESSED)
    if hashes:
        out += _segment("md5", hashlib.md5(media).digest()) + _segment("sha256", hashlib.sha256(media).digest())
    return out + extra, media


def _open(tmp_path, data: bytes, name="t.aff"):
    path = tmp_path / name
    path.write_bytes(data)
    return aff.AffDisk(open(path, "rb"), name), path


def test_every_kind_of_page(tmp_path):
    data, media = _image()
    disk, _ = _open(tmp_path, data)
    assert disk.size == len(media) and disk.read() == media and not disk.missing
    disk.seek(PAGE - 3)
    assert disk.read(6) == bytes([1]) * 3 + bytes([2]) * 3                # across a page boundary
    assert disk.aff_evidence["device_model"] == "TEST DISK" and disk.aff_evidence["md5"] == hashlib.md5(media).hexdigest()


def test_a_page_not_in_the_file_is_zeros_and_said(tmp_path):
    data, media = _image(missing=True)
    disk, _ = _open(tmp_path, data)
    assert disk.read() == media and disk.missing == [(4, 1)] and disk.missing_pages == 1
    assert disk.unread_sectors(0, len(media)) == [(4 * PAGE // 512, PAGE // 512)]
    assert "1 page(s) not in the file" in disk.describe()


@pytest.mark.parametrize("damage,message", [
    (lambda d: d[:-3], "runs past the file"),                                       # cut inside the last segment
    (lambda d: d[:40] + b"XXXX" + d[44:], "no segment at byte"),
    (lambda d: d[:8] + aff.SEGMENT + struct.pack(">III", 1 << 30, 0, 0) + d[24:], "runs past the file"),
    (lambda d: b"AFF11" + d[5:], "not an AFF file"),
])
def test_damaged_files_are_refused(tmp_path, damage, message):
    data, _ = _image()
    with pytest.raises(aff.AffError, match=message):
        _open(tmp_path, damage(data))


def test_an_encrypted_file_is_refused_by_name(tmp_path):
    data = aff.MAGIC + _segment("pagesize", arg=PAGE) + _segment("page0/aes256", b"x" * 64)
    with pytest.raises(aff.AffError, match="encrypted AFF"):
        _open(tmp_path, data)


def test_a_page_that_does_not_decompress_is_an_error_not_other_bytes(tmp_path):
    data, _ = _image()
    at = data.index(b"page1") + 5
    data = data[:at] + b"\xff" * 8 + data[at + 8:]
    disk, _ = _open(tmp_path, data)
    with pytest.raises(aff.AffReadError, match="page 1"):
        disk.read()


def test_a_zlib_page_without_its_adler32_is_an_error(tmp_path):
    """The zlib truncation audit (2026-10-24): a page whose zlib stream lacks its Adler-32 gave all its bytes with
    nothing checked."""
    page = bytes(range(256)) * (PAGE // 256)
    data = aff.MAGIC + _segment("pagesize", arg=PAGE) + _segment("imagesize", _quad(PAGE), 2)
    data += _segment("page0", zlib.compress(page)[:-4], aff.COMPRESSED)
    disk, _ = _open(tmp_path, data)
    with pytest.raises(aff.AffReadError, match="page 0.*cut short"):
        disk.read()


def test_check_image_compares_the_stored_hashes(tmp_path):
    data, media = _image()
    disk, _ = _open(tmp_path, data)
    result = ops.run_check_image(disk, None, lambda m: None)
    assert result.summary["md5 check"] == "matches" and result.summary["sha256 check"] == "matches"
    assert result.summary["sha1 check"] == "not stored in the image" and result.summary["verified"] is True
    import hashlib

    assert result.summary["sha384"] == hashlib.sha384(media).hexdigest()
    assert result.summary["sha384 check"] == "not stored in the image"      # computed now; AFF stores none
    data, _ = _image(missing=True)
    disk, _ = _open(tmp_path, data, "m.aff")
    result = ops.run_check_image(disk, None, lambda m: None)
    assert result.summary["verified"] is False and any("page 4 not in the file" in r["what"] for r in result.rows)


def test_info_lines(tmp_path):
    data, _ = _image()
    disk, _ = _open(tmp_path, data)
    lines = dict(cli.evidence_lines(disk))
    assert lines["device"] == "TEST DISK" and lines["stored SHA-1"] == "none" and lines["pages"].startswith("6 of 4096")


def test_digital_corpora_ntfs1_gen0(tmp_path, monkeypatch):
    """aimage wrote it (afflib 3.2.4) from a 492.6 MiB USB drive: pages stored zlib-compressed and as zeros. Every
    byte was compared with ntfs1-gen0.E01; here its own stored MD5, SHA-1 and SHA-256 are checked, and its NTFS
    volume listed."""
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path = FIXTURES / "ntfs1-gen0.aff"
    disk = cli.open_any(str(path))
    assert isinstance(disk, aff.AffDisk) and disk.size == 516554752
    result = ops.run_check_image(disk, None, lambda m: None)
    assert result.summary["verified"] is True
    assert {result.summary[f"{k} check"] for k in ("md5", "sha1", "sha256")} == {"matches"}
    from cdexp.disk import volumes

    vol, = volumes(disk)
    assert vol.fs_type == "ntfs"


def test_a_huge_declared_size_is_held_to_ranges(tmp_path):
    """The commit security review: a 1 KiB file declaring 2 ** 49 bytes in 512-byte pages listed 2 ** 40 missing
    pages one by one. They are ranges now; past 1 PiB the size is refused, and pages are 512 bytes at least."""
    data = aff.MAGIC + _segment("pagesize", arg=512) + _segment("imagesize", _quad(1 << 49), 2) + \
        _segment("page0", b"x" * 512)
    with at_most(2_000, aff):              # a count, not a time: one step a missing page would be 2 ** 40 of them
        disk, _ = _open(tmp_path, data)
    assert disk.missing == [(1, (1 << 40) - 1)]
    for size, page in ((1 << 51, 512), (4096, 16)):
        bad = aff.MAGIC + _segment("pagesize", arg=page) + _segment("imagesize", _quad(size), 2)
        with pytest.raises(aff.AffError):
            _open(tmp_path, bad, "bad.aff")


def test_an_lzma_page_asking_for_a_huge_dictionary_is_an_error(tmp_path):
    """The commit security review: an LZMA page's own header sets the decoder's dictionary (up to 1.5 GiB here)."""
    # compressed with a small dictionary, then its header made to ask for 1.5 GiB: the same first five bytes as a
    # stream made with that dictionary, without the encoder's own allocation for it (Windows commits it all up
    # front: 16 GB for this one call)
    page = lzma.compress(bytes(PAGE), format=lzma.FORMAT_ALONE, filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 20}])
    page = page[:1] + struct.pack("<I", 1536 << 20) + page[5:]
    data = aff.MAGIC + _segment("pagesize", arg=PAGE) + _segment("imagesize", _quad(PAGE), 2) + \
        _segment("page0", page, aff.COMPRESSED | aff.ALG_LZMA)
    disk, _ = _open(tmp_path, data)
    with pytest.raises(aff.AffReadError, match="LZMA"):
        disk.read()


def test_an_aff_inside_an_archive(tmp_path, monkeypatch):
    """inner:ARCHIVE#NAME.aff: the container check refused AFF by name before the AFF reader saw it."""
    import zipfile

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    data, media = _image()
    archive = tmp_path / "evidence.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as z:
        z.writestr("disk.aff", data)
    disk = cli.open_any(f"inner:{archive}#/disk.aff")
    disk.seek(0)
    assert disk.read() == media


def _afd(folder: Path, drop: int | None = None) -> bytes:
    """An AFD folder: the pages of _image() spread over three AFF files, the metadata in the first."""
    data, media = _image()
    pages = [bytes([i]) * PAGE for i in range(1, 6)] + [b"tail" * 100]
    head = aff.MAGIC + _segment("pagesize", arg=PAGE) + _segment("imagesize", _quad(len(media)), 2) + \
        _segment("device_model", b"AFD DISK") + _segment("md5", hashlib.md5(media).digest())
    files = [head + _segment("page0", pages[0]) + _segment("page1", zlib.compress(pages[1]), aff.COMPRESSED),
             aff.MAGIC + _segment("page2", struct.pack(">I", PAGE), aff.COMPRESSED | 0x2 | aff.ALG_ZERO)
             + _segment("page3", _lzma(pages[3]), aff.COMPRESSED | aff.ALG_LZMA),
             aff.MAGIC + _segment("page4", pages[4]) + _segment("page5", zlib.compress(pages[5]), aff.COMPRESSED)]
    folder.mkdir()
    for i, raw in enumerate(files):
        if i != drop:
            (folder / f"file_{i:03d}.aff").write_bytes(raw)
    return media


def test_an_afd_folder_is_one_image(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    media = _afd(tmp_path / "disk.afd")
    disk = cli.open_any(str(tmp_path / "disk.afd"))
    assert disk.read() == media and "an AFD folder of 3 files" in disk.describe()
    assert disk.aff_evidence["device_model"] == "AFD DISK" and not disk.missing
    result = ops.run_check_image(disk, None, lambda m: None)
    assert result.summary["md5 check"] == "matches"
    disk.close()


def test_an_afd_folder_missing_a_file_reads_what_it_has_and_says_so(tmp_path, monkeypatch):
    """file_001.aff missing: the folder ends at file_000.aff (names are taken in turn), and the pages the others
    hold are missing: zeros, named."""
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    _afd(tmp_path / "gap.afd", drop=1)
    disk = cli.open_any(str(tmp_path / "gap.afd"))
    assert disk.missing == [(2, 4)] and "4 page(s) not in the file" in disk.describe()
    disk.close()
    (tmp_path / "empty.afd").mkdir()
    with pytest.raises(SystemExit, match="no file_000.aff"):
        cli.open_any(str(tmp_path / "empty.afd"))
