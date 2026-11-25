"""cdexp's EWF reader (ewf.py) against dissect.evidence's, an independent reader and a dev dependency only: the same
bytes from every E01 fixture, and the difference that keeps ours for evidence, a damaged stored chunk refused where
dissect.evidence returns other bytes (docs/forensics/parser-sources.md, "EWF")."""

import glob
import shutil
from pathlib import Path

import pytest

from cdexp import ewf

dissect_ewf = pytest.importorskip("dissect.evidence.ewf")
EWF = Path(__file__).parent / "fixtures" / "ewf"


def _files(stem, folder=EWF):
    return sorted(glob.glob(str(folder / (stem + ".E*"))))


def _theirs(files) -> bytes:
    """The image as dissect.evidence reads it, its segment files closed after."""
    handles = [open(f, "rb") for f in files]
    try:
        return dissect_ewf.EWF(handles).open().read()
    finally:
        for fh in handles:
            fh.close()


@pytest.mark.parametrize("stem", ["encase6-best", "encase6-split", "ftk-split", "linen6-4k"])
def test_both_readers_give_the_same_bytes(stem):
    files = _files(stem)
    theirs = _theirs(files)
    ours = ewf.EwfDisk([open(f, "rb") for f in files], files)
    assert ours.read() == theirs and len(theirs) == ours.size
    ours.close()


def test_a_damaged_stored_chunk_is_refused_by_ours_and_read_as_other_bytes_by_theirs(tmp_path):
    """dissect.evidence cuts a stored chunk's Adler-32 off unread; ewf.py checks it. One byte flipped inside a stored
    chunk of ftk-split.E01: dissect.evidence returns the image with that one byte different and no error."""
    for f in _files("ftk-split"):
        shutil.copy(f, tmp_path)
    files = _files("ftk-split", tmp_path)
    clean = ewf.EwfDisk([open(f, "rb") for f in files], files)
    good = clean.read()
    chunk = next(c for c in clean.chunks if not c.compressed and c.segment == 0)
    at = chunk.offset + 20
    clean.close()
    data = bytearray(Path(files[0]).read_bytes())
    data[at] ^= 0xFF
    Path(files[0]).write_bytes(bytes(data))
    theirs = _theirs(files)
    assert len(theirs) == len(good) and sum(a != b for a, b in zip(theirs, good)) == 1
    ours = ewf.EwfDisk([open(f, "rb") for f in files], files)
    with pytest.raises(ewf.EwfReadError, match="fails its Adler-32 checksum"):
        ours.read()
    ours.close()
