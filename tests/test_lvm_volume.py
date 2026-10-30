"""LVM assembly at the volume layer (cdexp/disk.py _lvm_volumes), on Fox-IT's dissect.volume test images (AGPL; see
tests/fixtures/lvm-SOURCE.txt) — LVM cannot be built offline here (device-mapper needs a real kernel). See
docs/forensics/volume-layer-coverage.md for the full volume-layer coverage matrix."""

import functools
import gzip
import io
from pathlib import Path

from cdexp.disk import _lvm_volumes

FIXTURES = Path(__file__).parent / "fixtures"


@functools.cache
def _image(name: str) -> bytes:
    return gzip.open(FIXTURES / f"{name}.bin.gz").read()


def test_single_pv_linear_lv_is_assembled():
    vols = list(_lvm_volumes(io.BytesIO(_image("lvm")), 0))
    assert [(label, off, size) for label, off, size, _, _ in vols] == [("lvm:vg_test/lv_test", 1048576, 4194304)]
    # a linear LV on one PV gets an absolute offset, so the prefetch planners can work on it
    label, off, size, fh, note = vols[0]
    assert off == 1048576 and fh.read(16) is not None and note is None


def test_thin_volumes_are_read_and_readable():
    # the two thin volumes read through the pool (ThinSegment.open -> open_pool), mapped not contiguous (no offset)
    by_name = {label: (off, note, fh) for label, off, _, fh, note in _lvm_volumes(io.BytesIO(_image("lvm-thin")), 0)}
    for lv in ("lvm:lvm-thin/lv-1", "lvm:lvm-thin/lv-2"):
        off, note, fh = by_name[lv]
        assert off is None and note is None       # a user thin volume: no prefetch offset, not flagged
    fh = by_name["lvm:lvm-thin/lv-1"][2]
    fh.seek(0)
    assert len(fh.read(4096)) == 4096             # its data is actually readable, mapped via the pool


def test_no_lv_is_dropped_and_each_is_labelled():
    # Nothing is hidden on the editable VISIBLE flag. Every LV in the VG is surfaced: user volumes unflagged, a
    # pool's backing LVs labelled (by the thin-pool segment, not the flag), the pmspare flagged "hidden", and the
    # thin-pool container listed with no readable file and the reason.
    vols = {label: (fh, note) for label, _, _, fh, note in _lvm_volumes(io.BytesIO(_image("lvm-thin")), 0)}
    assert set(vols) == {f"lvm:lvm-thin/{n}" for n in
                         ("data", "lv-1", "lv-2", "data_tmeta", "data_tdata", "lvol0_pmspare")}
    assert "thin-pool metadata backing" in vols["lvm:lvm-thin/data_tmeta"][1]
    assert "thin-pool data backing" in vols["lvm:lvm-thin/data_tdata"][1]
    assert "hidden LV" in vols["lvm:lvm-thin/lvol0_pmspare"][1]
    container_fh, container_note = vols["lvm:lvm-thin/data"]
    assert container_fh is None and "not independently readable" in container_note
