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


def test_thin_volumes_are_read_and_pool_backing_is_skipped():
    # The two thin volumes read through the pool (ThinSegment.open -> open_pool). The pool's own backing LVs
    # (data_tdata, data_tmeta) are proven internal by the thin-pool segment's references, so they are left out; the
    # thin-pool container (data) is visible but unopenable, so it falls out too.
    vols = list(_lvm_volumes(io.BytesIO(_image("lvm-thin")), 0))
    by_name = {label: (off, note, fh) for label, off, _, fh, note in vols}
    assert "lvm:lvm-thin/lv-1" in by_name and "lvm:lvm-thin/lv-2" in by_name
    assert "lvm:lvm-thin/data_tdata" not in by_name and "lvm:lvm-thin/data_tmeta" not in by_name
    off, note, fh = by_name["lvm:lvm-thin/lv-1"]
    assert off is None and note is None           # a thin volume is mapped via the pool, not contiguous; not hidden
    fh.seek(0)
    assert len(fh.read(4096)) == 4096             # its data is actually readable


def test_a_non_visible_lv_that_is_not_pool_backing_is_surfaced_flagged():
    # The pmspare is not VISIBLE and is not referenced as any pool's backing, so it must NOT be silently dropped
    # (the VISIBLE flag is attacker-editable): it is surfaced with a 'hidden' note instead.
    vols = list(_lvm_volumes(io.BytesIO(_image("lvm-thin")), 0))
    pmspare = [(label, note) for label, _, _, _, note in vols if label.endswith("_pmspare")]
    assert pmspare and all("hidden" in note for _, note in pmspare)
