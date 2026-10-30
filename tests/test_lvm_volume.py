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
    assert [(label, off, size) for label, off, size, _ in vols] == [("lvm:vg_test/lv_test", 1048576, 4194304)]
    # a linear LV on one PV gets an absolute offset, so the prefetch planners can work on it
    label, off, size, fh = vols[0]
    assert off == 1048576 and fh.read(16) is not None


def test_thin_volumes_are_read_and_internal_lvs_are_hidden():
    # The two thin volumes read through the pool (ThinSegment.open -> open_pool); the thin-pool container and the
    # hidden internal LVs (data_tdata, data_tmeta, lvol0_pmspare) are not presented as volumes.
    vols = list(_lvm_volumes(io.BytesIO(_image("lvm-thin")), 0))
    names = {label for label, *_ in vols}
    assert names == {"lvm:lvm-thin/lv-1", "lvm:lvm-thin/lv-2"}
    assert not any(n.endswith(("_tdata", "_tmeta", "_pmspare")) or n.endswith("/data") for n in names)
    by_name = {label: fh for label, _, _, fh in vols}
    fh = by_name["lvm:lvm-thin/lv-1"]
    fh.seek(0)
    assert len(fh.read(4096)) == 4096             # a thin volume's data is actually readable, mapped via the pool


def test_thin_volumes_read_without_a_prefetch_offset():
    # a thin volume is mapped through the pool, not contiguous on disk, so it has no absolute offset
    offs = {label: off for label, off, _, _ in _lvm_volumes(io.BytesIO(_image("lvm-thin")), 0)}
    assert offs == {"lvm:lvm-thin/lv-1": None, "lvm:lvm-thin/lv-2": None}
