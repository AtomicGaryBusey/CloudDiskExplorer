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


def test_a_thin_pool_does_not_drop_the_rest_of_the_volume_group():
    # a thin-pool LV cannot be opened by dissect (needs open_pool()); it must be skipped, not abort the whole VG
    names = [label for label, *_ in _lvm_volumes(io.BytesIO(_image("lvm-thin")), 0)]
    assert names                                  # the openable LVs are still yielded
    assert "lvm:lvm-thin/lv-1" in names and "lvm:lvm-thin/lv-2" in names
