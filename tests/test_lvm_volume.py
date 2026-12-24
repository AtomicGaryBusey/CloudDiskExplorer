"""LVM assembly at the volume layer (cdexp/disk.py _lvm_volumes), on Fox-IT's dissect.volume test images (AGPL; see
tests/fixtures/lvm-SOURCE.txt) — LVM cannot be built offline here (device-mapper needs a real kernel). See
docs/forensics/volume-layer-coverage.md for the full volume-layer coverage matrix."""

import functools
import gzip
import io
from pathlib import Path

from cdexp.disk import _lvm_lv_note, _lvm_volumes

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
    # a verified backing LV carries BOTH its role label and the hidden note — the role never masks the hidden flag
    assert vols["lvm:lvm-thin/data_tmeta"][1] == "thin-pool metadata backing; hidden (not marked VISIBLE in LVM metadata)"
    assert vols["lvm:lvm-thin/data_tdata"][1] == "thin-pool data backing; hidden (not marked VISIBLE in LVM metadata)"
    assert "hidden" in vols["lvm:lvm-thin/lvol0_pmspare"][1]
    container_fh, container_note = vols["lvm:lvm-thin/data"]
    assert container_fh is None and "not independently readable" in container_note


def test_a_pv_only_lv_points_at_the_multi_pv_source():
    # fed only one PV of the two-PV lvm-mirror VG, the leg on the other PV is unreadable and the note says how to
    # assemble the whole VG with the vg: source
    notes = {label: note for label, _, _, _, note in _lvm_volumes(io.BytesIO(_image("lvm-mirror-1")), 0)}
    leg = notes["lvm:lvm-mirror/mirrormirror_mimage_1"]
    assert "not independently readable" in leg and "vg:DISK1+DISK2#lvm-mirror/mirrormirror_mimage_1" in leg


def test_lv_note_flags_tampered_backing_claims():
    # a genuine backing LV: hidden, one claim, named exactly <pool>_tdata -> trusted label, plus the hidden note
    assert _lvm_lv_note("pool_tdata", False, [("thin-pool data backing", "pool")]) == \
        "thin-pool data backing; hidden (not marked VISIBLE in LVM metadata)"
    # a VISIBLE LV claimed as backing is suspicious -> unverified (a real volume could be mislabelled housekeeping)
    assert _lvm_lv_note("victim", True, [("thin-pool data backing", "pool")]) == \
        "claimed thin-pool data backing (unverified)"
    # claimed by more than one pool segment -> unverified
    assert "unverified" in _lvm_lv_note(
        "x_tdata", False, [("thin-pool data backing", "x"), ("thin-pool metadata backing", "y")])
    # the name does not match the claiming pool's own backing name (<pool>_tdata) -> unverified
    assert "unverified" in _lvm_lv_note("other_tdata", False, [("thin-pool data backing", "pool")])
    # ordinary volumes: visible user LV has no note; a hidden LV with no claim is flagged hidden
    assert _lvm_lv_note("lv-1", True, []) is None
    assert _lvm_lv_note("lvol0_pmspare", False, []) == "hidden (not marked VISIBLE in LVM metadata)"


def test_lvm_metadata_that_cannot_be_followed_is_said_on_the_partition(tmp_path):
    """What dissect raised on it was dropped, so the partition's logical volumes were missing with no word; most
    partitions are no LVM physical volume and raise there too, and nothing is said of those."""
    import struct

    from cdexp.disk import holds_note, open_source, volumes

    pv = _image("lvm")
    assert pv.count(b"stripe_count = 1") >= 1
    listed = []
    for n, image in enumerate((pv, pv.replace(b"stripe_count = 1", b"stripe_count = z"))):
        mbr = bytearray(512)
        for at, (start, size) in enumerate([(2048, len(image) // 512), (2048 + len(image) // 512, 64)]):
            struct.pack_into("<B3sB3sII", mbr, 446 + 16 * at, 0, b"\0" * 3, 0x8E, b"\0" * 3, start, size)
        mbr[510:] = b"\x55\xaa"
        path = tmp_path / f"{n}.img"
        path.write_bytes(bytes(mbr).ljust(2048 * 512, b"\0") + image + bytes(64 * 512))
        listed.append(volumes(open_source(str(path))))
    good, bad = listed
    assert [v.label for v in good] == ["0", "lvm:vg_test/lv_test", "1"]
    assert not any("LVM physical volume" in v.description for v in good)
    # the text no longer matches its checksum: a line of its own with why, in place of the volumes
    assert [v.label[:6] for v in bad] == ["0", "lvm:2S", "1"]
    assert "a physical volume whose metadata cannot be read: " in bad[1].description
    assert "its checksum" in bad[1].description and "at 0x" not in bad[1].description
    assert "metadata cannot be read" in holds_note(bad[0])
    assert not any("physical volume" in bad[n].description for n in (0, 2))
    path = tmp_path / "whole.img"                   # the same with no partition table
    path.write_bytes(pv.replace(b"stripe_count = 1", b"stripe_count = z"))
    whole = volumes(open_source(str(path)))
    assert [v.label[:6] for v in whole] == ["0", "lvm:2S"] and "metadata cannot be read" in holds_note(whole[0])
