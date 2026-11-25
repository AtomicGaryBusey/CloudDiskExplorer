"""Self-serve item 8: the limits in the register (cdexp/limits.py) that had no test showing their report. Each test
meets the limit and sees the report the register names."""

import re
import struct
import tarfile
import types
from pathlib import Path

import pytest

from cdexp import limits, ops

FIXTURES = Path(__file__).parent / "fixtures"


def _limit(name):
    return next(x for x in limits.KNOWN if x.id == name)


def test_cloud_placeholder_is_refused_not_read_as_zeros():
    """A cloud files placeholder (reparse tag 0x9000001A and the like) whose $DATA has no clusters: reading it says
    the contents are not on this disk, rather than giving its size in zeros."""
    from cdexp import files

    record = types.SimpleNamespace(attributes={}, dataruns=lambda name: [(None, 16)])
    entry = {"reparse_tag": 0x9000701A, "size": 65536}            # OneDrive's tag, a provider number in its middle
    with pytest.raises(files.ContentsUnavailable, match="cloud files placeholder: the contents are not on this disk"):
        files._special_ntfs_contents(types.SimpleNamespace(cluster_size=4096), record, entry)
    stored = types.SimpleNamespace(attributes={}, dataruns=lambda name: [(1000, 16)])      # hydrated: read as usual
    assert files._special_ntfs_contents(types.SimpleNamespace(cluster_size=4096), stored, entry) is None
    assert "not on this disk" in _limit("cloud-placeholder").reported


def test_rpm_berkeley_db_is_a_problem_not_silence(tmp_path, monkeypatch):
    """rpm's Berkeley DB (/var/lib/rpm/Packages) is not read: packages says so in its notes."""
    from test_packages import _session

    session = _session(tmp_path, monkeypatch, {"/var/lib/rpm/Packages": b"\x00\x06\x15\x61" + bytes(4092)})
    result = ops.run_packages(session, types.SimpleNamespace(), lambda m: None)
    assert list(result.rows) == []
    assert any("rpm's Berkeley DB package database is not read" in n for n in result.notes)
    assert result.summary["problems"] == 1


@pytest.mark.parametrize("flag, said", [(4, "its data is in an external data file: not read"),
                                        (16, "extended L2 entries (subclusters): not read")])
def test_qcow2_external_data_and_subclusters_are_refused_by_name(tmp_path, flag, said):
    """A version 3 qcow2 whose incompatible features name an external data file or extended L2 entries is refused,
    naming the feature, rather than read as if its clusters were in the image."""
    from cdexp import qcow

    with tarfile.open(FIXTURES / "qcow-sets.tar.gz") as t:
        t.extract("./v3.qcow2", tmp_path, filter="data")
    path = tmp_path / "v3.qcow2"
    with open(path, "r+b") as f:
        f.seek(72)
        features, = struct.unpack(">Q", f.read(8))
        f.seek(72)
        f.write(struct.pack(">Q", features | flag))
    with open(path, "rb") as f, pytest.raises(qcow.QcowError, match=re.escape(said)):
        qcow.QcowDisk(f, str(path))
    assert "not read" in _limit("qcow-external-data").reported


def test_a_deleted_files_blocks_held_by_a_live_file_are_said():
    """reiserfs-deleted and f2fs-deleted: a deleted file's runs that a live file's data runs hold now are flagged
    (live_overlap), and the note says what it means; runs no live file holds are not."""
    live = [types.SimpleNamespace(runs=[(8192, 4096), (65536, 8192)]), types.SimpleNamespace(runs=None)]
    overlaps = ops._live_overlap(live)
    assert overlaps(10000, 100) and overlaps(60000, 6000) and overlaps(73000, 10)
    assert not overlaps(0, 8192) and not overlaps(12288, 4096) and not overlaps(73728, 4096)
    assert "live_overlap" in _limit("reiser-f2fs-live-overlap").reported
