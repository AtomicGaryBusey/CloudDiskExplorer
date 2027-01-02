"""The window check's own test disks (tests/gui/sweep.py)."""
import importlib.util
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _sweep():
    spec = importlib.util.spec_from_file_location("gui_sweep_files", HERE / "gui" / "sweep.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_an_unpacked_test_disk_has_the_date_of_today(tmp_path):
    """macOS's daily cleaner of temporary folders took two disks with dates of October away in the middle of a sweep (2027-01-02)."""
    deep = tmp_path / "img" / "chain" / "base.vhdx"
    deep.parent.mkdir(parents=True)
    deep.write_bytes(b"disk")
    long_ago = time.time() - 80 * 86400
    os.utime(deep, (long_ago, long_ago))
    _sweep().dated_now(tmp_path)
    info = deep.stat()
    assert min(info.st_atime, info.st_mtime) > time.time() - 3600 and deep.read_bytes() == b"disk"


def test_the_sweep_dates_its_disks_before_it_opens_them():
    source = (HERE / "gui" / "sweep.py").read_text(encoding="utf-8")
    assert source.index("disks = sweep.prepare()") < source.index("dated_now(work)") < source.index("sweep.start_gui()\n        sweep.setup")


def test_a_test_disk_that_went_away_is_named(tmp_path):
    here, lost = tmp_path / "here.img", tmp_path / "lost.avhdx"
    here.write_bytes(b"")
    assert _sweep().gone([here, lost]) == ["lost.avhdx"]
