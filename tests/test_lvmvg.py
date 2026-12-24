"""Multi-PV LVM volume-group assembly (cdexp/lvmvg.py, the vg: source), on Fox-IT's dissect.volume lvm-mirror
images (AGPL; see tests/fixtures/lvm-SOURCE.txt) — two PVs of one VG. LVM cannot be built offline here. See
docs/forensics/volume-layer-coverage.md."""

import gzip
import shutil
from pathlib import Path

import pytest

from cdexp import cli, lvmvg
from cdexp.disk import volumes
from cdexp.lvmvg import is_pv

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def _pvs(tmp_path, *names) -> str:
    """Gunzip the named PV images to raw files and return a `vg:` spec over them."""
    paths = []
    for name in names:
        out = tmp_path / f"{name}.img"
        with gzip.open(FIXTURES / f"{name}.bin.gz", "rb") as src, open(out, "wb") as dst:
            shutil.copyfileobj(src, dst)
        paths.append(str(out))
    return "vg:" + "+".join(paths)


def test_the_vg_assembles_and_its_user_volume_is_auto_selected(env):
    disk = cli.open_any(_pvs(env, "lvm-mirror-1", "lvm-mirror-2"))
    assert disk.name == "lvm-mirror/mirrormirror"     # the one visible LV, chosen without a selector
    assert disk.size == 4194304 and len(disk.read(4096)) == 4096


def test_a_leg_on_the_second_pv_reads_only_when_both_pvs_are_given(env):
    # mirrormirror_mimage_1 lives on pv1: it reads when both PVs are fed, and fails with only the first
    disk = cli.open_any(_pvs(env, "lvm-mirror-1", "lvm-mirror-2") + "#lvm-mirror/mirrormirror_mimage_1")
    disk.seek(0)
    assert len(disk.read(4096)) == 4096
    with pytest.raises(SystemExit, match="Physical volume not found"):
        cli.open_any(_pvs(env, "lvm-mirror-1") + "#lvm-mirror/mirrormirror_mimage_1")


def test_unknown_logical_volume_is_an_error(env):
    with pytest.raises(SystemExit, match="no logical volume 'nope'"):
        cli.open_any(_pvs(env, "lvm-mirror-1", "lvm-mirror-2") + "#lvm-mirror/nope")


def test_no_pv_in_the_given_disks_is_an_error(env):
    import io
    assert not is_pv(io.BytesIO(b"\x00" * 100000))    # a non-PV volume is not mistaken for one
    blank = env / "blank.img"
    blank.write_bytes(b"\x00" * (1 << 20))
    with pytest.raises(SystemExit, match="no LVM physical volume"):
        cli.open_any(f"vg:{blank}")


def test_a_pv_is_recognised(env):
    out = env / "pv.img"
    with gzip.open(FIXTURES / "lvm-mirror-1.bin.gz", "rb") as src, open(out, "wb") as dst:
        shutil.copyfileobj(src, dst)
    with open(out, "rb") as fh:
        assert is_pv(fh)


def test_a_volume_group_that_does_not_open_closes_its_disks(env):
    """No PV in the disk given: the disk opened is closed again (on Windows an open file stays locked)."""
    from cdexp import lvmvg

    blank = env / "blank.img"
    blank.write_bytes(b"\x00" * (1 << 20))
    opened = []

    def open_disk(source, cache_dir=None):
        opened.append(cli._open_unwrapped(source, cache_dir=cache_dir))
        return opened[-1]

    with pytest.raises(lvmvg.LvmError, match="no LVM physical volume"):
        lvmvg.open_vg(f"vg:{blank}", lambda name: name, open_disk)
    assert len(opened) == 1 and opened[0].closed


def test_closing_a_logical_volume_closes_its_member_disks():
    """The engineering review's D-522 (2026-12-15): LvmDisk kept its member disks open with no close() of its own,
    unlike ldm.LdmDisk, so they stayed open (locked, on Windows). Closing it closes them."""
    import io

    from cdexp import lvmvg

    members = [io.BytesIO(b"a"), io.BytesIO(b"b")]
    disk = lvmvg.LvmDisk(None, io.BytesIO(b""), "vg/lv")
    disk._kept = members
    disk.close()
    assert all(member.closed for member in members)


def _group_inside_luks(env) -> Path:
    """What the installers of Debian, Ubuntu and Fedora make of an encrypted disk. The LUKS header is the one of the
    fixture luks2-small (aes-cbc-plain64be, 192 bits), its data here a physical volume of lvm-small-thin."""
    from Crypto.Cipher import AES
    from dissect.fve.luks import LUKS
    from test_volume_layers import members

    from cdexp import luksfix

    luksfix.patch()
    with open(members(env, "luks2-small")[0], "rb") as f:
        head = f.read(917504)
        luks = LUKS(f)
        luks.unlock_with_passphrase("correct horse 1")
        key = luks._active_volume_key
    plain = Path(members(env, "lvm-small-thin")[0]).read_bytes()[1 << 20:]
    disk = env / "locked.img"
    disk.write_bytes(head + b"".join(AES.new(key, AES.MODE_CBC, iv=n.to_bytes(16, "big")).encrypt(
        plain[n * 512:n * 512 + 512]) for n in range(len(plain) // 512)))
    return disk


def test_a_volume_group_inside_luks_is_opened_with_the_saved_key(env):
    from test_volume_layers import LINUX, digest, linux

    disk = _group_inside_luks(env)
    names = [volume["name"] for volume in LINUX["lvm-small-thin"]["volumes"]]
    with pytest.raises(SystemExit, match="is LUKS: no key is saved"):
        cli.open_any(f"vg:{disk}#{names[0]}")
    cli.save_key(str(disk), "0", {"passphrase": "correct horse 1"})
    for n, name in enumerate(names):
        assert digest(cli.open_any(f"vg:{disk}#{name}")) == linux("lvm-small-thin", n)
    cli.save_key(str(disk), "0", {"passphrase": "wrong"})
    with pytest.raises(SystemExit, match="could not unlock"):
        cli.open_any(f"vg:{disk}#{names[0]}")


def test_info_and_unlock_say_how_the_volumes_inside_luks_open(env, capsys):
    """`info` showed "luks" and an empty file system, and nothing of the group inside."""
    from test_volume_layers import LINUX, digest, linux

    disk = _group_inside_luks(env)
    cli.main(["info", str(disk)])
    assert "vg:" not in capsys.readouterr().out         # locked: nothing is known of what it holds
    cli.main(["unlock", str(disk), "-v", "0", "--passphrase", "correct horse 1"])
    unlocked = capsys.readouterr()
    cli.main(["info", str(disk)])
    shown = capsys.readouterr().out
    for n, volume in enumerate(LINUX["lvm-small-thin"]["volumes"]):
        source = f"vg:{disk}#{volume['name']}"
        assert source in shown and source in unlocked.out + unlocked.err
        assert digest(cli.open_any(source)) == linux("lvm-small-thin", n)


def test_a_source_that_fails_while_a_key_is_tried_is_no_wrong_key(env):
    """It was "could not unlock volume 0: the source answered 503", and with a vault the next key was tried."""
    from test_volume_layers import _damaged

    from cdexp.blob import RemoteError

    disk = str(_group_inside_luks(env))
    cli.save_key(disk, "0", {"passphrase": "correct horse 1"})
    # the key slots' area, read by nothing before the key is tried
    failing = _damaged([disk], {0: (32768, 917504)}, RemoteError("the source answered 503"))
    with pytest.raises(RemoteError, match="503"):
        lvmvg.open_vg(f"vg:{disk}#vg0/t", lambda name: name, failing)


def test_a_group_on_an_array_opens_through_the_arrays_saved_name(env):
    """LVM on a RAID: `cdexp add arr md:A+B`, then `vg:arr#VG/LV`."""
    from test_volume_layers import digest, members

    disks = members(env, "md-small-raid1-inside")
    array = "md:" + "+".join(disks)
    [inside] = [v for v in volumes(cli.open_any(array)) if v.label.startswith("lvm:")]
    cli.main(["add", "arr", array])
    assert digest(cli.open_any(f"vg:arr#{inside.label[4:]}")) == digest(inside.fh)
    cli.main(["add", "loop", "vg:loop#vg0/one"])
    with pytest.raises(SystemExit, match="made of itself"):
        cli.open_any("vg:loop#vg0/one")
