"""outdir's Windows half (winat.py): run on the Windows machines. The POSIX half's tests are test_outdir.py."""

import os
import sys

import pytest

from cdexp import outdir

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows' handle-relative opens")


def _identity(path):
    return outdir.parse_identity(outdir.identity_of(path))


def _junction(target, at):
    import _winapi

    _winapi.CreateJunction(str(target), str(at))


def test_the_handles_identity_is_what_lstat_reports(tmp_path):
    """The caller records os.lstat's st_dev and st_ino; cdexp reads the volume serial and the 128-bit file ID from the
    handle it holds. They must be the same two numbers, or every honest request would be refused."""
    from cdexp import winat

    out = tmp_path / "export"
    out.mkdir()
    held = winat.open_root(str(out))
    try:
        found = os.lstat(out)
        assert winat.identity(held) == (found.st_dev, found.st_ino)
    finally:
        winat.close_dir(held)
    with outdir.OutputDir(out, _identity(out)) as opened:
        assert (opened.folders, opened.files) == (0, 0)


def test_the_folder_must_exist_and_be_the_one_checked(tmp_path):
    out = tmp_path / "root" / "export"
    with pytest.raises(outdir.Changed, match="is not there"):
        outdir.OutputDir(out, (1, 2))
    assert not (tmp_path / "root").exists()
    out.mkdir(parents=True)
    other = tmp_path / "other"
    other.mkdir()
    with pytest.raises(outdir.Changed, match="not the one checked"):
        outdir.OutputDir(out, _identity(other))
    link = tmp_path / "junction"
    _junction(out, link)
    with pytest.raises(outdir.Changed, match="a link or not a folder"):
        outdir.OutputDir(link, _identity(out))                   # a junction to the right folder: still refused
    plain = tmp_path / "file"
    plain.write_text("x", encoding="utf-8")
    with pytest.raises((outdir.Changed, OSError)):
        outdir.OutputDir(plain, _identity(plain))


def test_a_swap_after_the_check_cannot_move_a_single_write(tmp_path):
    """While the folder is held Windows refuses to rename it or a folder above it; a folder made INSIDE it can still
    be renamed and replaced (the review's own probe). Either way every write stays in the object that was opened."""
    out = tmp_path / "root" / "case" / "export"
    out.mkdir(parents=True)
    held = outdir.OutputDir(out, _identity(out))
    refused = []
    for folder in (out, out.parent, tmp_path / "root"):
        try:
            os.rename(folder, str(folder) + ".moved")
            os.rename(str(folder) + ".moved", folder)            # it went: put it back, so the paths below hold
            refused.append(False)
        except OSError:
            refused.append(True)
    with held.create(["a.txt"]) as f:
        f.write(b"one")
    with held.create(["sub", "deep", "b.txt"]) as f:
        f.write(b"two")
    # A child the export made and holds open: its rename is refused, or, if it goes, the next write still lands in
    # the object that was opened, never in a folder put at its name.
    child_moved = True
    try:
        os.rename(out / "sub", out / "sub.moved")
        (out / "sub").mkdir()
    except OSError:
        child_moved = False
    with held.create(["sub", "deep", "c.txt"]) as f:
        f.write(b"three")
    held.close()
    real_sub = out / ("sub.moved" if child_moved else "sub")
    assert sorted(p.name for p in (real_sub / "deep").iterdir()) == ["b.txt", "c.txt"]
    if child_moved:
        assert list((out / "sub").iterdir()) == []               # the decoy holds nothing
    assert (out / "a.txt").read_bytes() == b"one"
    print(f"renames refused while held (folder, parent, root): {refused}; a child's rename went: {child_moved}")


@pytest.mark.parametrize("write", [True, False])
def test_a_held_folder_is_neither_renamed_nor_removed(tmp_path, write):
    """While an OutputDir is held Windows refuses to rename its folder or the folder above it, and to remove it, so no
    other folder can be put at its path. test_manifest_custody.py skips its folder swaps on Windows for this reason."""
    out = tmp_path / "case" / "export"
    out.mkdir(parents=True)                                      # empty: only the hold can refuse its removal
    attempts = {"rename": lambda: os.rename(out, out.with_name("moved")),
                "rename its parent": lambda: os.rename(out.parent, tmp_path / "moved"),
                "remove": lambda: os.rmdir(out)}
    with outdir.OutputDir(out, _identity(out), write) as held:
        for what, attempt in attempts.items():
            try:
                attempt()
            except PermissionError:
                pass
            else:
                pytest.fail(f"Windows let another caller {what} the held folder")
            assert held.names_it() is True, what
    attempts["rename"]()                                         # closed: the same rename goes
    assert not out.exists() and out.with_name("moved").is_dir()


def test_no_component_is_ever_a_link(tmp_path):
    out = tmp_path / "export"
    out.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "theirs.csv").write_text("theirs\n", encoding="utf-8")
    _junction(outside, out / "planted")
    os.link(outside / "theirs.csv", out / "cdexp-manifest.csv")  # a hard link needs no privilege on NTFS
    (out / "real.txt").write_text("already here", encoding="utf-8")
    with outdir.OutputDir(out, _identity(out)) as held:
        with pytest.raises(outdir.Changed, match="planted under the output folder is a link"):
            held.create(["planted", "x.txt"])
        with pytest.raises(outdir.Changed):
            held.append(["cdexp-manifest.csv"])                  # a file of two names: another file's bytes
        with pytest.raises(FileExistsError):
            held.create(["real.txt"])
        with pytest.raises(FileExistsError):
            held.create(["REAL.TXT"])                            # in any case, on NTFS
        assert held.size(["real.txt"]) == 12 and held.size(["absent.txt"]) is None
        for bad in ("..", ".", "", "a/b", "a\\b", "a:b", "a\0b"):
            with pytest.raises(outdir.Changed, match="not a single file or folder name"):
                held.create([bad, "x.txt"])
        with held.create(["kept.txt"]) as f:
            f.write(b"k")
        held.remove(["kept.txt"])
        held.remove(["kept.txt"])
        with held.append(["own.csv"]) as m:
            m.write("a\n")
        with held.append(["own.csv"]) as m:
            m.write("b\n")
    assert sorted(p.name for p in outside.iterdir()) == ["theirs.csv"]
    assert (outside / "theirs.csv").read_text(encoding="utf-8") == "theirs\n"
    assert (out / "own.csv").read_bytes().replace(b"\r\n", b"\n") == b"a\nb\n" and not (out / "kept.txt").exists()


def test_a_symbolic_link_is_refused_where_the_account_can_make_one(tmp_path):
    out = tmp_path / "export"
    out.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        (out / "linked").symlink_to(outside, target_is_directory=True)
        (out / "file.txt").symlink_to(outside / "written.txt")
    except OSError as exc:
        pytest.skip(f"this account cannot make symbolic links here ({exc})")
    with outdir.OutputDir(out, _identity(out)) as held:
        with pytest.raises(outdir.Changed):
            held.create(["linked", "x.txt"])
        with pytest.raises(FileExistsError):
            held.create(["file.txt"])
        with pytest.raises(outdir.Changed):
            held.append(["file.txt"])
    assert list(outside.iterdir()) == []


def test_what_it_makes_is_private(tmp_path):
    from cdexp import private

    out = tmp_path / "export"
    out.mkdir()
    with outdir.OutputDir(out, _identity(out)) as held:
        with held.create(["d", "f.bin"]) as f:
            f.write(b"x")
        with held.append(["manifest.csv"]) as m:                 # made by the append, in the folder itself
            m.write("a\n")
    me = private.user_sid()
    if private.keeps_access_lists(out) is False:
        pytest.skip("this volume keeps no access lists")
    # tmp_path's own list is not the private one, so a file that merely inherited would fail here
    for made in (out / "d", out / "d" / "f.bin", out / "manifest.csv"):
        assert private.is_private(private.access_list(made), me), private.access_list(made)


def test_a_name_is_measured_in_utf16_units(tmp_path):
    """The commit security review: a character outside the Basic Multilingual Plane is two UTF-16 units. Counted as
    one, the name handed to Windows was cut short, so the file made was not the one named. Too long a name is
    refused, never wrapped."""
    out = tmp_path / "export"
    out.mkdir()
    name = "report \U0001F600 final \U0001F4C4.txt"
    with outdir.OutputDir(out, _identity(out)) as held:
        with held.create(["\U0001F4C1 folder", name]) as f:
            f.write(b"x")
        assert held.size(["\U0001F4C1 folder", name]) == 1
        with pytest.raises(OSError):
            held.create(["a" * 256])
        with pytest.raises(OSError):
            held.create(["\U0001F600" * 128])                    # 256 units in 128 characters
        with held.create(["b" * 255]) as f:
            f.write(b"y")
    assert sorted(p.name for p in out.iterdir()) == ["b" * 255, "\U0001F4C1 folder"]
    assert [p.name for p in (out / "\U0001F4C1 folder").iterdir()] == [name]
