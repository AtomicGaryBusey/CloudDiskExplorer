"""An output folder held open, everything written relative to it (outdir.py; the security review's H2/H3)."""

import os
import sys

import pytest

from cdexp import outdir

posix = pytest.mark.skipif(sys.platform == "win32", reason="the POSIX half (dir_fd); Windows has its own tests")


def _identity(path):
    return outdir.parse_identity(outdir.identity_of(path))


def test_an_identity_is_two_whole_numbers():
    assert outdir.parse_identity({"device": "16777234", "inode": 99}) == (16777234, 99)
    assert outdir.parse_identity({"device": 1, "inode": str(1 << 100)}) == (1, 1 << 100)      # a Windows file ID
    for bad in (None, [], {"device": 1}, {"device": 1, "inode": 2, "x": 3}, {"device": "1.5", "inode": 2},
                {"device": -1, "inode": 2}, {"device": True, "inode": 2}, {"device": "0x10", "inode": 2},
                {"device": 1, "inode": 1 << 128}, {"device": " 1", "inode": 2}):
        with pytest.raises(ValueError):
            outdir.parse_identity(bad)


@posix
def test_the_folder_must_exist_and_be_the_one_checked(tmp_path):
    out = tmp_path / "root" / "export"
    with pytest.raises(outdir.Changed, match="is not there"):
        outdir.OutputDir(out, (1, 2))
    assert not (tmp_path / "root").exists()                      # no part of the path was made
    out.mkdir(parents=True)
    with pytest.raises(outdir.Changed, match="not the one checked"):
        outdir.OutputDir(out, (1, 2))
    other = tmp_path / "other"
    other.mkdir()
    with pytest.raises(outdir.Changed, match="not the one checked"):
        outdir.OutputDir(out, _identity(other))
    link = tmp_path / "link"
    link.symlink_to(out, target_is_directory=True)
    with pytest.raises(outdir.Changed, match="a link or not a folder"):
        outdir.OutputDir(link, _identity(out))                   # a link to the right folder is still refused
    plain = tmp_path / "file"
    plain.write_text("x", encoding="utf-8")
    with pytest.raises(outdir.Changed):
        outdir.OutputDir(plain, _identity(plain))
    with outdir.OutputDir(out, _identity(out)) as held:
        assert (held.folders, held.files) == (0, 0)


@posix
def test_a_swap_after_the_check_cannot_move_a_single_write(tmp_path):
    """The review's case: the folder is renamed after the caller's check and another put at its path (here, right
    after it is opened, and again between writes). Written by path, the export went into the new, unchecked tree,
    parents created on the way. Every write stays in the object that was checked."""
    out = tmp_path / "root" / "case" / "export"
    out.mkdir(parents=True)
    held = outdir.OutputDir(out, _identity(out))
    moved = tmp_path / "root.moved"
    (tmp_path / "root").rename(moved)                            # an ancestor goes, and the path is made again
    out.mkdir(parents=True)
    with held.create(["a.txt"]) as f:
        f.write(b"one")
    with held.create(["sub", "deep", "b.txt"]) as f:
        f.write(b"two")
    real = moved / "case" / "export"
    (real / "sub").rename(real / "sub.moved")                    # a folder of the export itself, renamed, replaced
    (real / "sub").mkdir()
    with held.create(["sub", "deep", "c.txt"]) as f:             # still the folder it opened
        f.write(b"three")
    with held.append(["cdexp-manifest.csv"]) as m:
        m.write("row\n")
    held.close()
    assert [p.name for p in out.iterdir()] == [] and list((real / "sub").iterdir()) == []   # nothing in either decoy
    assert (real / "a.txt").read_bytes() == b"one"
    assert sorted(p.name for p in (real / "sub.moved" / "deep").iterdir()) == ["b.txt", "c.txt"]
    assert (real / "cdexp-manifest.csv").read_text(encoding="utf-8") == "row\n"
    assert (held.folders, held.files) == (2, 3)


@posix
def test_no_component_is_ever_a_link(tmp_path):
    out = tmp_path / "export"
    out.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (out / "planted").symlink_to(outside, target_is_directory=True)
    (out / "file.txt").symlink_to(outside / "written.txt")
    (out / "cdexp-manifest.csv").symlink_to(outside / "manifest.csv")
    (out / "real.txt").write_text("already here", encoding="utf-8")
    with outdir.OutputDir(out, _identity(out)) as held:
        with pytest.raises(outdir.Changed, match="planted under the output folder is a link"):
            held.create(["planted", "x.txt"])
        with pytest.raises(FileExistsError):
            held.create(["file.txt"])                            # a link where the file would go: never followed
        with pytest.raises(outdir.Changed, match="is a link"):
            held.append(["cdexp-manifest.csv"])
        with pytest.raises(FileExistsError):
            held.create(["real.txt"])                            # nor an existing file overwritten
        with pytest.raises(outdir.Changed, match="a link or not a regular file"):
            held.size(["file.txt"])
        assert held.size(["real.txt"]) == 12 and held.size(["absent.txt"]) is None
        assert held.size(["no-folder", "x"]) is None
        for bad in ("..", ".", "", "a/b", "a\\b", "a\0b"):
            with pytest.raises(outdir.Changed, match="not a single file or folder name"):
                held.create([bad, "x.txt"])
            with pytest.raises(outdir.Changed, match="not a single file or folder name"):
                held.create([bad])
        with held.create(["kept.txt"]) as f:
            f.write(b"k")
        held.remove(["kept.txt"])
        held.remove(["kept.txt"])                                # gone already: not an error
        held.remove(["planted"])                                 # the link itself, not what it names
    assert list(outside.iterdir()) == [] and outside.is_dir()    # nothing was written or removed outside
    assert not (out / "kept.txt").exists() and not (out / "planted").is_symlink()


@posix
def test_what_it_makes_is_private_and_exclusive(tmp_path):
    old = os.umask(0)
    try:
        out = tmp_path / "export"
        out.mkdir()
        with outdir.OutputDir(out, _identity(out)) as held:
            with held.create(["d", "f.bin"]) as f:
                f.write(b"x")
            with held.append(["m.csv"]) as m:
                m.write("a\n")
            with held.append(["m.csv"]) as m:                    # appended, not replaced
                m.write("b\n")
        assert (out / "m.csv").read_text(encoding="utf-8") == "a\nb\n"
        for path, mode in ((out / "d", 0o700), (out / "d" / "f.bin", 0o600), (out / "m.csv", 0o600)):
            assert os.stat(path).st_mode & 0o777 == mode
    finally:
        os.umask(old)


@posix
def test_the_manifests_name_is_a_plain_file_of_one_name_or_it_is_refused(tmp_path):
    """The commit security review: a hard link at the manifest's name is another file, elsewhere, and the rows would
    be appended there; a FIFO there would hold the open for ever. Both are refused, and neither waits."""
    import threading

    out = tmp_path / "export"
    out.mkdir()
    elsewhere = tmp_path / "elsewhere.csv"
    elsewhere.write_text("theirs\n", encoding="utf-8")
    os.link(elsewhere, out / "cdexp-manifest.csv")
    os.mkfifo(out / "pipe.csv")
    with outdir.OutputDir(out, _identity(out)) as held:
        with pytest.raises(outdir.Changed, match="not a regular file of one name"):
            held.append(["cdexp-manifest.csv"])
        done = []

        def try_pipe():
            try:
                held.append(["pipe.csv"])
            except outdir.Changed as exc:
                done.append(str(exc))

        worker = threading.Thread(target=try_pipe, daemon=True)
        worker.start()
        worker.join(5)
        assert not worker.is_alive() and done and "not a regular file" in done[0]      # refused, at once
        with held.append(["own.csv"]) as m:                                              # its own file: as before
            m.write("a\n")
        with held.append(["own.csv"]) as m:
            assert m.write("b\n") == 2
    assert elsewhere.read_text(encoding="utf-8") == "theirs\n" and (out / "own.csv").read_text(encoding="utf-8") == "a\nb\n"


def test_a_file_system_with_no_file_id_is_said_not_passed_on_as_a_bare_error(tmp_path, monkeypatch):
    """Windows answers ERROR_INVALID_PARAMETER (87) on FAT and exFAT when asked for a folder's reparse tag (in
    open_root) or its file ID (in identity). Both are refused as Unsupported, naming the folder and what to do, and
    nothing is left open. Any other error is passed on as it is."""
    def refusal(code):
        exc = OSError(22, "The parameter is incorrect")
        exc.winerror = code
        return exc

    if sys.platform == "win32":
        from cdexp import winat as backend
    else:
        backend = outdir._Posix
    ident = outdir.identity_of(tmp_path)
    ident = (int(ident["device"]), int(ident["inode"]))

    def raising(code):
        def call(*_):
            raise refusal(code)
        return call

    monkeypatch.setattr(backend, "open_root", raising(87))
    with pytest.raises(outdir.Unsupported, match="no file ID or link information") as told:
        outdir.OutputDir(tmp_path, ident)
    assert str(tmp_path) in str(told.value) and "NTFS" in str(told.value)
    monkeypatch.setattr(backend, "open_root", raising(5))
    with pytest.raises(OSError) as other:
        outdir.OutputDir(tmp_path, ident)
    assert not isinstance(other.value, outdir.Unsupported)
    monkeypatch.undo()

    closed = []
    real_close = backend.close_dir
    monkeypatch.setattr(backend, "close_dir", lambda handle: (closed.append(handle), real_close(handle))[1])
    monkeypatch.setattr(backend, "identity", raising(87))
    with pytest.raises(outdir.Unsupported, match="no file ID or link information"):
        outdir.OutputDir(tmp_path, ident)
    assert len(closed) == 1                                   # the folder opened for the question is not left open
    monkeypatch.setattr(backend, "identity", raising(5))
    with pytest.raises(OSError) as other:
        outdir.OutputDir(tmp_path, ident)
    assert not isinstance(other.value, outdir.Unsupported) and len(closed) == 2


def test_identity_of_on_windows_asks_as_the_export_does_and_refuses_fat_alike(monkeypatch):
    """TODO's export-identity leftover (2026-12-12): on Windows os.lstat answers for a FAT or exFAT folder from another
    call, while the export asks the folder's handle for its file ID and is refused (error 87): the check passed and the
    export failed. identity_of now asks the handle too, and refuses with the export's own words; the handle is
    closed either way."""
    import sys
    import types

    import pytest

    from cdexp import outdir

    closed = []

    def refused(*_, **__):
        error = OSError("The parameter is incorrect")
        error.winerror = 87
        raise error
    fake = types.SimpleNamespace(open_root=lambda path, write=True: "handle", identity=lambda folder: (0xABCD, 1 << 70),
                                 close_dir=closed.append)
    monkeypatch.setitem(sys.modules, "cdexp.winat", fake)
    import cdexp
    monkeypatch.setattr(cdexp, "winat", fake, raising=False)
    assert outdir.identity_of("C:/out", windows=True) == {"device": str(0xABCD), "inode": str(1 << 70)}
    assert closed == ["handle"]
    fake.identity = refused
    with pytest.raises(outdir.Unsupported, match="FAT and exFAT do not"):
        outdir.identity_of("E:/out", windows=True)
    assert closed == ["handle", "handle"]
    fake.open_root = refused
    with pytest.raises(outdir.Unsupported, match="gives Windows no file ID"):
        outdir.identity_of("E:/out", windows=True)


def test_an_export_of_many_folders_holds_only_some_open(tmp_path):
    """The engineering review's D-311 (2026-12-15): every folder an export opened was held until the end, so one of
    more folders than the open-file limit (macOS's default 256) failed with EMFILE. At most MAX_OPEN_FOLDERS are held
    below the root; one closed is opened again, from the root, when it is written to again."""
    out = tmp_path / "export"
    out.mkdir()
    with outdir.OutputDir(out, _identity(out)) as held:
        for n in range(300):
            with held.create(["a", f"d{n:03d}", "f.bin"]) as f:
                f.write(b"x")
            assert len(held._open) <= outdir.MAX_OPEN_FOLDERS + 1
        with held.create(["a", "d000", "g.bin"]) as f:                    # its handle was closed: opened again
            f.write(b"y")
        assert held.folders == 301 and held.files == 301
    assert (out / "a" / "d000" / "g.bin").read_bytes() == b"y" and (out / "a" / "d299" / "f.bin").exists()


def test_an_export_through_the_output_folder_keeps_its_free_space_guard(tmp_path, monkeypatch):
    """The engineering review's D-603 (2026-12-15): Windows has no os.fstatvfs, so _free_space asked for the folder of
    out.name; a file OutputDir makes is opened from its descriptor (os.fdopen), named by that number, and abspath of
    it raised TypeError, answered None: the free-space guard was off for every such export on Windows. The path is
    asked of the handle (GetFinalPathNameByHandleW) instead. Here as Windows takes it, the handle's answer stood in."""
    from cdexp import files

    out = tmp_path / "export"
    out.mkdir()
    monkeypatch.delattr(os, "fstatvfs", raising=False)
    monkeypatch.setattr(files, "_path_of_descriptor", lambda fd: str(out / "d" / "f.bin"))
    with outdir.OutputDir(out, _identity(out)) as held:
        with held.create(["d", "f.bin"]) as f:
            assert isinstance(f.name, int)
            free = files._free_space(f)
    assert isinstance(free, int) and free > 0


@pytest.mark.skipif(sys.platform != "win32", reason="Windows' own handle: GetFinalPathNameByHandleW")
def test_the_path_of_a_descriptor_on_windows(tmp_path):
    from cdexp import files

    out = tmp_path / "export"
    out.mkdir()
    with outdir.OutputDir(out, _identity(out)) as held:
        with held.create(["f.bin"]) as f:
            path = files._path_of_descriptor(f.fileno())
            assert path.lower().endswith("\\export\\f.bin") and files._free_space(f) > 0
