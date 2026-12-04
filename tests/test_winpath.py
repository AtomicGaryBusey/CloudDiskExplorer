"""winpath.program: a program on the PATH, never one in the current folder on Windows."""

from cdexp import winpath


def test_a_program_is_never_taken_from_the_current_folder_on_windows(tmp_path, monkeypatch):
    """The commit security review of doctor (2026-12-04): shutil.which, as CreateProcess, looks in the current folder
    first on Windows, so a git.exe or 7z.exe in the folder cdexp started from (an export of evidence) would run.
    winpath.program takes a program only from an absolute PATH entry; the Windows rules are run here by `windows`."""
    import os
    import stat

    here, real = tmp_path / "evidence-export", tmp_path / "tools"
    here.mkdir()
    real.mkdir()
    for folder in (here, real):
        exe = folder / "prog.exe"
        exe.write_bytes(b"")
        exe.chmod(exe.stat().st_mode | stat.S_IXUSR)

    def find(*entries):
        return winpath.program("prog.exe", environ={"PATH": os.pathsep.join(map(str, entries)),
                                                    "PATHEXT": ".EXE"}, windows=True)
    monkeypatch.chdir(here)         # started from the folder holding the planted copy
    assert find("", ".", real) == os.path.abspath(real / "prog.exe")      # the planted copy passed over
    bare = winpath.program("prog", environ={"PATH": f"{real}", "PATHEXT": ".COM;.EXE"}, windows=True)
    assert bare.lower() == os.path.abspath(real / "prog.exe").lower()   # a bare name, by PATHEXT (its case)
    assert find("", ".") is None and find() is None                      # only the current folder: nothing
    assert find(here) == os.path.abspath(here / "prog.exe")               # the current folder named on the PATH
    found = winpath.program("prog.exe", environ={"PATH": str(real)}, windows=False)
    assert found == os.path.abspath(real / "prog.exe")
