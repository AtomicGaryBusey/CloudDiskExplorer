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


def test_a_batch_file_is_found_only_when_asked(tmp_path):
    """The commit security review of 50226834: run with arguments, a .cmd or .bat has cmd.exe read them as commands (a
    `&` in one starts another); az and gcloud are az.cmd and gcloud.cmd on Windows. So no caller is given one."""
    (tmp_path / "az.cmd").write_text("@echo off\n", encoding="utf-8")
    environ = {"PATH": str(tmp_path), "PATHEXT": ".COM;.EXE;.BAT;.CMD"}
    assert winpath.program("az", environ=environ, windows=True) is None
    assert winpath.program("az.cmd", environ=environ, windows=True) is None             # named outright too
    assert winpath.program("az", environ=environ, windows=True, scripts=True).lower().endswith("az.cmd")


def test_az_and_gcloud_refuse_a_batch_file_and_say_why(monkeypatch):
    import pytest

    from cdexp import azure, gcp

    monkeypatch.setattr(winpath, "program", lambda name, scripts=False: f"C:/CLI/{name}.cmd" if scripts else None)
    with pytest.raises(azure.AzureError, match="az.cmd, a batch file: cdexp does not run a batch file"):
        azure.az("account", "show")
    with pytest.raises(gcp.GcpError, match="gcloud.cmd, a batch file"):
        gcp.gcloud("projects", "list")


def test_a_program_is_matched_whatever_the_case_of_its_name(tmp_path, monkeypatch):
    """The Linux ARM64 run of stable-20261204: PATHEXT's endings are upper case and the file was prog.exe, so on a
    file system that tells case apart nothing was found. Windows matches names whatever their case; so does this,
    by the folder's own listing, on any file system (the lookup's exact-name try is made to miss here)."""
    import os

    (tmp_path / "Prog.exe").write_bytes(b"")
    real = os.path.isfile
    monkeypatch.setattr(os.path, "isfile", lambda p: real(p) and os.path.basename(p) in os.listdir(os.path.dirname(p)))
    found = winpath.program("PROG", environ={"PATH": str(tmp_path), "PATHEXT": ".COM;.EXE"}, windows=True)
    assert found == os.path.abspath(tmp_path / "Prog.exe")
    assert winpath.program("other", environ={"PATH": str(tmp_path), "PATHEXT": ".EXE"}, windows=True) is None


def test_roots_are_the_drives_that_are_there_on_windows_and_the_one_root_elsewhere():
    """winpath.roots: what a folder list offers above a drive's top (the GUI's case-folder list)."""
    import os

    from cdexp import winpath

    there = {"C:\\", "R:\\"}
    assert winpath.roots(windows=True, isdir=lambda path: path in there) == ["C:\\", "R:\\"]
    assert winpath.roots(windows=True, isdir=lambda path: False) == []
    assert winpath.roots(windows=False) == ["/"]
    assert winpath.roots() and all(os.path.isdir(top) for top in winpath.roots())     # this machine's own
