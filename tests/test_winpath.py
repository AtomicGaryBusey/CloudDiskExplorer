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
    # POSIX rules (shutil.which), checked from a folder with no planted copy: on a Windows host shutil.which looks in the
    # current folder first unless NoDefaultCurrentDirectoryInExePath is set, which the Claude app sets for what it
    # starts and a scheduled task does not (Windows x64's tier 1 of 1872f0db: the planted copy was found). The product
    # on Windows never takes this branch.
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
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
    with pytest.raises(azure.AzureError, match="az.cmd, a batch file, and its own Python"):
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


def test_a_folder_list_leaves_out_windows_hidden_system_folders_and_junctions():
    """winpath.offered: $Recycle.Bin and System Volume Information (hidden and system) and junctions are not
    offered as case folders; a folder that is only hidden, or only system, is; so is one that cannot be asked."""
    from types import SimpleNamespace

    from cdexp import winpath

    def entry(attributes=None, junction=False, fails=False):
        def stat(follow_symlinks=True):
            if fails:
                raise PermissionError(13, "denied")
            return SimpleNamespace() if attributes is None else SimpleNamespace(st_file_attributes=attributes)
        return SimpleNamespace(stat=stat, is_junction=lambda: junction)

    assert winpath.offered(entry())                              # no such attributes (macOS, Linux)
    assert winpath.offered(entry(0x10))                          # a plain folder
    assert winpath.offered(entry(0x10 | 0x2)) and winpath.offered(entry(0x10 | 0x4))
    assert not winpath.offered(entry(0x10 | 0x2 | 0x4))          # hidden and system
    assert not winpath.offered(entry(0x10 | 0x400, junction=True))
    assert winpath.offered(entry(fails=True))


def test_az_and_gcloud_run_through_their_own_python_never_their_batch_files(tmp_path):
    """Windows first-class (2026-12-04): az and gcloud are batch files there, which cdexp never runs with arguments.
    cli_command runs each CLI's own entry point instead, found beside its batch file, as that file runs it: the
    Azure CLI's ..\\python.exe -IBm azure.cli, the Cloud SDK's bundled Python with lib\\gcloud.py. A batch file that
    does not run that entry point, or a layout without the Python, gives None (the command is refused)."""
    import os

    from cdexp import winpath

    azure = tmp_path / "CLI2"
    (azure / "wbin").mkdir(parents=True)
    (azure / "wbin" / "az.cmd").write_text('@IF EXIST "%~dp0\\..\\python.exe" ("%~dp0\\..\\python.exe" -IBm azure.cli %*)\n', encoding="utf-8")
    sdk = tmp_path / "google-cloud-sdk"
    for part in ("bin", "lib", "platform/bundledpython"):
        (sdk / part).mkdir(parents=True)
    (sdk / "bin" / "gcloud.cmd").write_text('"%CLOUDSDK_PYTHON%" "%~dp0\\..\\lib\\gcloud.py" %*\n', encoding="utf-8")
    (sdk / "lib" / "gcloud.py").write_text("", encoding="utf-8")
    env = {"PATH": os.pathsep.join([str(azure / "wbin"), str(sdk / "bin")]), "PATHEXT": ".EXE;.CMD"}
    assert winpath.cli_command("az", env, windows=True) is None                    # no python.exe yet
    (azure / "python.exe").write_bytes(b"")
    assert winpath.cli_command("az", env, windows=True) == [str(azure / "python.exe"), "-IBm", "azure.cli"]
    assert winpath.cli_command("gcloud", env, windows=True) is None                # no bundled Python
    (sdk / "platform" / "bundledpython" / "python.exe").write_bytes(b"")
    assert winpath.cli_command("gcloud", env, windows=True) == [
        str(sdk / "platform" / "bundledpython" / "python.exe"), "-S", str(sdk / "lib" / "gcloud.py")]
    (azure / "wbin" / "az.cmd").write_text("@echo something else %*\n", encoding="utf-8")            # not the Azure CLI's own
    assert winpath.cli_command("az", env, windows=True) is None
    (azure / "wbin" / "az.exe").write_bytes(b"")                                    # a program itself: run as it is
    assert [p.lower() for p in winpath.cli_command("az", env, windows=True)] == [str(azure / "wbin" / "az.exe").lower()]


def test_gcloud_without_a_bundled_python_runs_on_the_python_gcloud_cmd_would_choose(tmp_path, monkeypatch):
    """The RTX ARM64 session, 2026-12-11: the ARM64 Cloud SDK (594.0.1) bundles no Python, and gcloud.cmd then takes
    CLOUDSDK_PYTHON, else the first python on the PATH, the Store's WindowsApps stub passed over; with -S unless
    CLOUDSDK_PYTHON_SITEPACKAGES is set. A CLOUDSDK_PYTHON that is no absolute path to a program is refused."""
    import os

    from cdexp import winpath

    sdk = tmp_path / "google-cloud-sdk"
    for part in ("bin", "lib"):
        (sdk / part).mkdir(parents=True)
    (sdk / "bin" / "gcloud.cmd").write_text('"%CLOUDSDK_PYTHON%" "%~dp0\\..\\lib\\gcloud.py" %*\n', encoding="utf-8")
    (sdk / "lib" / "gcloud.py").write_text("", encoding="utf-8")
    store, user = tmp_path / "WindowsApps", tmp_path / "Python312-arm64"
    for folder in (store, user):
        folder.mkdir()
        (folder / "python.exe").write_bytes(b"")
    entry = str(sdk / "lib" / "gcloud.py")
    env = {"PATH": os.pathsep.join([str(sdk / "bin"), str(store), str(user)]), "PATHEXT": ".EXE;.CMD"}
    found = winpath.cli_command("gcloud", env, windows=True)
    assert [found[0].lower(), *found[1:]] == [str(user / "python.exe").lower(), "-S", entry]
    found = winpath.cli_command("gcloud", {**env, "CLOUDSDK_PYTHON_SITEPACKAGES": "1"}, windows=True)
    assert found[1:] == [entry]
    chosen = tmp_path / "chosen" / "python.exe"
    chosen.parent.mkdir()
    chosen.write_bytes(b"")
    assert winpath.cli_command("gcloud", {**env, "CLOUDSDK_PYTHON": f'"{chosen}"'}, windows=True) == [
        str(chosen), "-S", entry]
    monkeypatch.chdir(chosen.parent)                             # a python.exe in the current folder: not taken
    assert winpath.cli_command("gcloud", {**env, "CLOUDSDK_PYTHON": "python.exe"}, windows=True) is None
    assert winpath.cli_command("gcloud", {**env, "PATH": os.pathsep.join([str(sdk / "bin"), str(store)])},
                               windows=True) is None             # only the Store's stub: refused
