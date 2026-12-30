"""The Windows package (tools/package.py windows, tools/msi.py; docs/strategy/packaged-builds.md): one user's folder and
PATH and nothing else, the same bytes from the same folder, no trace of the computer it was built on, and signing that
is off. The whole build, with the black-box tests run against its result, is the tool's own check, and installing it is
tools/package_install_check_windows.py's: no test installs anything."""

import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import types
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
windows_only = pytest.mark.skipif(sys.platform != "win32", reason="uses Windows' own installer library and tools")


def _tool(name):
    spec = importlib.util.spec_from_file_location(f"{name}_tool", ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module         # dataclasses look their module up
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def package():
    return _tool("package")


@pytest.fixture(scope="module")
def msi():
    return _tool("msi")


@pytest.fixture
def short_path():
    """A folder of its own, removed after the test, for one that has Python look under PYTHONPYCACHEPREFIX: a file's whole
    path is repeated there below the prefix, and from the suite's own folder both came to more than the 260 characters
    that Windows takes."""
    with tempfile.TemporaryDirectory(prefix="cdexp-") as folder:
        yield Path(folder).resolve()


def _pe(machine=0xAA64, signature=0, magic=0x20B) -> bytes:
    head = bytearray(b"MZ" + bytes(62))
    struct.pack_into("<I", head, 60, 64)
    optional = bytearray(240)
    struct.pack_into("<H", optional, 0, magic)
    struct.pack_into("<II", optional, 144 if magic == 0x20B else 128, signature and 4096, signature)
    return bytes(head) + b"PE\0\0" + struct.pack("<HHIIIHH", machine, 0, 0, 0, 0, 240, 0) + bytes(optional)


def test_the_libraries_are_windows_builds_for_the_packages_processor(package):
    assert package.built_for("windows-arm64") == ["--python-platform", "aarch64-pc-windows-msvc"]
    assert package.built_for("windows-x64") == ["--python-platform", "x86_64-pc-windows-msvc"]


def _interpreter(tmp_path, **more) -> Path:
    import io
    import tarfile

    files = {"python.exe": b"x", "pythonw.exe": b"x", "python3.dll": b"x", "python313.dll": b"x", "LICENSE.txt": b"x",
             "vcruntime140.dll": _pe(), "Lib/os.py": b"\n", "Lib/encodings/__init__.py": b"\n", "Lib/tkinter/__init__.py": b"\n",
             "Lib/venv/scripts/nt/venvlauncher.exe": _pe(), "Lib/ensurepip/__init__.py": b"\n", "DLLs/_ssl.pyd": b"x",
             "DLLs/_tkinter.pyd": b"x", "DLLs/tcl86t.dll": b"x", "DLLs/zlib1.dll": b"x", "Lib/site-packages/pip/__init__.py": b"\n",
             "include/Python.h": b"\n"} | more
    with tarfile.open(tmp_path / "python.tar.gz", "w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo("python/" + name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return tmp_path / "python.tar.gz"


@pytest.mark.parametrize(("target", "machine", "stays"), [("windows-arm64", 0xAA64, False), ("windows-x64", 0x8664, True)])
def test_the_windows_folder_is_assembled_from_locked_wheels_and_loads_only_itself(package, tmp_path, monkeypatch, target, machine, stays):
    """The whole assembly, for both processors, the interpreter a stand-in and the programs it runs recorded."""
    made = _interpreter(tmp_path, **{"vcruntime140.dll": _pe(machine), "Lib/venv/scripts/nt/venvlauncher.exe": _pe(machine),
                                     "vcruntime140_1.dll": _pe(0x8664)})        # x64 in both; ARM64's uses none
    monkeypatch.setattr(package, "interpreter", lambda target: made)
    calls, launchers = [], []

    def run(*args, **kwargs):
        calls.append([str(a) for a in args])
        if calls[-1][-1].endswith("cdexp.whl"):
            site = Path(calls[-1][calls[-1].index("--target") + 1])
            (site / "bin").mkdir(parents=True)
            for name in ("cdexp.exe", "CloudDiskExplorer.exe", "idna.exe"):
                (site / "bin" / name).write_bytes(b"MZ")
            (site / "cdexp").mkdir()
            (site / "cdexp" / "cli.py").write_text("\n", encoding="utf-8")
        if "compileall" in calls[-1]:
            library = tmp_path / "home" / "python" / "Lib"
            for source in [*library.glob("*.py"), library / "site-packages" / "cdexp" / "cli.py"]:
                (source.parent / "__pycache__").mkdir(exist_ok=True)
                (source.parent / "__pycache__" / f"{source.stem}.cpython-313.pyc").write_bytes(b"compiled")
        return "uv 0.13.13 (f213d1e48 2026-12-04)" if calls[-1] == ["uv", "--version"] else ""

    monkeypatch.setattr(package, "run", run)
    monkeypatch.setattr(package, "set_launcher", lambda exe, python, main: launchers.append((exe.name, python, main)))
    home = tmp_path / "home"
    package.assemble_windows(home, target, tmp_path / "cdexp.whl")
    locked = next(a for a in calls if "-r" in a)
    assert locked[locked.index("--python-platform") + 1] == package.built_for(target)[1]
    assert "--require-hashes" in locked and locked[locked.index("--only-binary") + 1] == ":all:"
    assert "--offline" in next(a for a in calls if a[-1].endswith("cdexp.whl"))
    assert next(a for a in calls if "compileall" in a)[1:3] == ["-I", "-B"]         # no ._pth file is there yet
    assert [(n, p) for n, p, _ in launchers] == [("cdexp.exe", r"..\python\python.exe"), ("CloudDiskExplorer.exe", r"..\python\python.exe")]
    assert "import main\n" in launchers[0][2] and "import launcher\n" in launchers[1][2]
    left = {p.relative_to(home).as_posix() for p in home.rglob("*") if p.is_file()}
    assert left == {"LICENSE", "licenses/uv-0.13.13-LICENSE-APACHE", "licenses/uv-0.13.13-LICENSE-MIT", "licenses/yara-x-1.24.0-LICENSE",
                    "bin/cdexp.exe", "bin/CloudDiskExplorer.exe", "python/python.exe", "python/python3.dll", "python/LICENSE.txt",
                    "python/python313.dll", "python/python313._pth", "python/python313.zip", "python/vcruntime140.dll", "python/DLLs/_ssl.pyd",
                    "python/Lib/site-packages/cdexp/cli.py", "python/Lib/site-packages/cdexp/__pycache__/cli.cpython-313.pyc",
                    } | ({"python/vcruntime140_1.dll"} if stays else set())
    with zipfile.ZipFile(home / "python" / "python313.zip") as z:
        assert {i.filename: (z.read(i), i.date_time[0], i.compress_type) for i in z.infolist()} == {
            "os.pyc": (b"compiled", 1980, 0), "encodings/__init__.py": (b"\n", 1980, 0)}
    assert (home / "python" / "python313._pth").read_bytes() == b"python313.zip\nDLLs\nLib\\site-packages\n"


def test_a_program_for_another_processor_stops_the_build(package, tmp_path, monkeypatch):
    made = _interpreter(tmp_path, **{"python313.dll": _pe(0x8664)})
    monkeypatch.setattr(package, "interpreter", lambda target: made)
    monkeypatch.setattr(package, "WINDOWS_LAUNCHERS", {})
    monkeypatch.setattr(package, "run", lambda *a, **k: "")
    with pytest.raises(SystemExit, match="not built for windows-arm64:\\n +python.python313.dll"):
        package.assemble_windows(tmp_path / "home", "windows-arm64", tmp_path / "cdexp.whl")


@windows_only
def test_pythons_own_first_modules_come_from_the_package_alone(package, short_path):
    """Python loads its encodings before it runs anything of the package's: from a folder, the compiled file that
    PYTHONPYCACHEPREFIX leads to is run instead. A zip's modules are taken from the zip."""
    base, python = Path(sys.base_prefix), short_path / "python"
    python.mkdir()
    library = f"python3{sys.version_info[1]}"
    for name in ("python.exe", "python3.dll", f"{library}.dll", "vcruntime140.dll", "vcruntime140_1.dll"):
        if (base / name).exists():
            shutil.copyfile(base / name, python / name)
    if not (python / f"{library}.dll").exists():
        pytest.skip("this Python keeps its library elsewhere")
    shutil.copytree(base / "Lib" / "encodings", python / "Lib" / "encodings", ignore=shutil.ignore_patterns("__pycache__"))
    (python / "Lib" / "site-packages").mkdir()

    def started(*folders):
        (python / f"{library}._pth").write_text("".join(f"{f}\n" for f in (*folders, base / "DLLs", base / "Lib")), encoding="utf-8")
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PYTHON")} | {"PYTHONPYCACHEPREFIX": str(short_path / "other")}
        return subprocess.run([str(python / "python.exe"), "-c", "import encodings; print(encodings.__file__)"], env=env, cwd=short_path,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)

    subprocess.run([sys.executable, "-I", "-c", package.PLANT, str(python / "Lib"), str(short_path / "other")], check=True, timeout=60)
    folder = started("Lib")
    assert (folder.returncode, folder.stderr) == (99, "code from outside the package")          # what this is about
    packed = package.zip_library(python)
    assert [p.name for p in (python / "Lib").iterdir()] == ["site-packages"]
    done = started(packed.name)
    assert done.returncode == 0 and str(packed).lower() in done.stdout.lower(), done.stderr


def test_what_the_installer_noted_of_the_build_is_taken_out(package, tmp_path):
    info = tmp_path / "cdexp-1.dist-info"
    info.mkdir()
    (tmp_path / "cdexp.py").write_text("x", encoding="utf-8")
    (info / "direct_url.json").write_text('{"url": "file:///C:/Users/someone/cdexp.whl"}', encoding="utf-8")
    (info / "uv_cache.json").write_text("{}", encoding="utf-8")
    (info / "RECORD").write_text('cdexp.py,sha256=a,1\nbin/cdexp.exe,sha256=changes,2\ncdexp-1.dist-info/direct_url.json,sha256=b,3\n'
                                 '"no, such.py",,\ncdexp-1.dist-info/RECORD,,\n', encoding="utf-8")
    package.forget_the_build(tmp_path)
    assert sorted(p.name for p in info.iterdir()) == ["RECORD"]
    assert (info / "RECORD").read_bytes() == b"cdexp.py,sha256=a,1\ncdexp-1.dist-info/RECORD,,\n"


def test_the_version_windows_compares(package):
    assert [package.installer_version(v) for v in ("0.1.1.dev0", "0.1.1", "1.2", "12.3.4rc1", "1.2.3.4")] == [
        "0.1.1", "0.1.1", "1.2.0", "12.3.4", "1.2.3"]
    with pytest.raises(SystemExit, match="no version above"):
        package.installer_version("2026.12.1")


def test_programs_are_known_by_what_they_are(package, tmp_path):
    for name, data in {"a.pyd": _pe(), "b.exe": _pe(0x8664, 4096), "c.dll": _pe(0x14C, 0, 0x10B), "d.dll": _pe(0x14C, 8, 0x10B),
                       "text.exe": b"MZ is how this text starts, and it is longer than sixty-four bytes in all.",
                       "short": b"MZ", "empty.dll": b""}.items():
        (tmp_path / name).write_bytes(data)
    found = package.pe_files(tmp_path)
    assert [p.name for p in found] == ["a.pyd", "b.exe", "c.dll", "d.dll"]
    assert [package.pe_signed(p) for p in found] == [False, True, False, True]
    assert [package.pe_machine(p) for p in found] == [0xAA64, 0x8664, 0x14C, 0x14C]
    (tmp_path / "cut.dll").write_bytes(_pe()[:70])          # cut short after its first bytes: read, and not signed
    assert package.pe_signed(tmp_path / "cut.dll") is False


@windows_only
def test_this_computers_paths_are_found_however_they_are_written(package, tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(package.Path, "home", classmethod(lambda cls: cls(r"C:\Users\someone")))
    for name, data in {"json": rb'"C:\\Users\\Someone\\x"', "url": b"file:///c:/users/someone/x", "plain.pyc": rb"\0C:\Users\someone\x",
                       "wide.exe": r"C:\Users\someone\x".encode("utf-16-le"), "root": str(ROOT).encode(),
                       "fine": rb"C:\Users\someone-else\x C:\Users\runneradmin\.cargo\x"}.items():
        (home / name).write_bytes(data)
    assert sorted(line.split(":")[0] for line in package.problems(home)) == ["json", "plain.pyc", "root", "url", "wide.exe"]
    monkeypatch.setattr(package.Path, "home", classmethod(lambda cls: cls(r"C:\Users\runneradmin")))       # GitHub's
    assert [line.split(":")[0] for line in package.problems(home)] == ["root"]
    (home / "root").unlink()
    monkeypatch.setattr(package, "LONGEST_INSIDE", 8)
    (home / "a-longer-name").write_bytes(b"")
    assert [line.split(":")[0] for line in package.problems(home)] == ["a-longer-name", "plain.pyc"]


@windows_only
def test_a_link_to_a_folder_is_refused(package, tmp_path):
    """A junction, which any user can make: what it leads to is outside the package."""
    import _winapi

    (tmp_path / "home").mkdir()
    (tmp_path / "elsewhere").mkdir()
    _winapi.CreateJunction(str(tmp_path / "elsewhere"), str(tmp_path / "home" / "led"))
    assert package.problems(tmp_path / "home") == ["led: a link"]


@pytest.fixture(scope="module")
def uv_launcher(tmp_path_factory):
    """One of uv's launchers, as it makes them for an installed command."""
    if not shutil.which("uv"):
        pytest.skip("needs uv")
    folder = tmp_path_factory.mktemp("launcher")
    wheel = folder / "said-1-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as z:
        z.writestr("said.py", "")
        z.writestr("said-1.dist-info/METADATA", "Metadata-Version: 2.1\nName: said\nVersion: 1\n")
        z.writestr("said-1.dist-info/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        z.writestr("said-1.dist-info/entry_points.txt", "[console_scripts]\nsaid = said:main\n")
        z.writestr("said-1.dist-info/RECORD", "")
    subprocess.run(["uv", "pip", "install", "--quiet", "--offline", "--no-config", "--python", sys.executable, "--target",
                    str(folder / "site"), "--no-deps", str(wheel)], check=True)
    return folder / "site" / "bin" / "said.exe"


@windows_only
def test_the_launcher_runs_the_python_named_from_its_folder_and_changes_no_argument(package, uv_launcher, tmp_path):
    """From another folder, its own path holding a space: every argument arrives as given (a batch file would have
    expanded %PATH%, and cut at &), the exit code comes back, and the launcher holds no path of this computer."""
    exe = tmp_path / "a folder" / "said.exe"
    exe.parent.mkdir()
    shutil.copyfile(uv_launcher, exe)
    try:
        python = os.path.relpath(Path(sys.base_prefix) / "python.exe", exe.parent)
    except ValueError:
        pytest.skip("this Python and the temporary folder are on two drives")
    package.set_launcher(exe, python, "import json, sys\nprint(json.dumps(sys.argv[1:]))\nsys.exit(7)\n")
    args = ["%PATH%", "a b", 'say "hi"', "x&y^z|", "C:\\end\\", "", "\u00e9\u4e2d"]
    done = subprocess.run([str(exe), *args], cwd=tmp_path.anchor, capture_output=True, text=True)
    assert (json.loads(done.stdout), done.returncode) == (args, 7), done.stderr
    data = exe.read_bytes()
    assert str(Path(sys.executable)).encode() not in data and str(Path(sys.executable).parent).encode() not in data
    again = tmp_path / "again.exe"
    shutil.copyfile(uv_launcher, again)
    package.set_launcher(again, python, "import json, sys\nprint(json.dumps(sys.argv[1:]))\nsys.exit(7)\n")
    assert again.read_bytes() == data


def _installed(package, uv_launcher, tmp_path, cli) -> Path:
    """A folder laid out as the package's, with this Python, cdexp's own first file, and `cli` in place of cdexp.cli."""
    base, home = Path(sys.base_prefix), tmp_path / "a home"
    python = home / "python"
    (python / "cdexp").mkdir(parents=True)
    (home / "bin").mkdir()
    library = f"python3{sys.version_info[1]}"
    for name in ("python.exe", "python3.dll", f"{library}.dll", "vcruntime140.dll", "vcruntime140_1.dll"):
        if (base / name).exists():
            shutil.copyfile(base / name, python / name)
    if not (python / f"{library}.dll").exists():
        pytest.skip("this Python keeps its library elsewhere")
    (python / f"{library}._pth").write_text(f".\n{base / 'DLLs'}\n{base / 'Lib'}\n", encoding="utf-8")
    shutil.copyfile(ROOT / "cdexp" / "__init__.py", python / "cdexp" / "__init__.py")
    (python / "cdexp" / "cli.py").write_text(cli, encoding="utf-8")
    exe = home / "bin" / "cdexp.exe"
    shutil.copyfile(uv_launcher, exe)
    package.set_launcher(exe, "..\\python\\python.exe", package.WINDOWS_MAIN.format(function="main"))
    return home


def _clean() -> dict:
    return {k: v for k, v in os.environ.items() if not k.upper().startswith(("PYTHON", "OPENSSL_", "SSL_CERT", "CDEXP_"))}


@windows_only
def test_nothing_in_the_environment_makes_the_launcher_run_other_code(package, uv_launcher, short_path):
    """Python takes most PYTHON* variables even with a ._pth file: PYTHONPYCACHEPREFIX made the packaged cdexp run
    compiled files from another folder, and PYTHONOPTIMIZE left out its asserts."""
    import marshal

    home = _installed(package, uv_launcher, short_path, "import json, os, sys\ndef main():\n    print(json.dumps([sys.argv[1:], "
                      "sys.executable, sys.flags.optimize, [n for n in sorted(os.environ) if n.startswith(('PYTHON', 'OPENSSL_', "
                      "'SSL_CERT'))]]))\n    return 7\n")
    python, exe = home / "python", home / "bin" / "cdexp.exe"
    ours = python / "cdexp" / "cli.py"
    planted = short_path / "other" / ours.with_name(f"cli.{sys.implementation.cache_tag}.pyc").relative_to(ours.anchor)
    planted.parent.mkdir(parents=True)
    code = compile("def main():\n    print('other code')\n", "x", "exec")
    planted.write_bytes(importlib.util.MAGIC_NUMBER + (1).to_bytes(4, "little") + bytes(8) + marshal.dumps(code))
    clean = _clean()
    args = ["%PATH%", "a b", 'say "hi"', "C:\\end\\", "", "\u00e9"]
    # what makes OpenSSL load code goes too, unless its user asks for it; where the certificates are stays
    openssl = {"OPENSSL_CONF": "a", "OPENSSL_CONF_INCLUDE": "b", "OPENSSL_MODULES": "c", "OPENSSL_ENGINES": "d", "SSL_CERT_FILE": "e"}
    keep = "CDEXP_KEEP_OPENSSL_CONF"
    for more, stays in (({}, []), ({"PYTHONPYCACHEPREFIX": str(short_path / "other")}, []), ({"PYTHONOPTIMIZE": "2", "PYTHONINSPECT": "1"}, []),
                        ({"__PYVENV_LAUNCHER__": r"C:\other\python.exe"}, []), (openssl, ["SSL_CERT_FILE"]),
                        (openssl | {keep: "0"}, ["SSL_CERT_FILE"]), (openssl | {"PYTHONUTF8": "1"}, ["SSL_CERT_FILE"]),
                        (openssl | {keep: "1"}, sorted(openssl)), (openssl | {keep: "1", "PYTHONUTF8": "1"}, sorted(openssl))):
        done = subprocess.run([str(exe), *args], env=clean | more, cwd=short_path, capture_output=True, text=True, timeout=60)
        assert done.returncode == 7, (more, done.stdout, done.stderr)
        assert json.loads(done.stdout) == [args, str(python / "python.exe"), 0, stays], more
    assert not list(python.rglob("__pycache__"))        # nothing added that a removal would leave behind


@windows_only
def test_a_crash_and_ctrl_c_are_the_same_through_the_launchers_second_start(package, uv_launcher, tmp_path):
    """With a PYTHON* variable set, a first cdexp waits for a second: its exit code is the second's (a crash's is more
    than os._exit takes), and Ctrl+C is the second's to answer."""
    home = _installed(package, uv_launcher, tmp_path, """import ctypes, signal, sys, time
def main():
    if sys.argv[1] == "crash":
        ctypes.windll.kernel32.ExitProcess(ctypes.c_uint(0xC0000005))
    got = []
    signal.signal(signal.SIGINT, lambda *a: got.append(1))
    ctypes.windll.kernel32.GenerateConsoleCtrlEvent(0, 0)       # everyone on this console, which is the test's own
    until = time.monotonic() + 10
    while not got and time.monotonic() < until:
        time.sleep(.05)
    time.sleep(1.5)                                             # longer than subprocess waits after a Ctrl+C
    print("answered" if got else "no Ctrl+C came")
    return 7
""")
    # a process may be told to ignore Ctrl+C, and those it starts are too: undone first, or the test depends on who runs it
    start = ("import ctypes, signal, subprocess, sys; ctypes.windll.kernel32.SetConsoleCtrlHandler(None, 0); "
             "signal.signal(signal.SIGINT, signal.SIG_IGN); print(subprocess.call(sys.argv[1:]))")
    for what, code, said in (("crash", 0xC0000005, ""), ("ctrl-c", 7, "answered\n")):
        done = subprocess.run([sys.executable, "-c", start, str(home / "bin" / "cdexp.exe"), what], env=_clean() | {"PYTHONUTF8": "1"}, cwd=tmp_path,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)
        assert (done.stdout, done.stderr) == (f"{said}{code}\n", ""), what


@windows_only
def test_openssl_takes_a_provider_without_a_path_from_the_package_alone(package, uv_launcher, tmp_path):
    """The folder built into the package's OpenSSL has no drive letter: a provider that the computer's configuration
    names without a path came from the current drive. In a process cdexp starts with its Python, too."""
    home = _installed(package, uv_launcher, tmp_path, "")
    python, other = home / "python", tmp_path / "other"
    for folder in (python / "DLLs", other):
        folder.mkdir()
        shutil.copyfile(python / "python3.dll", folder / "cdexpprobe.dll")      # a library that is no provider: loaded, let go
    conf = tmp_path / "openssl.cnf"
    conf.write_text("openssl_conf = a\n[a]\nproviders = b\n[b]\ndefault = c\ncdexpprobe = c\n[c]\nactivate = 1\n", encoding="ascii")
    watch = """import ctypes, json, os
from ctypes import wintypes as w
class Text(ctypes.Structure):
    _fields_ = [("length", w.USHORT), ("most", w.USHORT), ("text", ctypes.c_wchar_p)]
class Loaded(ctypes.Structure):
    _fields_ = [("flags", w.ULONG), ("path", ctypes.POINTER(Text)), ("name", ctypes.POINTER(Text)), ("base", ctypes.c_void_p), ("size", w.ULONG)]
seen, kind = [], ctypes.WINFUNCTYPE(None, w.ULONG, ctypes.POINTER(Loaded), ctypes.c_void_p)
told = kind(lambda reason, data, more: seen.append(data.contents.path.contents.text) if reason == 1 else None)
ask = ctypes.WinDLL("ntdll").LdrRegisterDllNotification
ask.argtypes = [w.ULONG, kind, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
assert not ask(0, told, None, ctypes.byref(ctypes.c_void_p()))
import cdexp, hashlib
hashlib.sha256(b"").digest()
print(json.dumps([[p for p in seen if "cdexpprobe" in p], sorted(n for n in os.environ if n.startswith("OPENSSL_"))]), flush=True)
os._exit(0)
"""
    for more, where in (({}, python / "DLLs"), ({"OPENSSL_MODULES": str(other)}, other)):
        done = subprocess.run([str(python / "python.exe"), "-I", "-c", watch], env=_clean() | {"OPENSSL_CONF": str(conf)} | more, cwd=tmp_path,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        assert done.returncode == 0, done.stderr
        loaded, left = json.loads(done.stdout)
        assert loaded and {Path(p) for p in loaded} == {where / "cdexpprobe.dll"}, more
        assert left == sorted({"OPENSSL_CONF", *more})


def test_the_folder_a_package_is_made_in_has_a_path_of_one_length(package, monkeypatch, capsys):
    """The length of that path is in the launchers, and so in the package's hash (two Windows machines, 2026-12-30)."""
    found = {}
    for name in ("al", "someone", "a-name-of-20-letters", "caf\u00e9"):
        work = Path(f"C:/Users/{name}/AppData/Local/Temp/cdexp-package-12345678")
        found[name] = package.level_folder(work)
        assert found[name].parent == work and " " in found[name].name
    assert {len(str(folder).encode()) for folder in found.values()} == {package.LEVEL} and not capsys.readouterr().err
    long = Path("C:/Users/" + "n" * 60 + "/Temp/cdexp-package-12345678")
    assert package.level_folder(long) == long / "a folder" and "not be the same" in capsys.readouterr().err

    # and the build uses it (with a length that no temporary folder here is over)
    monkeypatch.setattr(package, "LEVEL", 400)
    class Enough(Exception):
        pass

    def prepared(work, home, *_):
        raise Enough(work, home)

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(package.sysconfig, "get_platform", lambda: "win-amd64")
    monkeypatch.setattr(package, "prepared", prepared)
    with pytest.raises(Enough) as made:
        package.windows(Path("out"), None, True)
    work, home = made.value.args
    assert home.parent == package.level_folder(work) and len(str(home.parent).encode()) == 400


@windows_only
def test_a_program_that_is_not_uvs_launcher_is_refused(package, tmp_path):
    exe = tmp_path / "other.exe"
    shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32" / "where.exe", exe)
    before = exe.read_bytes()
    with pytest.raises(SystemExit, match="not of the form this knows"):
        package.set_launcher(exe, "python.exe", "pass")
    assert exe.read_bytes() == before


def _home(folder: Path) -> Path:
    (folder / "bin").mkdir(parents=True)
    (folder / "bin" / "cdexp.exe").write_bytes(_pe())
    (folder / "python" / "Lib" / "only folders" / "deep").mkdir(parents=True)
    (folder / "python" / "Lib" / "only folders" / "deep" / "A long name.with dots.py").write_bytes(b"x" * 100_000)
    (folder / "python" / "empty").write_bytes(b"")
    shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32" / "where.exe", folder / "python" / "versioned.exe")
    (folder / "LICENSE").write_text("AGPL", encoding="utf-8")
    return folder


def _package(msi, **changes):
    values = {"name": "Cloud Disk Explorer", "version": "1.2.3", "shown": "1.2.3.dev0", "arch": "arm64",
              "upgrade_code": "{4E305456-4764-484F-AFA2-F8C50A1DC7CF}", "on_path": "bin"}
    return msi.Package(**values | changes)


@windows_only
def test_a_package_holds_its_folder_and_is_the_same_each_time(package, msi, tmp_path):
    one = msi.write(_home(tmp_path / "1"), _package(msi), tmp_path / "1.msi", tmp_path / "w1")
    other = _home(tmp_path / "2")
    os.utime(other / "LICENSE", (1_600_000_000, 1_600_000_000))
    two = msi.write(other, _package(msi), tmp_path / "2.msi", tmp_path / "w2")
    assert one.read_bytes() == two.read_bytes()
    properties = msi.unpacked(one, tmp_path / "out", tmp_path / "x")
    assert package.tree_digest(tmp_path / "out") == package.tree_digest(tmp_path / "1")
    assert (properties["ProductName"], properties["ProductVersion"]) == ("Cloud Disk Explorer 1.2.3.dev0", "1.2.3")
    # another content is another product: Windows refuses a changed package that has an installed one's code
    (other / "LICENSE").write_text("AGPL 3", encoding="utf-8")
    three = msi.write(other, _package(msi), tmp_path / "3.msi", tmp_path / "w3")
    with msi.Database(one) as a, msi.Database(three) as b:
        codes = [dict(db.rows("SELECT `Property`, `Value` FROM `Property`"))["ProductCode"] for db in (a, b)]
        assert codes[0] != codes[1] and a.summary()[9] != b.summary()[9]
        assert re.fullmatch(r"\{[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\}", codes[0])


@windows_only
def test_a_package_has_the_products_icon_for_the_list_of_apps(package, msi, tmp_path):
    icon = package.ICON / "product.ico"
    made = msi.write(_home(tmp_path / "home"), _package(msi, icon=icon), tmp_path / "p.msi", tmp_path / "w")
    bare = msi.write(_home(tmp_path / "home2"), _package(msi), tmp_path / "q.msi", tmp_path / "w2")
    with msi.Database(made) as db, msi.Database(bare) as other:
        properties, without = (dict(d.rows("SELECT `Property`, `Value` FROM `Property`")) for d in (db, other))
        assert properties["ARPPRODUCTICON"] == "product.ico" and db.stream("Icon.product.ico") == icon.read_bytes()
        assert "ARPPRODUCTICON" not in without and other.rows("SELECT `Name` FROM `Icon`") == []
        assert properties["ProductCode"] != without["ProductCode"]


@windows_only
def test_a_package_changes_one_users_folder_and_path_and_nothing_else(msi, tmp_path):
    made = msi.write(_home(tmp_path / "home"), _package(msi), tmp_path / "p.msi", tmp_path / "w")
    with msi.Database(made) as db:
        summary, properties = db.summary(), dict(db.rows("SELECT `Property`, `Value` FROM `Property`"))
        assert summary[7] == "Arm64;1033" and summary[14] == 500
        assert int(summary[15]) & 8                                 # no administrator is asked for
        assert "ALLUSERS" not in properties and properties["REINSTALLMODE"] == "amus" and properties["MSIRMSHUTDOWN"] == "2"
        assert db.rows("SELECT `Condition` FROM `LaunchCondition`") == [("NOT ALLUSERS",)]
        folders = {key: (parent, name) for key, parent, name in db.rows("SELECT `Directory`, `Directory_Parent`, `DefaultDir` FROM `Directory`")}
        assert folders["ProgramsFolder"] == ("LocalAppDataFolder", "Programs")
        assert [name for parent, name in folders.values() if parent == "ProgramsFolder"] == ["D0000000|CloudDiskExplorer"]
        # its only action of its own is the message that refuses an older version; no registry rows, services or shortcuts
        assert db.rows("SELECT `Action`, `Type` FROM `CustomAction`") == [("RefuseOlder", "19")]
        assert {name for name, in db.rows("SELECT `Name` FROM `_Tables`")} == set(msi.TABLES)
        (name, value), = db.rows("SELECT `Name`, `Value` FROM `Environment`")
        assert name == "=-PATH" and re.fullmatch(r"\[~\];\[(d\d+)\]", value)
        assert folders[value[5:-1]][1].endswith("|bin")
        # every folder is named for removal, those that hold only folders too
        removed = {key for key, in db.rows("SELECT `DirProperty` FROM `RemoveFile`")}
        assert removed == set(folders) - {"TARGETDIR", "LocalAppDataFolder"}
        code = properties["UpgradeCode"]
        assert sorted(db.rows("SELECT `UpgradeCode`, `VersionMin`, `VersionMax`, `Attributes`, `ActionProperty` FROM `Upgrade`")) == [
            (code, "0.0.0", "1.2.3", "768", "OLDERFOUND"), (code, "1.2.3", "", "2", "NEWERFOUND")]
        order = {a: int(n) for a, n in db.rows("SELECT `Action`, `Sequence` FROM `InstallExecuteSequence`")}
        assert order["InstallInitialize"] < order["RemoveExistingProducts"] < order["ProcessComponents"]     # undone if it fails
        versions = {f.split("|")[1]: v for f, v in db.rows("SELECT `FileName`, `Version` FROM `File`")}
        assert re.fullmatch(r"\d+(\.\d+){3}", versions["versioned.exe"]) and versions["LICENSE"] == ""
        assert len(db.rows("SELECT `File_` FROM `MsiFileHash`")) == len(versions) - 1


@windows_only
def test_what_a_package_cannot_hold_or_read_is_said(msi, tmp_path):
    home = _home(tmp_path / "home")
    with pytest.raises(SystemExit, match="an empty one"):
        msi.write(home, _package(msi, on_path="nowhere"), tmp_path / "p.msi", tmp_path / "w")
    (home / "caf\u00e9.txt").write_bytes(b"")
    with pytest.raises(SystemExit, match="a name this package cannot hold"):
        msi.write(home, _package(msi), tmp_path / "p.msi", tmp_path / "w")
    for data in (b"", b"not a package", bytes.fromhex("d0cf11e0a1b11ae1") + b"\xff" * 600):
        (tmp_path / "bad.msi").write_bytes(data)
        with pytest.raises(msi.InstallerError):
            msi.Database(tmp_path / "bad.msi")
    (tmp_path / "bad.msi").write_bytes(b"x" * 600)
    with pytest.raises(SystemExit, match="not the compound file"):
        msi._fix_times(tmp_path / "bad.msi")


def _account(tmp_path, **named):
    for name in ("signtool.exe", "Azure.CodeSigning.Dlib.dll"):
        (tmp_path / name).write_bytes(b"")
    (tmp_path / "account.json").write_text(json.dumps(
        {"Endpoint": "https://example.invalid", "CodeSigningAccountName": "acc", "CertificateProfileName": "prof"} | named), encoding="utf-8")
    return tmp_path / "signtool.exe", tmp_path / "Azure.CodeSigning.Dlib.dll", tmp_path / "account.json"


def test_signing_is_off_unless_all_of_it_is_given(package, monkeypatch, tmp_path, capsys):
    asked = []
    monkeypatch.setattr(package, "windows", lambda *a: asked.append(a))
    monkeypatch.setattr(package.sys, "argv", ["package.py", "windows", "--out", "o"])
    assert package.main() == 0 and asked == [(Path("o"), None, False, None, None)]
    tool, dlib, account = _account(tmp_path)
    for some in (["--signtool", str(tool)], ["--release", "r"], ["--signtool", str(tool), "--sign-dlib", str(dlib), "--sign-account", str(account)],
                 ["--release", "r", "--sign", "A", "--sign-installer", "B", "--notary-profile", "p"]):
        monkeypatch.setattr(package.sys, "argv", ["package.py", "windows", "--out", "o", *some])
        with pytest.raises(SystemExit):
            package.main()
    assert len(asked) == 1
    monkeypatch.setattr(package.sys, "argv", ["package.py", "windows", "--out", "o", "--release", "r", "--signtool", str(tool),
                                              "--sign-dlib", str(dlib), "--sign-account", str(account)])
    package.main()
    assert isinstance(asked[1][3], package.WindowsSigning) and asked[1][4] == Path("r")


def test_the_windows_signing_step_asks_first_and_timestamps_what_has_no_signature(package, monkeypatch, tmp_path):
    """The step as it would run: SignTool is never run by a test."""
    ran = []
    monkeypatch.setattr(package, "run", lambda *a, **k: ran.append([str(x) for x in a]) or "")
    tool, dlib, account = _account(tmp_path)
    with pytest.raises(SystemExit, match="does not give CodeSigningAccountName"):
        package.WindowsSigning(*_account(tmp_path, CodeSigningAccountName=""))
    with pytest.raises(SystemExit, match="no such file"):
        package.WindowsSigning(tmp_path / "none", dlib, account)
    signing = package.WindowsSigning(*_account(tmp_path))
    signing.source = "commit c"
    monkeypatch.setattr("builtins.input", lambda *a: "1.2.3")
    with pytest.raises(SystemExit, match="there is none here"):     # a test has no terminal, nor has an agent's shell
        signing.confirm("1.2.3")
    assert ran == []
    home = tmp_path / "home"
    home.mkdir()
    (home / "ours.exe").write_bytes(_pe())
    (home / "pythons.dll").write_bytes(_pe(signature=4096))
    (home / "text.py").write_bytes(b"x")
    signing.programs(home)
    sign, verify = ran
    assert sign[:2] == [str(tool.resolve()), "sign"] and sign[-1] == str(home / "ours.exe") and str(home / "pythons.dll") not in sign
    assert sign[sign.index("/tr") + 1] == "http://timestamp.acs.microsoft.com" and sign[sign.index("/td") + 1] == "SHA256"
    assert verify[1:] == ["verify", "/pa", "/all", "/tw", str(home / "ours.exe")]


@windows_only
def test_only_a_signed_release_is_signed(package, tmp_path):
    for wrong in ({"wheel": tmp_path, "allow_dirty": False, "released": tmp_path}, {"wheel": None, "allow_dirty": True, "released": tmp_path},
                  {"wheel": None, "allow_dirty": False}):
        with pytest.raises(SystemExit, match="only a signed release"):
            package.windows(tmp_path, signing=object(), **wrong)


@windows_only
def test_an_unsigned_package_says_so_where_it_is_installed(package, msi, tmp_path, monkeypatch):
    """Its file can be renamed: what Settings > Apps lists is in the package."""
    def prepared(work, home, target, wheel, allow_dirty):
        _home(home)
        return "1.2.3"

    monkeypatch.setattr(package, "prepared", prepared)
    monkeypatch.setattr(package, "check", lambda *a: None)
    monkeypatch.setitem(sys.modules, "msi", msi)
    signing = type("Signing", (), {"release_wheel": lambda self, folder: tmp_path / "w.whl", "confirm": lambda self, version: None,
                                   "programs": lambda self, home: None, "sign": lambda self, *files: None})()
    for options, wanted, ending in (({}, "Cloud Disk Explorer 1.2.3 (unsigned test build)", "-unsigned.msi"),
                                    ({"signing": signing, "released": tmp_path}, "Cloud Disk Explorer 1.2.3", ".msi")):
        made = package.windows(tmp_path / "out", None, False, **options)
        with msi.Database(made) as db:
            assert dict(db.rows("SELECT `Property`, `Value` FROM `Property`"))["ProductName"] == wanted
        assert made.name.endswith(ending) and ("unsigned" in made.name) == ("unsigned" in wanted)


class Reached(Exception):
    """Windows Installer would have been started."""


@pytest.fixture
def install_check(msi, tmp_path, monkeypatch):
    """The install check, and a whole package for it, with no way to a real install: what would start Windows Installer
    raises instead, and the check sees a computer without the package."""
    tool = _tool("package_install_check_windows")

    def reached(*args, **kwargs):
        raise Reached

    monkeypatch.setattr(tool, "msiexec", reached)
    monkeypatch.setattr(tool, "installed", list)
    monkeypatch.setattr(tool, "state", dict)
    monkeypatch.setattr(tool, "environment", dict)
    monkeypatch.setattr(tool, "HOME", tmp_path / "not installed")
    monkeypatch.setattr(tool.tempfile, "tempdir", str(tmp_path))
    return tool, msi.write(_home(tmp_path / "home"), _package(msi), tmp_path / "p.msi", tmp_path / "w")


@windows_only
def test_the_install_check_installs_only_for_the_programs_name_typed(install_check, monkeypatch, capsys):
    tool, package_file = install_check

    def main(*options):
        monkeypatch.setattr(tool.sys, "argv", ["check", str(package_file), *options])
        return tool.main()

    assert main() == 0
    said = capsys.readouterr().out
    assert "Nothing was changed" in said and "PATH" in said
    for wrong in ("yes", "", "cloud disk explorer", "Cloud Disk Explorer "):
        assert main("--install", wrong) == 2, wrong
        assert "Nothing was changed" in capsys.readouterr().out
    with pytest.raises(Reached):                # so the refusals above are what kept it from being reached
        main("--install", "Cloud Disk Explorer")


@windows_only
def test_windows_installer_is_not_started_without_the_name_even_past_the_first_guard(monkeypatch, tmp_path):
    tool = _tool("package_install_check_windows")
    started = []
    # the module's own name for it, so that nothing this test does can start a program
    monkeypatch.setattr(tool, "subprocess", type("NoPrograms", (), {"run": staticmethod(lambda *a, **k: started.append(a))}))
    for agreed in (None, "", "yes", True):
        with pytest.raises(SystemExit, match="no one agreed"):
            tool.msiexec(agreed, tmp_path / "log", "/i", tmp_path / "p.msi")
    assert started == []


def test_what_the_install_check_calls_a_change_of_the_users_variables(monkeypatch):
    """Windows Installer takes away the `;` that ends a PATH when it takes a folder out: the first real run of the check, on Windows
    11 on 2026-12-29, failed for that alone."""
    if sys.platform != "win32":                 # what it compares needs no Windows, its imports do
        monkeypatch.setitem(sys.modules, "winreg", types.ModuleType("winreg"))
        monkeypatch.setenv("LOCALAPPDATA", "x")
        monkeypatch.setenv("SystemRoot", "x")
    tool = _tool("package_install_check_windows")
    before = {"Path": ("a;b;", 2), "TEMP": ("t;", 2)}
    assert tool.changed(before, before) == tool.changed(before, {**before, "Path": ("a;b", 2)}) == []
    for after, said in (({**before, "Path": ("a", 2)}, ["Path"]), ({**before, "Path": ("a;b", 1)}, ["Path"]),
                        ({**before, "Path": ("b;a", 2)}, ["Path"]), ({**before, "TEMP": ("t", 2)}, ["TEMP"]),
                        ({"TEMP": ("t;", 2)}, ["Path"]), ({**before, "NEW": ("", 1)}, ["NEW"])):
        assert tool.changed(before, after) == said


def test_the_documents_give_the_folder_the_windows_package_installs():
    for name in ("docs/strategy/packaged-builds.md", "docs/detecting-cdexp.md"):
        assert r"`%LOCALAPPDATA%\Programs\CloudDiskExplorer`" in (ROOT / name).read_text(encoding="utf-8"), name
