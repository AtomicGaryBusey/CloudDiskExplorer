"""`cdexp doctor` (doctor.py): the owner's choice of 2026-12-04, the first step of the platform plan. It looks and
says; each finding names what it costs."""

import json

from cdexp import cli, doctor


def test_a_slow_hashing_build_is_said_and_on_windows_arm64_why(monkeypatch):
    monkeypatch.setattr(doctor, "_windows_arm64", lambda: False)   # the machine's own answer is True on ARM64 (RTX)
    fast = {f["item"]: f for f in doctor.python_findings(speed=2000)}
    assert fast["SHA-256 speed"]["status"] == doctor.OK and fast["SHA-256 speed"]["means"] is None
    slow = {f["item"]: f for f in doctor.python_findings(speed=125)}["SHA-256 speed"]
    assert slow["status"] == doctor.WARNING and "python.org" not in slow["means"]
    monkeypatch.setattr(doctor, "_windows_arm64", lambda: True)
    slow = {f["item"]: f for f in doctor.python_findings(speed=125)}["SHA-256 speed"]
    assert slow["found"] == "125 MB/s" and "use python.org's ARM64 build" in slow["means"]
    assert doctor.hash_speed(1 << 20) > 0


def test_extras_missing_say_what_is_lost_and_windows_arm64_has_none_of_four():
    def importer(module):
        if module in ("lzfse", "yara_x"):
            raise ImportError(module)
    found = {f["item"]: f for f in doctor.library_findings(importer, arm64=False) if f["area"] == "extras"}
    assert found["apple (LZFSE)"]["status"] == doctor.MISSING and "about 200 times slower" in found["apple (LZFSE)"][
        "means"] and 'pip install -e ".[apple]"' in found["apple (LZFSE)"]["means"]
    assert found["yara"]["status"] == doctor.MISSING and found["apple"]["status"] == doctor.OK
    arm = {f["item"]: f for f in doctor.library_findings(importer, arm64=True) if f["area"] == "extras"}
    assert arm["apple (LZFSE)"]["status"] == doctor.NOT_HERE and arm["yara"]["status"] == doctor.MISSING


def test_a_missing_required_library_means_cdexp_cannot_work(monkeypatch):
    real = doctor.importlib.metadata.version

    def version(name):
        if name == "pycdlib":
            raise doctor.importlib.metadata.PackageNotFoundError(name)
        return real(name)
    monkeypatch.setattr(doctor.importlib.metadata, "version", version)
    found = doctor.library_findings(lambda m: None)
    assert any(f["item"] == "pycdlib" and f["status"] == doctor.MISSING for f in found) and doctor.failed(found)
    assert "cannot work as installed" in doctor.as_text(found)
    monkeypatch.setattr(doctor.importlib.metadata, "version", real)
    assert not doctor.failed(doctor.library_findings(lambda m: None))


def test_programs_found_or_missing_with_what_they_are_for(monkeypatch):
    from cdexp import carve
    from cdexp.archive import external

    monkeypatch.setattr(external, "bsdtar", lambda: "/usr/bin/bsdtar")
    monkeypatch.setattr(external, "seven_zip", lambda: None)
    monkeypatch.setattr(external, "unrar", lambda: None)
    monkeypatch.setattr(carve, "photorec", lambda: (_ for _ in ()).throw(carve.CarveError("none")))
    found = {f["item"]: f for f in doctor.program_findings(which=lambda p: None,
                                                           first_line=lambda c: "bsdtar 3.7.7 - libarchive 3.7.7")}
    assert found["bsdtar"]["status"] == doctor.OK and found["bsdtar"]["found"].startswith("bsdtar 3.7.7")
    assert found["bsdtar"]["means"] == "tested with 3.7.2 (Ubuntu 24.04), 3.7.7, 3.8.9 (Windows 11)"
    assert found["7-Zip"]["status"] == doctor.MISSING and "fallback" in found["7-Zip"]["means"]
    assert found["unrar"]["means"] == "without it: RAR 7 compression, which the two above refuse"
    assert found["PhotoRec"]["status"] == doctor.MISSING and found["gcloud"]["status"] == doctor.MISSING


def test_little_free_space_and_a_folder_without_access_lists_are_said(tmp_path, monkeypatch):
    from cdexp import private

    monkeypatch.setattr(doctor.shutil, "disk_usage", lambda p: type("U", (), {"free": 5 << 30})())
    monkeypatch.setattr(private, "keeps_access_lists", lambda p: False)
    found = {f["item"]: f for f in doctor.folder_findings(tmp_path / "cache", tmp_path / "config")}
    assert found["free under the cache"]["status"] == doctor.WARNING and found["free under the cache"]["found"] == "5.0 GiB"
    assert found["cache access lists"]["status"] == doctor.WARNING and found["cache access lists"]["means"].startswith(
        "on a volume without access lists (FAT, exFAT): secrets are not saved there")


def test_free_space_is_measured_before_the_cache_folder_is_made(tmp_path, monkeypatch):
    asked = []
    monkeypatch.setattr(doctor.shutil, "disk_usage", lambda p: asked.append(p) or type("U", (), {"free": 50 << 30})())
    cache = tmp_path / "not" / "yet"
    found = {f["item"]: f for f in doctor.folder_findings(cache, tmp_path / "config")}
    assert asked == [tmp_path] and found["free under the cache"]["status"] == doctor.OK
    cache.mkdir(parents=True)
    doctor.folder_findings(cache, tmp_path / "config")
    assert asked[1:] == [cache]


def test_the_command_in_text_and_json(capsys):
    assert cli.main(["doctor", "--format", "json"]) in (0, None)
    out = json.loads(capsys.readouterr().out)
    assert {"python", "libraries", "extras", "programs", "folders"} <= {f["area"] for f in out["findings"]}
    assert out["cannot_work"] is False
    cli.main(["doctor"])
    text = capsys.readouterr().out
    assert "required libraries: all installed" in text and text.rstrip().splitlines()[-1].endswith(
        "not on this platform")


def test_psycopg_without_libpq_says_so_not_pip():
    """RTX (Windows ARM64, 2026-12-04): psycopg is installed there without psycopg-binary, so its import fails for
    want of libpq, and a pip hint cannot help."""
    def importer(module):
        if module == "psycopg":
            raise ImportError("no pq wrapper available.\nAttempts made:\n- couldn't import psycopg 'python' "
                              "implementation: libpq library not found")
    found = {f["item"]: f for f in doctor.library_findings(importer, arm64=True)}["postgres"]
    assert found["found"] == "psycopg (without libpq)" and "pip install" not in found["means"]
    assert "install it and put its folder on the PATH" in found["means"]


def test_photorec_found_but_not_running_is_a_warning_not_missing(monkeypatch):
    from cdexp import carve
    from cdexp.archive import external

    monkeypatch.setattr(external, "bsdtar", lambda: None)
    monkeypatch.setattr(external, "seven_zip", lambda: None)
    monkeypatch.setattr(external, "unrar", lambda: None)
    monkeypatch.setattr(carve, "photorec", lambda: "C:/WinGet/Links/photorec_win.exe")
    monkeypatch.setattr(carve, "version", lambda p: (_ for _ in ()).throw(carve.CarveError("said no version")))
    found = [f for f in doctor.program_findings(which=lambda p: None) if f["item"] == "PhotoRec"]
    assert len(found) == 1 and found[0]["status"] == doctor.WARNING
    assert found[0]["means"] == "found, but it did not run: said no version"


def test_a_batch_file_cli_is_listed_never_run(monkeypatch):
    from cdexp import carve
    from cdexp.archive import external

    for name in ("bsdtar", "seven_zip", "unrar"):
        monkeypatch.setattr(external, name, lambda: None)
    monkeypatch.setattr(carve, "photorec", lambda: (_ for _ in ()).throw(carve.CarveError("none")))
    ran = []
    found = {f["item"]: f for f in doctor.program_findings(
        which=lambda p: f"C:/CLI/{p}.CMD" if p in ("az", "aws") else None,
        first_line=lambda c: ran.append(c) or "x")}
    assert ran == [] and found["az"]["status"] == doctor.WARNING and "cmd.exe" in found["az"]["means"]
    assert found["aws"]["found"] == "C:/CLI/aws.CMD"                     # listed, not run


def test_zstd_on_python_314_is_the_standard_librarys_whether_or_not_the_package_is_there():
    """The Linux ARM64 session (Python 3.14.6, 2026-12-04): cdexp decodes with compression.zstd there, so the zstd
    extra is never missing, and the line names the decoder in use."""
    def absent(module):
        if module == "zstandard":
            raise ImportError(module)
    new = {f["item"]: f for f in doctor.library_findings(absent, arm64=False, stdlib_zstd=True)}["zstd"]
    assert new["status"] == doctor.OK and new["found"] == "compression.zstd (standard library, Python 3.14 or later)"
    both = {f["item"]: f for f in doctor.library_findings(lambda m: None, arm64=False, stdlib_zstd=True)}["zstd"]
    assert both["found"].endswith("; zstandard also installed")
    old = {f["item"]: f for f in doctor.library_findings(absent, arm64=False, stdlib_zstd=False)}["zstd"]
    assert old["status"] == doctor.MISSING


def test_a_batch_file_cli_with_its_own_python_beside_it_is_said_to_run_through_that(monkeypatch, tmp_path):
    """The batch file found is read for the entry point beside it (winpath.script_entry): the Azure CLI's
    ..\\python.exe -IBm azure.cli is how its commands run, said, with no warning; nothing is run to list it."""
    from cdexp import carve
    from cdexp.archive import external

    for name in ("bsdtar", "seven_zip", "unrar"):
        monkeypatch.setattr(external, name, lambda: None)
    monkeypatch.setattr(carve, "photorec", lambda: (_ for _ in ()).throw(carve.CarveError("none")))
    (tmp_path / "wbin").mkdir()
    (tmp_path / "wbin" / "az.cmd").write_text('"%~dp0\\..\\python.exe" -IBm azure.cli %*\n', encoding="utf-8")
    (tmp_path / "python.exe").write_bytes(b"")
    ran = []
    found = {f["item"]: f for f in doctor.program_findings(
        which=lambda p: str(tmp_path / "wbin" / "az.cmd") if p == "az" else None,
        first_line=lambda c: ran.append(c) or "x")}
    assert ran == [] and found["az"]["status"] == doctor.OK
    assert found["az"]["found"].endswith("run as " + str(tmp_path / "python.exe") + " -IBm azure.cli")


def test_draid_maps_are_said_found_where_missing_when_not_and_bad_ones_warned(tmp_path, monkeypatch):
    """docs/design/zfs-draid.md: doctor says where OpenZFS's dRAID maps were found (cdexp ships none), checking the
    maps up to 31 children; with none, what is lost and how to name a copy; a table that does not check out, a
    warning naming its child counts."""
    import struct

    from cdexp.zfs import draid

    def table(wrong=None):
        out = b""
        for children in range(2, 40):
            nperms, seed = draid.rows_for(children), 1000 + children
            check = draid.checksum(draid.generate(children, nperms, seed)) + (children == wrong)
            out += struct.pack("<5Q", children, nperms, seed, check, 0)
        return out

    monkeypatch.setattr(draid, "_loaded", {})
    monkeypatch.delenv(draid.ENV, raising=False)
    monkeypatch.setattr(draid, "candidates", lambda: [])
    (none,) = doctor.draid_findings()
    assert none["status"] == doctor.MISSING and draid.ENV in none["means"] and "dRAID" in none["means"]
    lib = tmp_path / "libzpool.so"
    lib.write_bytes(table())
    monkeypatch.setattr(draid, "_loaded", {})
    monkeypatch.setattr(draid, "candidates", lambda: [str(lib)])
    (ok,) = doctor.draid_findings()
    assert ok["status"] == doctor.OK and ok["found"] == f"38 maps in {lib}"
    lib.write_bytes(table(wrong=9))
    monkeypatch.setattr(draid, "_loaded", {})
    (warned,) = doctor.draid_findings()
    assert warned["status"] == doctor.WARNING and "maps for 9 children" in warned["means"]


def test_doctors_run_includes_the_draid_line(tmp_path, monkeypatch):
    for name in ("python_findings", "library_findings", "program_findings", "folder_findings"):
        monkeypatch.setattr(doctor, name, lambda *a, **k: [])
    monkeypatch.setattr(doctor, "draid_findings", lambda: [doctor._finding("programs", "OpenZFS (dRAID maps)",
                                                                           doctor.MISSING, None)])
    assert [f["item"] for f in doctor.run(tmp_path, tmp_path)] == ["OpenZFS (dRAID maps)"]


def test_doctor_exits_1_when_a_required_library_is_missing(monkeypatch, capsys):
    """The engineering review's D-701: cmd_doctor returned 1 when doctor.failed(findings), and main set the status to
    0 whatever it returned, so `cdexp doctor` exited 0 with a required library missing. main now exits with it."""
    import pytest

    from cdexp import cli, doctor

    monkeypatch.setattr(doctor, "failed", lambda findings: True)
    with pytest.raises(SystemExit) as stopped:
        cli.main(["doctor"])
    assert stopped.value.code == 1
    monkeypatch.setattr(doctor, "failed", lambda findings: False)
    assert cli.main(["doctor"]) is None                      # all there: no exit, as before
    capsys.readouterr()


def test_a_required_library_that_does_not_load_is_missing(monkeypatch):
    """Found with the Linux package (2026-12-21): on Ubuntu 20.04 cryptography's compiled part asked for a newer libc,
    so no command ran, and doctor, which only looked whether it was installed, said it was fine."""
    from cdexp import doctor

    monkeypatch.setattr(doctor, "_core_requirements", lambda: dict.fromkeys(["cryptography", "requests"]))

    def importer(name):
        if name == "cryptography.hazmat.bindings._rust":
            raise ImportError("version `GLIBC_2.33' not found")
        return __import__(name)
    by_name = {f["item"]: f for f in doctor.library_findings(importer=importer)}
    broken = by_name["cryptography"]
    assert broken["status"] == doctor.MISSING and "does not load" in str(broken) and "GLIBC_2.33" in str(broken)
    assert by_name["requests"]["status"] == doctor.OK
    assert {f["item"]: f for f in doctor.library_findings()}["cryptography"]["status"] == doctor.OK
