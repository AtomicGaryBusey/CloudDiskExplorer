"""A library older than cdexp was compared with: what rests on it refuses, and `cdexp doctor` says so."""

import importlib.metadata
import re
from pathlib import Path

import pytest
from test_volume_layers import env, members  # noqa: F401 (env is a fixture)

from cdexp import cli, doctor, needs
from cdexp.disk import volumes

ROOT = Path(__file__).parent.parent
REAL = importlib.metadata.version


@pytest.fixture
def older(monkeypatch):
    """Metadata that says the two libraries are older ones; nothing installed is changed."""
    def fake(**versions):
        known = {f"dissect-{name}": version for name, version in versions.items()}
        monkeypatch.setattr(importlib.metadata, "version",
                            lambda name: known.get(name.lower().replace(".", "-")) or REAL(name))
    return fake


def test_the_packaging_files_and_the_locks_agree_with_what_is_refused():
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    for name, needed in needs.NEEDED.items():
        assert re.findall(rf'^    "{re.escape(name)}([^"]*)"', project, re.M) == [f">={needed}"]
        for lock in ("requirements.lock", "requirements-test.lock"):
            [locked] = re.findall(rf"^{name.replace('.', '-')}==(\S+)", (ROOT / lock).read_text(encoding="utf-8"), re.M)
            assert needs.release(locked) >= needs.release(needed)


@pytest.mark.parametrize("found, old", [("3.17", True), ("3.9.4", True), ("3", True), ("2.99", True), ("3.18", False),
                                        ("3.18.0", False), ("3.18.dev4", False), ("3.100", False), ("4", False)])
def test_versions_are_compared_as_numbers(older, found, old):
    older(volume=found)
    said = needs.too_old("dissect.volume")
    assert bool(said) == old
    if old:
        assert f"dissect.volume {found} is installed" in said and "needs 3.18 or later" in said


def test_a_version_not_known_refuses_nothing(monkeypatch):
    def none(name):
        raise importlib.metadata.PackageNotFoundError(name)
    monkeypatch.setattr(importlib.metadata, "version", none)
    assert needs.too_old("dissect.volume") is None


def test_md_and_lvm_refuse_an_older_dissect_volume(env, older):  # noqa: F811
    array = "md:" + "+".join(members(env, "md-small-raid1-inside"))
    group = "vg:" + "+".join(members(env, "lvm-small-raid5")) + "#vg0/r5"
    raid = cli.open_any(members(env, "lvm-small-raid5")[0])
    cli.open_any(array).close()
    older(volume="3.17")
    for source in (array, group):
        with pytest.raises(SystemExit, match=r"not read: dissect.volume 3\.17 is installed, and cdexp needs 3\.18"):
            cli.open_any(source)
    listed = volumes(cli.open_any(members(env, "md-small-raid1-inside")[0]), detect=False)
    assert [v.label for v in listed] == ["0"] and "dissect.volume 3.17 is installed" in listed[0].description
    assert any("dissect.volume 3.17 is installed" in v.description for v in volumes(raid, detect=False))


def test_luks_refuses_an_older_dissect_fve(env, older, capsys):  # noqa: F811
    [path] = members(env, "luks2-small")
    older(fve="4.5")
    with pytest.raises(SystemExit, match=r"not read: dissect.fve 4\.5 is installed, and cdexp needs 4\.6 or later"):
        cli.main(["unlock", path, "-v", "0", "--passphrase", "correct horse 1"])
    older()
    cli.main(["unlock", path, "-v", "0", "--passphrase", "correct horse 1"])


def test_doctor_lists_an_older_library_as_a_problem(older):
    older(volume="3.17", fve="4.5")
    found = {f["item"].lower().replace("-", "."): f for f in doctor.library_findings() if f["area"] == "libraries"}
    for name, version, needed in (("dissect.volume", "3.17", "3.18"), ("dissect.fve", "4.5", "4.6")):
        assert found[name]["status"] == doctor.MISSING and found[name]["found"] == version
        assert f"cdexp needs {needed} or later" in found[name]["means"]
    assert doctor.failed(list(found.values()))
    older()
    assert not doctor.failed(doctor.library_findings())
