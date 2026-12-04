"""Compatibility with installs from before the rename (azvhd -> Cloud Disk Explorer / cdexp)."""

import json
import os
from pathlib import Path

import pytest

from cdexp import azure, cli
from test_azure import FakeAz
import portable


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    monkeypatch.setattr(cli, "CONFIG", tmp_path / ".config" / cli.APP_DIR)
    monkeypatch.setattr(cli, "CACHE", tmp_path / ".cache" / cli.APP_DIR)
    return tmp_path


def test_legacy_folders_move_and_sas_references_follow(home):
    legacy = home / ".config" / "azvhd"
    (legacy / "sas").mkdir(parents=True)
    (legacy / "sas" / "web01").write_text("https://example.blob.core.windows.net/c/d?sig=SECRET\n", encoding="utf-8")
    (legacy / "sources.json").write_text(json.dumps({
        "web01": f"@{legacy / 'sas' / 'web01'}",
        "local": "/evidence/disk.vhd",
    }), encoding="utf-8")
    (home / ".cache" / "azvhd" / "abc").mkdir(parents=True)

    cli.migrate_legacy_dirs()

    assert not legacy.exists() and not (home / ".cache" / "azvhd").exists()
    assert (home / ".cache" / cli.APP_DIR / "abc").is_dir()
    sources = json.loads((cli.CONFIG / "sources.json").read_text(encoding="utf-8"))
    assert sources["web01"] == f"@{cli.CONFIG / 'sas' / 'web01'}"
    assert sources["local"] == "/evidence/disk.vhd"
    assert cli.resolve_source("web01").endswith("sig=SECRET")


def test_existing_new_folder_is_never_overwritten(home):
    (home / ".config" / "azvhd").mkdir(parents=True)
    cli.CONFIG.mkdir(parents=True)
    (cli.CONFIG / "marker").write_text("new", encoding="utf-8")
    cli.migrate_legacy_dirs()
    assert (home / ".config" / "azvhd").is_dir()
    assert (cli.CONFIG / "marker").read_text(encoding="utf-8") == "new"


def test_folder_named_by_environment_is_left_alone(home, monkeypatch):
    (home / ".config" / "azvhd").mkdir(parents=True)
    monkeypatch.setattr(cli, "CONFIG", home / "elsewhere")
    cli.migrate_legacy_dirs()
    assert (home / ".config" / "azvhd").is_dir()
    assert not (home / ".config" / cli.APP_DIR).exists()


def test_old_environment_variables_still_work(monkeypatch, tmp_path):
    """Compared through winpath.root, the rule cdexp gives its own folders: a folder past ROOT_LONG characters is in
    its extended form on Windows (the RTX laptop, 2026-12-03: with a 130-character --basetemp this failed though
    cdexp did as designed); elsewhere the same path."""
    from cdexp import winpath

    monkeypatch.delenv("CDEXP_CONFIG", raising=False)
    monkeypatch.setenv("AZVHD_CONFIG", str(tmp_path / "old"))
    assert cli._app_dir("config", "CONFIG") == winpath.root(tmp_path / "old")
    monkeypatch.setenv("CDEXP_CONFIG", str(tmp_path / "new"))
    assert cli._app_dir("config", "CONFIG") == winpath.root(tmp_path / "new")


def test_snapshot_recorded_before_the_rename_can_still_be_deleted(home, monkeypatch):
    fake = FakeAz()
    monkeypatch.setattr(azure, "az", fake)
    cli.main(["azure", "open", "web01-os", "--name", "w", "--snapshot"])
    state_path = cli.CONFIG / "azure.json"
    state = json.loads(state_path.read_text(encoding="utf-8"))
    state["w"]["created_by_azvhd"] = state["w"].pop("created_by_cdexp")  # as an older version wrote it
    state_path.write_text(json.dumps(state), encoding="utf-8")
    cli.main(["azure", "close", "w", "--delete-snapshot"])
    assert fake.writes()[-1] == ("snapshot", "delete")


def test_full_name_command_opens_the_gui_without_arguments(monkeypatch):
    seen = {}
    monkeypatch.setattr(cli, "main", lambda argv=None, prog="cdexp": seen.update(argv=argv, prog=prog))
    monkeypatch.setattr("sys.argv", ["CloudDiskExplorer"])
    cli.launcher()
    assert seen == {"argv": ["gui"], "prog": "CloudDiskExplorer"}
    monkeypatch.setattr("sys.argv", ["CloudDiskExplorer", "ls", "web01"])
    cli.launcher()
    assert seen["argv"] == ["ls", "web01"]


def test_version_names_the_product(capsys):
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["--version"])
    assert capsys.readouterr().out.startswith("Cloud Disk Explorer ")


def test_migrated_config_keeps_private_modes(home):
    legacy = home / ".config" / "azvhd"
    legacy.mkdir(parents=True, mode=0o700)
    os.chmod(legacy, 0o700)
    cli.migrate_legacy_dirs()
    portable.assert_private(cli.CONFIG, 0o700)
