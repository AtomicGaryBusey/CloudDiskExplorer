"""The AWS and Google Cloud artifact sets of `collect` (sources: docs/forensics/guest-artifacts.md)."""

from types import SimpleNamespace

import pytest

from cdexp import cli, ops, targets
import fixturecopy

# Paths the vendors' documentation or agent source gives, as they appear on a disk (one or more per row). Those
# marked "seen" were on the real guests checked on 2026-10-16 (docs/forensics/guest-artifacts.md).
EXPECTED = {
    "aws-windows": [
        "/ProgramData/Amazon/SSM/Logs/amazon-ssm-agent.log",
        "/ProgramData/Amazon/SSM/InstanceData/i-0123456789abcdef0/document/orchestration/"
        "0b5c1a2e-1111-2222-3333-444455556666/awsrunPowerShellScript/0.awsrunPowerShellScript/_script.ps1",
        "/ProgramData/Amazon/SSM/InstanceData/i-0123456789abcdef0/document/state/completed/0b5c1a2e",
        "/ProgramData/Amazon/SSM/InstanceData/i-0123456789abcdef0/session/orchestration/s1/Standard_Stream/"
        "ipcTempFile.log",
        "/ProgramData/Amazon/SSM/InstanceData/Vault/Store/RegistrationKey",
        "/Program Files/Amazon/SSM/amazon-ssm-agent.json",
        "/ProgramData/Amazon/EC2Launch/config/agent-config.yml",
        "/ProgramData/Amazon/EC2Launch/log/agent.log",
        "/ProgramData/Amazon/EC2Launch/state/state.json",
        "/Windows/System32/config/systemprofile/AppData/Local/Temp/EC2Launch123456789/UserScript.ps1",
        "/ProgramData/Amazon/EC2-Windows/Launch/Config/LaunchConfig.json",
        "/ProgramData/Amazon/EC2-Windows/Launch/Log/UserdataExecution.log",
        "/Program Files/Amazon/Ec2ConfigService/Settings/Config.xml",
        "/Program Files/Amazon/Ec2ConfigService/Logs/Ec2Config.log",
        "/ProgramData/Amazon/AmazonCloudWatchAgent/Logs/amazon-cloudwatch-agent.log",
        "/ProgramData/Amazon/AmazonCloudWatchAgent/common-config.toml",
        "/Users/alice/.aws/credentials", "/Users/alice/.aws/sso/cache/abc.json",
        # seen on Windows Server 2022
        "/ProgramData/Amazon/SSM/runtimeconfig/identity_config.json", "/ProgramData/Amazon/SSM/Update/updatepluginresult.json",
        "/ProgramData/Amazon/AWSUpdateWindowsInstance/6283678b/Start-AwsUwiSysprep/Start-AwsUwiSysprep.log",
        "/ProgramData/Amazon/SSM/InstanceData/i-00b81578d61fac8e1/document/orchestration/ccade73a/RunSysprep/_script.ps1",
        "/Windows/System32/config/systemprofile/AppData/Local/Temp/EC2Launch373478284/output.tmp",
    ],
    "aws-linux": [
        "/var/log/amazon/ssm/amazon-ssm-agent.log",
        "/var/lib/amazon/ssm/i-0123456789abcdef0/document/orchestration/c1/aws-runShellScript/_script.sh",
        "/var/lib/amazon/ssm/i-0123456789abcdef0/document/orchestration/c1/aws-runShellScript/stdout",
        "/var/lib/amazon/ssm/i-0123456789abcdef0/session/orchestration/s1/Standard_Stream/ipcTempFile.log",
        "/var/lib/amazon/ssm/credentials", "/var/lib/amazon/ssm/Vault/Store/RegistrationKey",
        "/etc/amazon/ssm/amazon-ssm-agent.json",
        "/var/lib/cloud/instances/i-0123456789abcdef0/user-data.txt", "/var/log/cloud-init-output.log",
        "/opt/aws/bin/eic_run_authorized_keys", "/etc/ssh/sshd_config.d/60-ec2-instance-connect.conf",
        "/lib/systemd/system/ssh.service.d/ec2-instance-connect.conf", "/var/log/secure", "/var/log/auth.log.1",
        "/opt/aws/amazon-cloudwatch-agent/logs/amazon-cloudwatch-agent.log",
        "/root/.aws/credentials", "/home/ec2-user/.aws/cli/cache/x.json",
        # seen on Amazon Linux 2023
        "/var/lib/amazon/ssm/runtimeconfig/identity_config.json", "/etc/amazon/ssm/seelog.xml",
        "/var/log/journal/ec2bfa26862b632662c4ebb68032b57d/system.journal", "/etc/ssh/sshd_config.d/50-redhat.conf",
    ],
    "gcp-windows": [
        "/Program Files/Google/Compute Engine/instance_configs.cfg",
        "/ProgramData/Google/Compute Engine/mds-mtls-client.key.pfx",
        "/ProgramData/Google/Compute Engine/google-guest-agent/state.json",
        "/Windows/Temp/metadata-scripts123/windows-startup-script-ps1.ps1",
        "/Windows/System32/winevt/Logs/Application.evtx",
        "/Program Files/Google/Compute Engine/sysprep/instance_setup.ps1",
        "/Windows/System32/config/SOFTWARE",
        "/Program Files/Google/OSConfig/osconfig_task.state", "/ProgramData/GooGet/repos/osconfig_managed_x.repo",
        "/ProgramData/Google/Cloud Operations/Ops Agent/log/health-checks.log",
        "/Users/alice/AppData/Roaming/gcloud/credentials.db",
        # seen on Windows Server 2022
        "/Windows/SystemTemp/metadata-scripts2320782646/windows-startup-script-cmd.cmd",
        "/ProgramData/Google/Compute Engine/google-guest-agent/google_instance_id",
        "/Windows/System32/config/systemprofile/AppData/Local/Google/OSConfig/lock",
        "/Windows/System32/config/systemprofile/AppData/Roaming/gcloud/configurations/config_default",
    ],
    "gcp-linux": [
        "/etc/default/instance_configs.cfg", "/etc/default/instance_configs.cfg.distro",
        "/var/lib/google-guest-agent/i1/agent_state/x", "/etc/google_instance_id",
        "/var/lib/google/google_users", "/etc/sudoers.d/google_sudoers",
        "/var/google-users.d/alice", "/etc/ssh/oslogin_trustedca.pub", "/etc/oslogin_passwd.cache.bin",
        "/tmp/metadata-scripts123/startup-script", "/var/log/journal/abc/system.journal",
        "/var/lib/google_osconfig_agent/osconfig_task.state", "/etc/apt/sources.list.d/osconfig_managed_x.list",
        "/etc/google-cloud-ops-agent/config.yaml", "/var/log/google-cloud-ops-agent/health-checks.log",
        "/var/lib/google-cloud-ops-agent/fluent-bit/buffers/tail.0/1-2.flb",
        "/root/.config/gcloud/credentials.db", "/home/alice/.config/gcloud/legacy_credentials/a/adc.json",
    ],
}

# Near misses that must not be collected: the handler binaries and other programs' files.
NOT_EXPECTED = {
    "aws-windows": ["/ProgramData/Amazon/SSM/Packages/AWSPVDriver/x.msi", "/Program Files/Amazon/SSM/amazon-ssm-agent.exe",
                    "/ProgramData/Amazon/SSM/Update/amazon-ssm-agent/3.3.5390.0/AmazonSSMAgentSetup.exe",
                    "/Program Files/Amazon/EC2Launch/EC2Launch.exe"],
    "aws-linux": ["/var/lib/amazon/ssm/packages/x.rpm", "/usr/bin/amazon-ssm-agent"],
    "gcp-windows": ["/Program Files/Google/Compute Engine/agent/GCEWindowsAgent.exe",
                    "/Program Files/Google/OSConfig/LICENSE.txt"],
    "gcp-linux": ["/usr/bin/google_guest_agent", "/var/lib/google/other"],
}


def _matches(target: str, path: str, case_insensitive: bool) -> bool:
    return any(rx.fullmatch(path) for rx, _ in (targets.compile_pattern(p, case_insensitive)
                                                for p in targets.TARGETS[target]["patterns"]))


@pytest.mark.parametrize("target", sorted(EXPECTED))
def test_cloud_targets_match_the_documented_paths(target):
    windows = target.endswith("windows")
    for path in EXPECTED[target]:
        assert _matches(target, path, windows), path
        if windows:  # NTFS and ReFS names are case-insensitive
            assert _matches(target, path.upper(), True), path
    for path in NOT_EXPECTED[target]:
        assert not _matches(target, path, windows), path


def test_every_cloud_set_is_a_default():
    for fs in ("ntfs", "fat", "refs"):
        assert targets.DEFAULTS[fs] == ["windows", "azure-windows", "aws-windows", "gcp-windows"]
    for fs in ("ext", "xfs"):
        assert targets.DEFAULTS[fs] == ["linux", "azure-linux", "aws-linux", "gcp-linux"]


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


# Files put on a FAT test image; the lower-case one checks that matching ignores case where the file system does.
ON_IMAGE = {
    "ProgramData/Amazon/SSM/InstanceData/i-0abc/document/orchestration/c1/awsrunPowerShellScript/"
    "0.awsrunPowerShellScript/_script.ps1": "Get-LocalUser\n",
    "ProgramData/Amazon/EC2Launch/log/agent.log": "user data ran\n",
    "programdata/google/compute engine/google-guest-agent/state.json": "{}\n",
    "Users/alice/AppData/Roaming/gcloud/credentials.db": "not really sqlite\n",
    "Users/alice/Documents/notes.txt": "not an artifact\n",
}


@pytest.fixture
def cloud_image(tmp_path_factory):
    # the files of ON_IMAGE on FAT32: tests/fixtures/fat32-cloud.img.gz (make-fat-images.sh; rebuild it on a change)
    return fixturecopy.gunzip("fat32-cloud.img.gz", tmp_path_factory.mktemp("cloudfat") / "t.cdr")


def test_collect_finds_cloud_artifacts_by_default(env, cloud_image, capsys):
    cli.main(["collect", str(cloud_image), "--dry-run"])
    listed = capsys.readouterr().out
    for name in ON_IMAGE:
        if "Documents" in name:
            assert name.rsplit("/", 1)[-1] not in listed
        else:
            assert name.rsplit("/", 1)[-1] in listed, name


def test_collect_on_refs_ignores_case(env, cloud_image):
    """ReFS is case-insensitive: collect matches its paths the way it does on NTFS (and has the same defaults)."""
    session = cli.Session(SimpleNamespace(disk=str(cloud_image), volume="auto", rebuild=False))
    try:
        opts = SimpleNamespace(target=None, deleted=False, no_streams=True, max_size=0)
        refs = SimpleNamespace(volume=SimpleNamespace(fs_type="refs"), case_insensitive=True, index=session.index)
        names, selected, _, _ = ops.select_collect(refs, opts)
        assert names == targets.DEFAULTS["refs"]
        assert any(e["path"].endswith("google-guest-agent/state.json") for e, _ in selected)
        exact = SimpleNamespace(volume=SimpleNamespace(fs_type="refs"), case_insensitive=False, index=session.index)
        _, selected, _, _ = ops.select_collect(exact, opts)
        assert not any(e["path"].endswith("google-guest-agent/state.json") for e, _ in selected)
    finally:
        session.close()


WINDOWS_PLACES = [
    "Windows/System32/config/SAM", "WINNT/system32/config/SecEvent.Evt", "Windows/INF/setupapi.dev.log", "WINDOWS/setupapi.log",
    "Windows/AppCompat/Programs/RecentFileCache.bcf", "WINDOWS/system32/wbem/Repository/FS/OBJECTS.DATA", "ProgramData/ssh/administrators_authorized_keys"]
PROFILE_PLACES = [
    "NTUSER.DAT", "ntuser.dat.LOG1", "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/Visual Studio Code Host_history.txt", ".ssh/known_hosts",
    "AppData/Local/Temp/cursor-browser-history-Ab12/history.sqlite",
    "AppData/Local/Google/Chrome Beta/User Data/Default/History-wal", "AppData/Local/Packages/X_1/LocalCache/Local/Arc/User Data/Default/History",
    "AppData/Local/Microsoft/Teams/EBWebView/Default/History", "AppData/Roaming/Opera Software/Opera Stable/History",
    "AppData/Local/Packages/Mozilla.Firefox_n/LocalCache/Roaming/Mozilla/Firefox/Profiles/a.default/places.sqlite-wal",
    "AppData/Local/Microsoft/Terminal Server Client/Cache/Cache0000.bin", "OneDrive - Contoso/Documents/Default.rdp", "Recent/a.lnk",
    "Local Settings/History/History.IE5/index.dat", "Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1"]


def test_the_windows_target_takes_each_kind_of_account_and_an_older_installation():
    """The Windows audit of 2027-01-01: of XP no user's hive was taken, of Windows.old nothing, and SYSTEM's PowerShell history was left."""
    for system in ("", "/Windows.old", "/Windows.old.000"):
        for path in WINDOWS_PLACES:
            assert _matches("windows", f"{system}/{path}", True), (system, path)
        for profile in ("Users/ann", "Documents and Settings/ann", "Windows/ServiceProfiles/LocalService", "WINNT/system32/config/systemprofile",
                        "Windows/SysWOW64/config/systemprofile"):
            for path in PROFILE_PLACES:
                assert _matches("windows", f"{system}/{profile}/{path}", True), (system, profile, path)
    for path in ("/Backup/Users/ann/NTUSER.DAT", "/Users/ann/sub/NTUSER.DAT", "/Windows/NTUSER.DAT", "/Users/NTUSER.DAT", "/Users/ann/AppData/Local/x/History",
                 "/Windows.old/RECYCLER/x", "/Users/ann/Documents/a.rdp"):
        assert not _matches("windows", path, True), path
    assert not _matches("windows", "/users/ann/ntuser.dat", False)


def test_what_a_target_looked_for_and_did_not_find_is_said(monkeypatch):
    entry = {"path": "/Windows/System32/config/SAM", "id": 1}
    said = targets.unmatched(["windows", "azure-windows"], [(entry, ""), ({"path": "/$Extend/$UsnJrnl", "id": 2}, "$J")], True)
    count, azure = len(targets.TARGETS["windows"]["patterns"]), len(targets.TARGETS["azure-windows"]["patterns"])
    assert said[0].startswith(f"windows: {count - 2} of its {count} patterns (/$MFT, ") and "/NTUSER.DAT*" in said[0]
    assert "config/SAM*" not in said[0] and "$UsnJrnl:$J" not in said[0] and "$UsnJrnl:$Max" in said[0]
    assert said[1] == f"azure-windows: {azure} of its {azure} patterns"
    assert ops.collect_unmatched(SimpleNamespace(case_insensitive=True), [], []) == ""
    monkeypatch.setitem(targets.TARGETS, "small", {"description": "", "patterns": ["/Windows/System32/config/SAM*"]})
    assert ops.collect_unmatched(SimpleNamespace(case_insensitive=True), ["small"], [(entry, "")]) == ""       # all of it was there


def test_a_target_has_the_groups_that_its_patterns_name_and_no_others():
    """Those in the places of a group too: {profile} has {windows}."""
    from cdexp import targets

    names = {name: set(targets.groups_of(target["patterns"])) for name, target in targets.TARGETS.items()}
    assert names["windows"] == {"{system}", "{windows}", "{profile}", "{documents}"} and names["linux"] == {"{home}", "{firefox}", "{config}"} and not names["macos"]
    assert set(targets.groups_of(["/{profile}/x"])) == {"{profile}", "{windows}"}
    assert set().union(*names.values()) == set(targets.GROUPS)
