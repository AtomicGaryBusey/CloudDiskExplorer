# Google Cloud guest artifacts

Compute Engine VMs record what Google Cloud's control plane did inside the guest, for example a startup script, or an
account made from an `ssh-keys` entry. `cdexp collect` gathers these files with the `gcp-windows` and `gcp-linux` targets. For the other clouds, see
[Guest artifacts](guest-artifacts.md).

The paths come from the vendors' documentation and from their agents' source code (on GitHub; the source list below gives
each file). A path marked *inferred* follows from the cited code but is not spelled out by the vendor. Last checked
2026-10-16, against the sources and on real guests ([Checked on real guests](guest-artifacts.md#checked-on-real-guests)).

> [!WARNING]
> Many of these files hold secrets: gcloud refresh tokens and the Compute Engine metadata server's mTLS client key. Handle the output as you would a registry hive.

## Windows (`gcp-windows`)

| Path | What it shows | Source |
|---|---|---|
| `/Program Files/Google/Compute Engine/instance_configs.cfg` | Guest agent configuration | [S24] |
| `/ProgramData/Google/Compute Engine/` | State of the newer guest agent and its plugins, and the metadata server's mTLS client key (`mds-mtls-*`) | [S25], [S26], [S27] |
| `/Windows/SystemTemp/metadata-scripts*/` | Startup and shutdown scripts. The runner downloads each one to SYSTEM's temporary folder and **deletes it after it runs**; collect with `--deleted`. On Windows Server 2022 that folder is `C:\Windows\SystemTemp`. A script whose run was cut short stays there: Google's image build left one | [S28]; seen on Windows Server 2022 |
| `/Windows/Temp/metadata-scripts*/`, `/Windows/System32/config/systemprofile/AppData/Local/Temp/metadata-scripts*/` | The same on older Windows, which has no `SystemTemp` (*inferred*) | [S28] |
| `/Windows/System32/winevt/Logs/Application.evtx` | Startup script output (event source `GCEMetadataScripts`); there is no text log | [S29], [S30] |
| `/Program Files/Google/Compute Engine/sysprep/`, `/Windows/Panther/unattend.xml`, `/Windows/System32/Sysprep/Panther/` | Google's sysprep and specialize scripts and logs | [S31], [S27] |
| `/Windows/System32/config/SOFTWARE` | `HKLM\SOFTWARE\Google\ComputeEngine\PublicKeys`: the `windows-keys` used to create or reset accounts | [S32], [S33] |
| `/Windows/System32/config/systemprofile/AppData/Local/Google/OSConfig/`, `/Program Files/Google/OSConfig/osconfig_task.state`, `/ProgramData/GooGet/repos/osconfig_managed_*` | OS Config agent state and the repositories it manages | [S34]; the SYSTEM profile folder seen on Windows Server 2022 |
| `/Program Files/Google/Cloud Operations/Ops Agent/config/`, `/ProgramData/Google/Cloud Operations/Ops Agent/log/` | Ops Agent configuration and logs | [S35], [S36] |
| `/Users/<user>/AppData/Roaming/gcloud/`, and SYSTEM's under `/Windows/System32/config/systemprofile/` | gcloud refresh and access tokens (`credentials.db`, `access_tokens.db`), application default credentials, command logs. Google's image build leaves its gcloud configuration and logs in SYSTEM's profile | [S37], [S38]; SYSTEM's seen on Windows Server 2022 |

## Linux (`gcp-linux`)

| Path | What it shows | Source |
|---|---|---|
| `/etc/default/instance_configs.cfg` (and `.distro`, `.template`) | Guest agent configuration | [S24], [S39], [S40] |
| `/var/lib/google-guest-agent/` | State of the newer, plugin-based guest agent | [S39], [S36] |
| `/etc/google_instance_id` | The instance ID the agent recorded | [S24] |
| `/var/lib/google/google_users` | **Accounts the agent created** from `ssh-keys` in instance or project metadata | [S41], [S42] |
| `/etc/sudoers.d/google_sudoers` | The sudo grant for those accounts (group `google-sudoers`) | [S41], [S42] |
| `/var/google-users.d/`, `/var/google-sudoers.d/`, `/etc/ssh/oslogin_trustedca.pub`, `/etc/oslogin_passwd.cache*` | OS Login: per-user files, sudo grants, the trusted CA, the account cache | [S43], [S44], [S45] |
| `/etc/boto.cfg` | gsutil defaults the agent wrote | [S46] |
| `/tmp/metadata-scripts*/` | Startup and shutdown scripts, **deleted after they run**: collect with `--deleted`. `/tmp` is the default `run_dir` (*inferred*). On the Debian 12 guest nothing of the script or its folder was left | [S28], [S47] |
| `/var/log/journal/` | Startup script output (unit `google-startup-scripts.service`, tag `google_metadata_script_runner`) | [S48], [S28] |
| `/var/lib/google_osconfig_agent/`, `/etc/osconfig/` (older agents), `osconfig_managed_*` repository files under `/etc/yum.repos.d`, `/etc/zypp/repos.d`, `/etc/apt/sources.list.d` | OS Config agent state and the repositories it manages | [S34] |
| `/etc/google-cloud-ops-agent/`, `/var/log/google-cloud-ops-agent/`, `/var/lib/google-cloud-ops-agent/fluent-bit/buffers/` | Ops Agent configuration, logs, and log records not sent yet | [S35], [S36], [S49] |
| `/root/.config/gcloud/`, `/home/<user>/.config/gcloud/` | gcloud credentials and logs, as on Windows | [S37], [S38] |

The Compute Engine agent also keeps sockets and the mTLS credentials under `/run`, which is a memory file
system: they are not on the disk ([S50]).

## Correlating with the control plane

Guest files show *what ran*. The cloud's audit log shows *who* asked for it. Cloud Audit Logs record
`compute.instances.setMetadata` (startup scripts and `ssh-keys`) and OS Login API calls. Match them to the guest files by time
and by command or session ID.

## Collection

```sh
cdexp collect app01 -o ./case42 -t gcp-linux --deleted   # include the deleted startup scripts
```

## Sources

Google Cloud documentation and source code (Google):

- [S24] guest-agent, `google_guest_agent/cfg/cfg.go`: <https://github.com/GoogleCloudPlatform/guest-agent/blob/main/google_guest_agent/cfg/cfg.go>
- [S25] google-guest-agent, `internal/cfg/cfg_windows.go`: <https://github.com/GoogleCloudPlatform/google-guest-agent/blob/main/internal/cfg/cfg_windows.go>
- [S26] guest-agent, `google_guest_agent/agentcrypto/mtls_mds_windows.go`: <https://github.com/GoogleCloudPlatform/guest-agent/tree/main/google_guest_agent/agentcrypto>
- [S27] compute-image-windows, `sysprep/sysprep.ps1`: <https://github.com/GoogleCloudPlatform/compute-image-windows/blob/master/sysprep/sysprep.ps1>
- [S28] guest-agent, `google_metadata_script_runner/main.go`: <https://github.com/GoogleCloudPlatform/guest-agent/blob/main/google_metadata_script_runner/main.go>
- [S29] Compute Engine documentation, "Use startup scripts on Windows VMs": <https://cloud.google.com/compute/docs/instances/startup-scripts/windows>
- [S30] guest-logging-go, `logger/logger_windows.go`: <https://github.com/GoogleCloudPlatform/guest-logging-go/blob/master/logger/logger_windows.go>
- [S31] compute-image-windows, `packaging/googet/google-compute-engine-sysprep.goospec`: <https://github.com/GoogleCloudPlatform/compute-image-windows/blob/master/packaging/googet/google-compute-engine-sysprep.goospec>
- [S32] guest-agent, `google_guest_agent/main.go`: <https://github.com/GoogleCloudPlatform/guest-agent/blob/main/google_guest_agent/main.go>
- [S33] guest-agent, `google_guest_agent/windows_accounts.go`: <https://github.com/GoogleCloudPlatform/guest-agent/blob/main/google_guest_agent/windows_accounts.go>
- [S34] osconfig, `agentconfig/agentconfig.go`: <https://github.com/GoogleCloudPlatform/osconfig/blob/master/agentconfig/agentconfig.go>
- [S35] Ops Agent documentation, "Configuring the Ops Agent": <https://cloud.google.com/stackdriver/docs/solutions/agents/ops-agent/configuration>
- [S36] Ops Agent documentation, "Find troubleshooting information": <https://cloud.google.com/stackdriver/docs/solutions/agents/ops-agent/troubleshoot-find-info>
- [S37] Google Cloud SDK, `lib/googlecloudsdk/core/config.py`. Google does not publish this file on GitHub; it was read in
  an unofficial mirror of the SDK: <https://github.com/twistedpair/google-cloud-sdk/blob/master/google-cloud-sdk/lib/googlecloudsdk/core/config.py>
- [S38] Google Cloud documentation, "How Application Default Credentials works": <https://cloud.google.com/docs/authentication/application-default-credentials>
- [S39] google-guest-agent, `internal/cfg/cfg_unix.go`: <https://github.com/GoogleCloudPlatform/google-guest-agent/blob/main/internal/cfg/cfg_unix.go>
- [S40] compute-image-packages (archived), `instance_setup/instance_config.py`: <https://github.com/GoogleCloudPlatform/compute-image-packages/blob/master/packages/python-google-compute-engine/google_compute_engine/instance_setup/instance_config.py>
- [S41] guest-agent, `google_guest_agent/non_windows_accounts.go`: <https://github.com/GoogleCloudPlatform/guest-agent/blob/main/google_guest_agent/non_windows_accounts.go>
- [S42] compute-image-packages (archived), `accounts/accounts_utils.py`: <https://github.com/GoogleCloudPlatform/compute-image-packages/blob/master/packages/python-google-compute-engine/google_compute_engine/accounts/accounts_utils.py>
- [S43] guest-agent, `google_guest_agent/oslogin.go`: <https://github.com/GoogleCloudPlatform/guest-agent/blob/main/google_guest_agent/oslogin.go>
- [S44] guest-agent, `google_guest_agent/events/sshtrustedca/sshtrustedca.go`: <https://github.com/GoogleCloudPlatform/guest-agent/tree/main/google_guest_agent/events/sshtrustedca>
- [S45] guest-oslogin, `src/include/compat.h`: <https://github.com/GoogleCloudPlatform/guest-oslogin/blob/master/src/include/compat.h>
- [S46] guest-agent, `google_guest_agent/instance_setup.go`: <https://github.com/GoogleCloudPlatform/guest-agent/blob/main/google_guest_agent/instance_setup.go>
- [S47] compute-image-packages (archived), `metadata_scripts/script_manager.py`: <https://github.com/GoogleCloudPlatform/compute-image-packages/blob/master/packages/python-google-compute-engine/google_compute_engine/metadata_scripts/script_manager.py>
- [S48] Compute Engine documentation, "Use startup scripts on Linux VMs": <https://cloud.google.com/compute/docs/instances/startup-scripts/linux>
- [S49] ops-agent, `systemd/google-cloud-ops-agent-fluent-bit.service`: <https://github.com/GoogleCloudPlatform/ops-agent/blob/master/systemd/google-cloud-ops-agent-fluent-bit.service>
- [S50] guest-agent, `google_guest_agent/agentcrypto/mtls_mds_linux.go`: <https://github.com/GoogleCloudPlatform/guest-agent/tree/main/google_guest_agent/agentcrypto>
