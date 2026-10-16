# AWS and Google Cloud guest artifacts

Like Azure VMs ([azure-artifacts.md](azure-artifacts.md)), EC2 instances and Compute Engine VMs record what
their cloud's control plane did inside the guest. Examples are a command sent through AWS Systems Manager
Run Command, a user data script, or a Compute Engine startup script. `cdexp collect` gathers these files
with the `aws-windows`, `aws-linux`, `gcp-windows` and `gcp-linux` targets. A disk image does not always
say which cloud it came from, so the default targets include all three clouds' sets.

The paths come from the vendors' documentation and from their agents' source code (on GitHub; the source
list below gives each file). A path marked *inferred* follows from the cited code but is not spelled out by
the vendor. Last checked 2026-10-16, against the sources and on four real guests
([Checked on real guests](#checked-on-real-guests)).

> [!WARNING]
> Many of these files hold secrets: AWS CLI keys, gcloud refresh tokens, SSM's own credentials, the
> Compute Engine metadata server's mTLS client key, and admin passwords in EC2Launch configuration. Handle
> the output as you would `ovf-env.xml` or a registry hive.

## AWS: Windows (`aws-windows`)

| Path | What it shows | Source |
|---|---|---|
| `/ProgramData/Amazon/SSM/Logs/` | SSM Agent logs (`amazon-ssm-agent.log`, `errors.log`) | [S1], [S2] |
| `/ProgramData/Amazon/SSM/InstanceData/<instance-id>/document/orchestration/<command-id>/<plugin>/` | **Run Command and State Manager scripts as delivered** (`_script.ps1`), with their `stdout` and `stderr`. Kept 14 days by default | [S3], [S4], [S5], [S6] |
| `…/InstanceData/<instance-id>/document/state/` | Each command's document and its state, as JSON | [S4], [S6] |
| `/ProgramData/Amazon/SSM/runtimeconfig/`, `Update/` (files directly in it) | The agent's identity, and the results of agent updates (`stdout`, `stderr`, `updatepluginresult.json`) | [S3]; seen on Windows Server 2022 |
| `/ProgramData/Amazon/AWSUpdateWindowsInstance/` | Logs of AWS's own image build (`Start-AwsUwiSysprep`) | Seen on Windows Server 2022 |
| `…/InstanceData/<instance-id>/session/orchestration/<session-id>/Standard_Stream/ipcTempFile.log` | Session Manager transcript (written only when session logging to CloudWatch or S3 is on; agent 3.2.2086 or later) | [S7] |
| `…/InstanceData/Vault/Store/` | Registration keys of a hybrid (on-premises) managed node | [S8] |
| `/Program Files/Amazon/SSM/amazon-ssm-agent.json`, `seelog.xml`, `credentials` | Agent and log configuration, and a shared credentials file | [S3] |
| `/ProgramData/Amazon/EC2Launch/config/agent-config.yml` | EC2Launch v2 tasks. A `setAdminAccount` task of type `static` holds the password | [S9], [S10] |
| `/ProgramData/Amazon/EC2Launch/log/` | EC2Launch v2 log (`agent.log`), with user data output | [S9], [S11] |
| `/ProgramData/Amazon/EC2Launch/state/`, `sysprep/` | Which tasks ran; sysprep input, including `unattend.xml` | [S9], [S10] |
| `/Windows/System32/config/systemprofile/AppData/Local/Temp/EC2Launch*/` | **The user data script as run** (`UserScript.ps1` or `.bat`), with `Output.tmp` and `Err.tmp` | [S10] |
| `/ProgramData/Amazon/EC2-Windows/Launch/Config/`, `Log/`, `Sysprep/` | EC2Launch v1 (Server 2016 and 2019). `LaunchConfig.json` holds the admin password in clear text when its type is `Specify`, and is deleted after Sysprep: look for it with `--deleted`. `Log/UserdataExecution.log` has user data output | [S11], [S12], [S13] |
| `/Program Files/Amazon/Ec2ConfigService/Settings/`, `Logs/` | EC2Config (before Server 2016): settings and the user data log | [S11], [S14] |
| `/ProgramData/Amazon/Ec2Config/InstanceData/`, `Update/UpdateContext.json` | Data SSM Agent keeps for EC2Config | [S3] |
| `/ProgramData/Amazon/AmazonCloudWatchAgent/` (`Logs/`, `*.json`, `*.toml`, `*.yaml`), `/Program Files/Amazon/AmazonCloudWatchAgent/config.json` | CloudWatch agent logs and configuration. `common-config.toml` can name a credentials file | [S15] |
| `/Users/<user>/.aws/` | AWS CLI `credentials` and `config`, SSO tokens (`sso/cache`), cached role credentials (`cli/cache`) | [S16] |
| `/Windows/System32/config/systemprofile/.aws/` | The same for SYSTEM (*inferred*) | [S16] |

## AWS: Linux (`aws-linux`)

| Path | What it shows | Source |
|---|---|---|
| `/var/log/amazon/ssm/` | SSM Agent logs | [S1], [S17] |
| `/var/lib/amazon/ssm/<instance-id>/document/` | **Run Command scripts** (`_script.sh`), `stdout`, `stderr` and state, laid out as on Windows | [S18], [S4], [S5] |
| `/var/lib/amazon/ssm/<instance-id>/session/` | Session Manager transcripts (see Windows) | [S7] |
| `/var/lib/amazon/ssm/credentials`, `Vault/`, `runtimeconfig/` | SSM's credentials, hybrid registration keys, runtime configuration | [S18], [S8] |
| `/etc/amazon/` | SSM Agent configuration (`ssm/amazon-ssm-agent.json`, `seelog.xml`) and, on some installs, the CloudWatch agent's | [S18], [S15] |
| `/var/lib/cloud/instances/<instance-id>/user-data.txt` (and the rest of `/var/lib/cloud/`) | **Raw user data**, kept after it ran, with cloud-init's per-instance state | [S11], [S19], [S20], [S21] |
| `/var/log/cloud-init-output.log`, `/var/log/cloud-init.log` | User data script output, cloud-init log | [S11], [S19] |
| `/opt/aws/bin/eic_*`, `/usr/share/ec2-instance-connect/` | EC2 Instance Connect scripts (Amazon Linux, RHEL; Ubuntu) | [S22] |
| `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/60-ec2-instance-connect.conf`, `/lib/systemd/system/ssh*.service.d/ec2-instance-connect.conf` | The `AuthorizedKeysCommand` hook that lets Instance Connect push a key | [S22] |
| `/var/log/secure*`, `/var/log/auth.log*`, `/var/log/journal/` | Instance Connect's log lines (`logger -p authpriv.info`). Amazon Linux 2023 has no `/var/log/secure`: they are only in the journal. On Amazon Linux 2023 the `AuthorizedKeysCommand` hook is in `/etc/ssh/sshd_config` itself | [S23]; seen on Amazon Linux 2023 |
| `/opt/aws/amazon-cloudwatch-agent/` (`logs/`, `etc/`, `bin/config.json`) | CloudWatch agent logs and configuration | [S15] |
| `/root/.aws/`, `/home/<user>/.aws/` | AWS CLI credentials, as on Windows | [S16] |

## Google Cloud: Windows (`gcp-windows`)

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

## Google Cloud: Linux (`gcp-linux`)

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

## Checked on real guests

On 2026-10-16 four short-lived guests were made, used, stopped, snapshotted and deleted, and each snapshot was read
with cdexp (`aws open` or `gcp open`, then `collect --dry-run`). The files under each agent's folders were compared
with what the set collected; what was missing and worth having was added to the sets.

| Guest | What ran | What the set found |
|---|---|---|
| Amazon Linux 2023 on EC2 | User data; one Run Command (`AWS-RunShellScript`) | The command's `_script.sh`, `stdout` and `stderr` under `/var/lib/amazon/ssm/<instance-id>/document/orchestration/<command-id>/`; the user data in `/var/lib/cloud/instances/<instance-id>/user-data.txt` and its output in `cloud-init-output.log`; the SSM logs, configuration, registration key and identity; Instance Connect's scripts and its hook in `sshd_config` |
| Windows Server 2022 on EC2 | User data (EC2Launch v2); one Run Command (`AWS-RunPowerShellScript`) | The command's `_script.ps1` and output; two more orchestrations from AWS's own image build (`RunSysprep`), under another instance ID; the user data as run (`EC2Launch<n>/UserScript.ps1`) with `output.tmp` and `err.tmp`; `agent-config.yml`, EC2Launch's log, state and `sysprep/unattend.xml`; the SSM logs and registration key |
| Debian 12 on Compute Engine | A startup script; one `ssh-keys` entry in instance metadata | The account the agent made, in `/var/lib/google/google_users`, and `google_sudoers` (its `authorized_keys` is in the `linux` set); the guest agent's configuration and state; the script's output in the journal (`google_metadata_script_runner`). The script itself was gone |
| Windows Server 2022 on Compute Engine | A startup script (`windows-startup-script-ps1`) | The script's output in `Application.evtx`; the metadata server's mTLS client key and certificate; the guest agent's state; Google's sysprep files and Windows' sysprep logs; SYSTEM's gcloud configuration and OS Config folder; a script left in `C:\Windows\SystemTemp\metadata-scripts*` by Google's image build. Our script was deleted after it ran and left no MFT record |

Reading the Amazon Linux 2023 disk also found a bug in dissect.xfs, now worked around: its root file system uses
16 KiB directory blocks, and directories read in 4 KiB steps came out empty or short (see the changelog).

## Correlating with the control plane

Guest files show *what ran*. The cloud's audit log shows *who* asked for it. In AWS, CloudTrail records
`SendCommand`, `StartSession` and `SendSSHPublicKey`. In Google Cloud, Cloud Audit Logs record
`compute.instances.setMetadata` (startup scripts and `ssh-keys`) and OS Login API calls. Match them to
the guest files by time and by command or session ID.

## Collection

```sh
cdexp collect web01 -o ./case42                    # NTFS: windows + azure-, aws- and gcp-windows
cdexp collect app01 -o ./case42 -t aws-linux --dry-run
cdexp collect app01 -o ./case42 -t gcp-linux --deleted   # include the deleted startup scripts
cdexp collect --list --verbose                     # every pattern
```

## Sources

AWS documentation and source code (Amazon Web Services):

- [S1] AWS Systems Manager User Guide, "Viewing SSM Agent logs":
  <https://docs.aws.amazon.com/systems-manager/latest/userguide/ssm-agent-logs.html>
- [S2] amazon-ssm-agent, `agent/log/logger/log_windows.go`: <https://github.com/aws/amazon-ssm-agent/blob/mainline/agent/log/logger/log_windows.go>
- [S3] amazon-ssm-agent, `agent/appconfig/constants_windows.go`: <https://github.com/aws/amazon-ssm-agent/blob/mainline/agent/appconfig/constants_windows.go>
- [S4] amazon-ssm-agent, `agent/framework/docmanager/docmanager.go`: <https://github.com/aws/amazon-ssm-agent/blob/mainline/agent/framework/docmanager/docmanager.go>
- [S5] amazon-ssm-agent, `agent/plugins/runscript/runpowershellscript.go` and `runshellscript.go`: <https://github.com/aws/amazon-ssm-agent/tree/mainline/agent/plugins/runscript>
- [S6] amazon-ssm-agent, `agent/appconfig/constants.go` and `agent/framework/processor/executer/iohandler/iohandler.go`: <https://github.com/aws/amazon-ssm-agent/blob/mainline/agent/appconfig/constants.go>
- [S7] AWS Systems Manager User Guide, "Logging session activity on disk": <https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-logging-disk.html>
- [S8] amazon-ssm-agent, `agent/managedInstances/vault/fsvault/fsvault.go`: <https://github.com/aws/amazon-ssm-agent/blob/mainline/agent/managedInstances/vault/fsvault/fsvault.go>
- [S9] Amazon EC2 User Guide, "EC2Launch v2": <https://docs.aws.amazon.com/AWSEC2/latest/WindowsGuide/ec2launch-v2.html>
- [S10] Amazon EC2 User Guide, "EC2Launch v2 task definitions": <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2launch-v2-task-definitions.html>
- [S11] Amazon EC2 User Guide, "Run commands when you launch an EC2 instance with user data input": <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/user-data.html>
- [S12] Amazon EC2 User Guide, "EC2Launch v1": <https://docs.aws.amazon.com/AWSEC2/latest/WindowsGuide/ec2launch.html>
- [S13] Amazon EC2 User Guide, "Configure EC2Launch v1": <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2launch-config.html>
- [S14] Amazon EC2 User Guide, "EC2Config service": <https://docs.aws.amazon.com/AWSEC2/latest/WindowsGuide/ec2config-service.html>
- [S15] Amazon CloudWatch User Guide, "Troubleshooting the CloudWatch agent": <https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/troubleshooting-CloudWatch-Agent.html>
- [S16] AWS CLI User Guide, "Configuration and credential file settings": <https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html>
- [S17] amazon-ssm-agent, `agent/log/logger/log_unix.go`: <https://github.com/aws/amazon-ssm-agent/blob/mainline/agent/log/logger/log_unix.go>
- [S18] amazon-ssm-agent, `agent/appconfig/constants_unix.go`: <https://github.com/aws/amazon-ssm-agent/blob/mainline/agent/appconfig/constants_unix.go>
- [S22] Amazon EC2 User Guide, "Set up EC2 Instance Connect": <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-connect-set-up.html>
- [S23] aws-ec2-instance-connect-config, `src/bin/eic_parse_authorized_keys`: <https://github.com/aws/aws-ec2-instance-connect-config/blob/master/src/bin/eic_parse_authorized_keys>

cloud-init (Canonical and the cloud-init contributors):

- [S19] cloud-init documentation, "User data formats and files": <https://docs.cloud-init.io/en/latest/reference/user_files.html>
- [S20] cloud-init, `cloudinit/helpers.py`: <https://github.com/canonical/cloud-init/blob/main/cloudinit/helpers.py>
- [S21] cloud-init documentation, "Internal files": <https://docs.cloud-init.io/en/latest/development/internal_files.html>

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
