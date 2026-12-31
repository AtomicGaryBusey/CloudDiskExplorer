# AWS guest artifacts

EC2 instances record what AWS's control plane did inside the guest, for example a command sent through AWS Systems
Manager Run Command, or a user data script. `cdexp collect` gathers these files with the `aws-windows` and `aws-linux` targets. For the other clouds, see
[Guest artifacts](guest-artifacts.md).

The paths come from the vendors' documentation and from their agents' source code (on GitHub; the source list below gives
each file). A path marked *inferred* follows from the cited code but is not spelled out by the vendor. Last checked
2026-10-16, against the sources and on real guests ([Checked on real guests](guest-artifacts.md#checked-on-real-guests)).

> [!WARNING]
> Many of these files hold secrets: AWS CLI keys, SSM's own credentials, and admin passwords in EC2Launch configuration. Handle the output as you would a registry hive.

## Windows (`aws-windows`)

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

## Linux (`aws-linux`)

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

## Correlating with the control plane

Guest files show *what ran*. The cloud's audit log shows *who* asked for it. CloudTrail records `SendCommand`,
`StartSession` and `SendSSHPublicKey`. Match them to the guest files by time
and by command or session ID.

## Collection

```sh
cdexp collect web01 -o ./case42                    # NTFS: the Windows sets of the three clouds
cdexp collect app01 -o ./case42 -t aws-linux --dry-run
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
