# Guest artifacts

A cloud can act on a virtual machine from outside it: run a command, run a script at startup or make an account. The guest
disk keeps a record of this. Read the page for the cloud of your disk:

| Cloud | Page | Sets of `cdexp collect` |
|---|---|---|
| Azure | [Azure guest artifacts](azure-artifacts.md) | `azure-windows`, `azure-linux` |
| Amazon Web Services | [AWS guest artifacts](aws-artifacts.md) | `aws-windows`, `aws-linux` |
| Google Cloud | [Google Cloud guest artifacts](gcp-artifacts.md) | `gcp-windows`, `gcp-linux` |

A disk image does not always tell you which cloud it came from. Thus, the default sets include the sets of all three clouds:

```sh
cdexp collect web01 -o ./case42
cdexp collect --list --verbose
```

The first command collects the files. The second command shows each path that the sets contain.

## Checked on real guests

This table shows what `cdexp collect` found on four VMs in October 2026. Use it as an example of what you can expect.

| Guest | What ran | What the set found |
|---|---|---|
| Amazon Linux 2023 on EC2 | User data; one Run Command (`AWS-RunShellScript`) | The command's `_script.sh`, `stdout` and `stderr` under `/var/lib/amazon/ssm/<instance-id>/document/orchestration/<command-id>/`; the user data in `/var/lib/cloud/instances/<instance-id>/user-data.txt` and its output in `cloud-init-output.log`; the SSM logs, configuration, registration key and identity; Instance Connect's scripts and its hook in `sshd_config` |
| Windows Server 2022 on EC2 | User data (EC2Launch v2); one Run Command (`AWS-RunPowerShellScript`) | The command's `_script.ps1` and output; two more orchestrations from AWS's own image build (`RunSysprep`), under another instance ID; the user data as run (`EC2Launch<n>/UserScript.ps1`) with `output.tmp` and `err.tmp`; `agent-config.yml`, EC2Launch's log, state and `sysprep/unattend.xml`; the SSM logs and registration key |
| Debian 12 on Compute Engine | A startup script; one `ssh-keys` entry in instance metadata | The account the agent made, in `/var/lib/google/google_users`, and `google_sudoers` (its `authorized_keys` is in the `linux` set); the guest agent's configuration and state; the script's output in the journal (`google_metadata_script_runner`). The script itself was gone |
| Windows Server 2022 on Compute Engine | A startup script (`windows-startup-script-ps1`) | The script's output in `Application.evtx`; the metadata server's mTLS client key and certificate; the guest agent's state; Google's sysprep files and Windows' sysprep logs; SYSTEM's gcloud configuration and OS Config folder; a script left in `C:\Windows\SystemTemp\metadata-scripts*` by Google's image build. Our script was deleted after it ran and left no MFT record |
