# Triage collections

`cdexp collect` copies a set of important files from a volume, for a first look at a computer. It writes the same hashes and
the same manifest as [`cp`](cli.md#cp).

```sh
# show the sets and the paths that they contain
cdexp collect --list --verbose
# show the files that it finds, and copy nothing
cdexp collect web01 --dry-run
# copy them
cdexp collect web01 -o ./case42
```

In the graphical interface, open the **Analyze** menu and select **Collect…**. You can select the sets, see the files
first, or copy them into a folder. Read [Analyzing a volume](gui.md#analyzing-a-volume).

## The sets

| Target | Contents |
|---|---|
| `windows` | `$MFT`, `$LogFile`, `$UsnJrnl:$J`, registry hives (system and per-user), event logs, Prefetch, SRUM, Amcache, scheduled tasks, WMI repository, PowerShell history, browser history, Recycle Bin, DPAPI keys |
| `azure-windows` | Guest agent logs and goal state, extension settings and status, **scripts run through Run Command and Custom Script**, `CustomData.bin`, `unattend.xml` |
| `linux` | `/var/log`, accounts, sudoers, cron, systemd units, SSH configuration and keys, shell histories, `/tmp` |
| `azure-linux` | waagent goal state and `ovf-env.xml`, extension settings, status and downloaded scripts, cloud-init |
| `macos` | Unified logs and other logs, crash reports, FSEvents, install history, accounts and groups, sudoers, SSH configuration and keys, network and Wi-Fi settings, launchd jobs, login and background items, cron, configuration profiles, privacy grants (TCC), usage (KnowledgeC, Biome), notifications, recent items, Finder and Dock settings, download sources (quarantine), the history of Safari, Chrome, Edge, Brave, Vivaldi, Opera and Firefox, every `.DS_Store` file, shell histories, the Trash |
| `aws-windows`, `aws-linux` | SSM Agent logs, **scripts run through Run Command** with their output, Session Manager transcripts, EC2Launch and EC2Config (Windows), user data, cloud-init and EC2 Instance Connect (Linux), CloudWatch agent, AWS CLI credentials |
| `gcp-windows`, `gcp-linux` | Guest agent configuration and state, accounts made from `ssh-keys` and OS Login (Linux), startup scripts and their output, OS Config, Ops Agent, gcloud credentials |

To see what each item of the `macos` set shows, read [Evidence on a Mac](mac-evidence.md).

## The default sets

| Volume | Sets that `collect` uses |
|---|---|
| Windows (NTFS, FAT, ReFS) | `windows`, and the Windows sets of the three clouds |
| Linux | `linux`, and the Linux sets of the three clouds |
| Mac (APFS, HFS+) | `macos` |

Some Macs have a system volume and a separate Data volume. The files of the users are on the Data volume. Thus, use the
Data volume or the merged volume, for example `-v "1:apfs0+apfs4"`.

## More information

- [collect](cli.md#collect) in the command-line guide
- [Guest artifacts](../forensics/guest-artifacts.md) gives the source of each path in their sets.
- [Azure artifacts](../forensics/azure-artifacts.md) tells you what the files of the Azure agent show.
