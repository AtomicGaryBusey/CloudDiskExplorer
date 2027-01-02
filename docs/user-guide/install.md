# Install

Select your system. Each page has all the steps, from the necessary tools to the first check.

| System | Page | What we tested |
|---|---|---|
| Mac | [Install on Mac](install-mac.md) | macOS 27 ARM64 (Apple silicon) |
| Linux | [Install on Linux](install-linux.md) | Ubuntu 24.04 on ARM64 and x64 |
| Windows | [Install on Windows](install-windows.md) | Windows 11 on x64 and ARM64 |

Other versions of these systems can operate correctly, but we did not test them.

## What is necessary

- **Python 3.11 to 3.14.** We recommend 3.14, the newest version that operates. Python 3.15 is not possible at this time.
  If you use an older version, use 3.12.12 or newer, or 3.13.6 or newer: these read damaged tar archives better.
- **Git,** to get the program. Cloud Disk Explorer is not on PyPI.
- **Your browser,** for the graphical interface.

A cloud account is necessary only for disks in that cloud.

## Which version to install

| You want to | Install |
|---|---|
| Try the program | The newest code, as the page for your system shows |
| Work on a case | A numbered release. Its files are signed, so you can make sure that they are correct. Read [Releases](../releasing.md) |

[Release notes](../release-notes/index.md) tells you what changed in each version. [Update](update.md) tells you how to go to
a newer one safely.

**These pages describe version 0.1.2, of 1 January 2027.** Version 0.1.1 is older. For example, it does not have
**Carve pictures…** in the graphical interface. To see which version you have, type `cdexp --version`.

## Optional parts

The usual steps install all the optional parts that are available for your system. They use a lock file: a list with the
exact version and the hash of each package.

If you do not want all the parts, or if a package in the lock file is not available for your system, install without the
lock file. Then you get the newest version of each package. We do not test all of these versions together.

```sh
# only the necessary parts
.venv/bin/pip install -e .
# or with the parts that you select
.venv/bin/pip install -e ".[aws,apple]"
```

On Windows, type `.venv\Scripts\pip` in place of `.venv/bin/pip`.

| Part | What it is for |
|---|---|
| `aws` | Amazon EBS snapshots |
| `apple` | HFS+ and APFS volumes, and some DMG files |
| `mail` | Outlook mail files (PST and OST) |
| `yara` | YARA rules |
| `zstd` | Zstandard archives, if your Python is older than 3.14 |
| `gzip` | Large `.gz` and `.tar.gz` files open faster the second time |
| `postgres` | Hash sets in a PostgreSQL database |

## The names of the command

`cdexp` and `CloudDiskExplorer` are the same program. `CloudDiskExplorer` with no arguments opens the graphical interface.
This documentation uses `cdexp`.
