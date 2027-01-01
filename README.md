# Cloud Disk Explorer

Cloud Disk Explorer lets you look in a disk and copy files out of it **without a download of the disk**. It reads cloud
disks (Azure managed disks and VHD blobs, Amazon EBS snapshots, Google Cloud snapshots) where they are, and it reads disk
images and archives on your computer. It gets only the parts that it needs, and it never writes to the evidence.

Use it from the command line (`cdexp`) or in your browser (`cdexp gui`).

**Documentation:** [docs.clouddiskexplorer.app](https://docs.clouddiskexplorer.app) has the guides, and
[api.clouddiskexplorer.app](https://api.clouddiskexplorer.app) describes the HTTP API.

> [!NOTE]
> This is version 0.1, in early development. [Known limits](docs/user-guide/cli.md#limits) tells you what it cannot do.
>
> These pages describe the newest code, of 31 December 2026. Version 0.1.1 is older and does not have all of it.
> [Which version to install](docs/user-guide/install.md#which-version-to-install) tells you more.

## Start

| You want to | Read |
|---|---|
| Install it | [Mac](docs/user-guide/install-mac.md), [Linux](docs/user-guide/install-linux.md) or [Windows](docs/user-guide/install-windows.md) |
| Try it with a practice image, without a cloud account | [First steps](docs/user-guide/first-steps.md) |
| Open a disk in the cloud | [Azure: get a SAS URL](docs/azure/access-and-snapshots.md), [Amazon EBS snapshots](docs/user-guide/aws-snapshots.md), [Google Cloud snapshots](docs/user-guide/gcp-snapshots.md) |
| Open an image or an archive | [What you can open](docs/user-guide/disk-formats.md) |
| See the usual commands | [Common commands](docs/user-guide/common-commands.md) |
| Use the graphical interface | [Graphical interface](docs/user-guide/gui.md) |

## Install

```sh
git clone https://github.com/AtomicGaryBusey/CloudDiskExplorer.git && cd CloudDiskExplorer
python -m venv .venv
.venv/bin/pip install --only-binary :all: --require-hashes -r requirements.lock      # Windows: .venv\Scripts\pip
.venv/bin/pip install --no-deps -e .
```

Cloud Disk Explorer supports Python 3.11 to 3.14. It is not on PyPI. [Install](docs/user-guide/install.md) gives the steps
for each system, and the tested versions.

## Examine evidence

| You want to | Read |
|---|---|
| Copy the important files for a first look | [Triage collections](docs/user-guide/triage-collections.md) |
| Examine Windows volumes | [NTFS and ReFS](docs/user-guide/ntfs-and-refs.md) |
| Examine a Mac | [Evidence on a Mac](docs/user-guide/mac-evidence.md) |
| Open a BitLocker, LUKS or FileVault volume | [Encrypted volumes](docs/user-guide/encrypted-volumes.md) |
| Open a RAID array or a storage pool | [Volumes on more than one disk](docs/user-guide/multi-disk-volumes.md) |
| Explain what touches the evidence | [Evidence handling](docs/forensics/evidence-handling.md) |
| Sign your results | [Hashes and seals](docs/user-guide/hashes-and-seals.md) |

> [!WARNING]
> Before you open evidence, read [Hostile evidence](docs/user-guide/hostile-evidence.md). A disk image can contain an
> attack on the program that reads it.

## More information

- [The index of the pages](docs/README.md) and [the command line](docs/user-guide/cli.md)
- [How cdexp reads a disk](docs/user-guide/how-it-reads.md), and why it is fast
- [Release notes](docs/release-notes/index.md), and [what is planned or known to be missing](TODO.md)
- For security teams: [how to detect or block cdexp](docs/detecting-cdexp.md)
- To report a security problem: [SECURITY.md](SECURITY.md)

## Credits and acknowledgements

Cloud Disk Explorer stands on other people's work.

- [Credits](CREDITS.md): the code it runs on, the formats and specifications, the research, the forensic test images and their
  authors, and the tools.
- [Upstream issues](UPSTREAM_ISSUES.md): the bugs that we found in other projects and reported to them.

## Independence and trademarks

Cloud Disk Explorer is an independent open-source project. It is **not affiliated with, endorsed by,
sponsored by or supported by Microsoft, Amazon or Google**. It uses their public APIs, SDKs, command-line
tools and documentation only as any of their customers may, to read disks in cloud accounts that its user
is authorized to access: the Azure CLI and Azure Storage REST API, the AWS SDK for Python (Boto3), the
Amazon EBS direct APIs and AWS CLI sign-in, and the Google Cloud CLI and Compute Engine. It is likewise
independent of Fox-IT, whose dissect libraries it runs on, and of every other project it credits.

Microsoft, Azure, Windows, BitLocker and Fluent are trademarks of the Microsoft group of companies.
Amazon Web Services, AWS and Amazon EBS are trademarks of Amazon.com, Inc. or its affiliates. Google
Cloud and Compute Engine are trademarks of Google LLC. Other names belong to their owners.

The same statement is shown by `cdexp about` and in the GUI's **About** box (`cdexp/about.py`).

## Accessibility

[The accessibility statement](ACCESSIBILITY.md) says what has been checked, what does not work yet, and how to report a barrier.

## License

AGPL-3.0-or-later; see [LICENSE](LICENSE). The dissect libraries it builds on are AGPL-3.0 as well.
Bundled GUI components keep their own licenses ([THIRD_PARTY_NOTICES.txt](cdexp/gui/static/THIRD_PARTY_NOTICES.txt)).
