# Evidence on a Mac

These commands read the evidence on the volumes of a Mac. To open the disk or a backup of it, read
[Apple disks and images](apple-disks.md) first.

`cdexp collect` on the Data volume copies a set of files for triage. We examined the paths on macOS 27, but not that of Opera. Some are for earlier versions. The set contains:

- the unified logs and FSEvents
- accounts, launchd items and login items
- TCC, KnowledgeC and Biome
- quarantine events, and the source of each download
- the browser history and the shell history
- the `.DS_Store` files.

The set does not contain the data of Apple Mail, Messages and Spotlight. These are large, and Mail and Messages are very
private. If you want them, copy them with `cdexp cp -r`.

| Question | Command | What it reads |
|---|---|---|
| Which computer is this? | [`system`](cli.md#system) | The version and build, and the times of the setup and the installation |
| Who uses it? | [`accounts`](cli.md#accounts) | Each account with its groups, and the times of its creation and its password. Never its hash |
| Which networks did it use? | [`network`](cli.md#network) | Network services, MAC addresses, DHCP leases and remembered Wi-Fi networks |
| Which apps have access to private data? | [`tcc`](cli.md#tcc) | The privacy permissions in TCC.db: Full Disk Access, camera, microphone, Automation and others, with the decoded code requirement of each one |
| What occurred, and when? | [`unified-log`](cli.md#unified-log) | The unified logs, as `log show` prints them, also with the LZBITMAP compression of macOS 27 |
| Which files changed? | [`fsevents`](cli.md#fsevents) | The history in `/.fseventsd`: the names of deleted files, new names, and changes of permissions and extended attributes |
| What starts automatically? | [`persistence`](cli.md#persistence) | launchd daemons and agents with their recorded state (disabled, allowed, last run), login items, the records of removed jobs, and login hooks |
| What was installed? | [`installs`](cli.md#installs) | Updates, packages, App Store apps and security data, with the receipt of each package. With `--files`, the files that each package installed, compared with the volume. With `--check`, also their checksums |
| What did a user open? | [`recent`](cli.md#recent) | Recent apps, documents, servers and folders, and the volumes that the Finder sidebar remembers |
| Which items were in a folder? | [`ds-store`](cli.md#ds-store) | The `.DS_Store` files of the Finder. They contain the names of items that a person deleted or moved, their folder before the Trash, and earlier records |
| What does Spotlight know? | [`spotlight`](cli.md#spotlight) | The type of each file, its dates, last use, number of uses and download source, also for deleted files |
| Where did a download come from? | [`quarantine`](cli.md#quarantine) | The quarantine and where-from attributes, together with the events of the user |
| Which apps did the user use? | [`biome`](cli.md#biome) | The Biome streams: apps in use, web use, Safari visits, menu items, and each other stream, decoded |

To search the contents of files, use [`grep`](cli.md#grep) (text, bytes or regular expressions) or [`yara`](cli.md#yara) (YARA
rules).

In the graphical interface, open the **Analyze** menu of the Data volume and select **Collect…**. Read
[Analyzing a volume](gui.md#analyzing-a-volume).

## Limits to know

- `recent` reads the bookmark of each item. It does not open the item that the bookmark points to.
- `spotlight` compares the paths of its records with the inodes of the volume.
- [How we tested the readers](how-we-tested.md) gives the evidence for these results.
