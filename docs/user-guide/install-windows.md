# Install on Windows

We test Cloud Disk Explorer on Windows 11, on x64 and ARM64. We did not test Windows 10.

Use PowerShell for all the commands on this page. Do not use Git Bash: it changes paths such as `/` before cdexp gets them.

## 1. Get the tools

Git and Python 3.11 to 3.14 are necessary. We recommend that you also install NanaZip, a version of 7-Zip that cdexp finds
automatically. cdexp uses it for archives with unusual compression.

On x64, type these commands:

```powershell
winget install --id Git.Git
winget install --id Python.Python.3.14
winget install M2Team.NanaZip
```

On ARM64, type these commands:

```powershell
winget install --id Git.Git
winget install --id Python.Python.3.14 --architecture arm64
winget install M2Team.NanaZip
```

Then open a new PowerShell window.

## 2. Install Cloud Disk Explorer

These commands install the newest code. For casework, install a release: after the `cd` command, type `git checkout v0.1.2`.
[Update](update.md) tells you how to examine the signature of a release.

```powershell
git clone https://github.com/AtomicGaryBusey/CloudDiskExplorer.git
cd CloudDiskExplorer
py -3.14 -m venv .venv
.venv\Scripts\pip install --only-binary :all: --require-hashes -r requirements.lock
.venv\Scripts\pip install --no-deps -e .
```

## 3. Start it

```powershell
Set-Alias cdexp "$PWD\.venv\Scripts\cdexp.exe"
cdexp doctor
```

The first command lets you type `cdexp` in this window. Do it again in each new window, from the `CloudDiskExplorer`
folder.

`cdexp doctor` examines the installation. `MISSING` is not an error: the line below it tells you what you cannot do without
that part.

To open the graphical interface, type `cdexp gui`. To try the program with a practice image, read
[First steps](first-steps.md).

## Where to keep your data

Keep the cache, the settings and your case folders on an NTFS drive. FAT and exFAT drives have no access lists. Thus, cdexp
does not save private data there, and all users of the computer can read the files that you export to them.

Long paths are not a problem. It is not necessary to change a setting of Windows.

## Optional programs

| Program | What it is for | How to install it |
|---|---|---|
| PhotoRec | `cdexp carve`, which finds deleted files by their contents | `winget install CGSecurity.TestDisk` |
| UnRAR | Archives with RAR 7 compression, and very old RAR archives | Get "UnRAR for Windows" from [RARLAB](https://www.rarlab.com/rar_add.htm), and put `unrar.exe` in a folder on the PATH |
| The command-line tool of your cloud | Disks in Azure, AWS or Google Cloud | Read the instructions of your cloud for `az`, `aws` or `gcloud` |

PhotoRec and UnRAR have only x64 versions. On ARM64, Windows runs them with its x64 emulation.

## Update to the newest code

For casework, do not use these commands. Go from one release to the next as [Update](update.md) tells you.

```powershell
git pull
.venv\Scripts\pip install --only-binary :all: --require-hashes -r requirements.lock
.venv\Scripts\pip install --no-deps -e .
```

## Windows on ARM64

**Use the Python from python.org,** as step 1 does. The Python that `uv` installs calculates hashes more than three times
slower on ARM64. Thus, it is also slower to unlock an encrypted volume.

Four packages have no version for Windows on ARM64. The installation does not include them:

| Package | What you cannot do, or what is slower |
|---|---|
| `awscrt` | You cannot use the credentials from `aws login`. Profiles, single sign-on and environment variables operate correctly |
| `lzfse` | Files with LZFSE compression, in DMGs and on APFS, open much more slowly |
| `indexed-gzip` | Large `.gz` files do not open faster the second time |
| `psycopg-binary` | For hash sets in PostgreSQL, you must supply the `libpq` library |
