# Install on Mac

We test Cloud Disk Explorer on macOS 27 ARM64 (Apple silicon). For a Mac with an Intel processor, read
[Intel Macs](#intel-macs) first.

## 1. Get the tools

Git and Python 3.11 to 3.14 are necessary. With [Homebrew](https://brew.sh), install them with this command:

```sh
brew install git python@3.14
```

If you have a different Python, look at its version with `python3 --version`. The Python that comes with the developer
tools of Apple can be too old.

## 2. Install Cloud Disk Explorer

These commands install the newest code. For casework, install a release: after the `cd` command, type `git checkout v0.1.2`.
[Update](update.md) tells you how to examine the signature of a release.

```sh
git clone https://github.com/AtomicGaryBusey/CloudDiskExplorer.git
cd CloudDiskExplorer
python3.14 -m venv .venv
.venv/bin/pip install --only-binary :all: --require-hashes -r requirements.lock
.venv/bin/pip install --no-deps -e .
```

If your Python has a different version, type its name in place of `python3.14`.

## 3. Start it

```sh
. .venv/bin/activate
cdexp doctor
```

The first command lets you type `cdexp` in this terminal. Do it again in each new terminal, from the `CloudDiskExplorer`
folder.

`cdexp doctor` examines the installation. `MISSING` is not an error: the line below it tells you what you cannot do without
that part.

To open the graphical interface, type `cdexp gui`. To try the program with a practice image, read
[First steps](first-steps.md).

## Optional programs

| Program | What it is for | How to install it |
|---|---|---|
| PhotoRec | `cdexp carve`, which finds deleted files by their contents | `brew install testdisk` |
| 7-Zip | Archives with unusual compression | `brew install sevenzip` |
| unrar | Archives with RAR 7 compression, and very old RAR archives | Get it from [RARLAB](https://www.rarlab.com/rar_add.htm), and put it in a folder on the PATH |
| The command-line tool of your cloud | Disks in Azure, AWS or Google Cloud | Read the instructions of your cloud for `az`, `aws` or `gcloud` |

## Update to the newest code

For casework, do not use these commands. Go from one release to the next as [Update](update.md) tells you.

```sh
git pull
.venv/bin/pip install --only-binary :all: --require-hashes -r requirements.lock
.venv/bin/pip install --no-deps -e .
```

## Intel Macs

You cannot use the lock file on an Intel Mac, because the `cryptography` package has no new version for these computers. In step 2,
replace the two `pip` commands with this one:

```sh
.venv/bin/pip install -e ".[aws,apple]"
```

> [!WARNING]
> On an Intel Mac, you get an old version of `cryptography` that gets no more security corrections. If you can, use a
> different computer for evidence that you do not trust.

We tried this only with Intel code on an Apple silicon Mac, and not on an Intel Mac.
