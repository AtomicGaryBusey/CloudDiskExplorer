# Install on Linux

We test Cloud Disk Explorer on Ubuntu 24.04, on ARM64 and x64. For other distributions, read
[Other distributions](#other-distributions).

## 1. Get the tools

Git and Python 3.11 to 3.14 are necessary. On Ubuntu and Debian, Python cannot make a virtual environment without the
`python3-venv` package:

```sh
sudo apt install git python3 python3-venv
```

Look at the version of Python with `python3 --version`.

## 2. Install Cloud Disk Explorer

These commands install the newest code. For casework, install a release: after the `cd` command, type `git checkout v0.1.2`.
[Update](update.md) tells you how to examine the signature of a release.

```sh
git clone https://github.com/AtomicGaryBusey/CloudDiskExplorer.git
cd CloudDiskExplorer
python3 -m venv .venv
.venv/bin/pip install --only-binary :all: --require-hashes -r requirements.lock
.venv/bin/pip install --no-deps -e .
```

## 3. Start it

```sh
. .venv/bin/activate
cdexp doctor
```

The first command lets you type `cdexp` in this terminal. Do it again in each new terminal, from the `CloudDiskExplorer`
folder.

`cdexp doctor` examines the installation. `MISSING` is not an error: the line below it tells you what you cannot do without
that part.

To open the graphical interface, type `cdexp gui`. If the computer has no screen, read [`cdexp gui`](cli.md#gui). To try
the program with a practice image, read [First steps](first-steps.md).

## Optional programs

The names of the packages are for Ubuntu.

| Program | What it is for | How to install it |
|---|---|---|
| PhotoRec | `cdexp carve`, which finds deleted files by their contents | `sudo apt install testdisk` |
| bsdtar | Archives with unusual compression | `sudo apt install libarchive-tools` |
| unrar | Archives with RAR 7 compression, and very old RAR archives | `sudo apt install unrar` |
| OpenZFS | ZFS dRAID pools only | `sudo apt install zfsutils-linux` |
| The command-line tool of your cloud | Disks in Azure, AWS or Google Cloud | Read the instructions of your cloud for `az`, `aws` or `gcloud` |

## Update to the newest code

For casework, do not use these commands. Go from one release to the next as [Update](update.md) tells you.

```sh
git pull
.venv/bin/pip install --only-binary :all: --require-hashes -r requirements.lock
.venv/bin/pip install --no-deps -e .
```

## Other distributions

We did not test other distributions. These things are necessary:

- **Python 3.11 to 3.14.** If your distribution has an older Python, [uv](https://docs.astral.sh/uv/) can install a newer
  one. In step 2, use `uv venv --seed --python 3.14` in place of `python3 -m venv .venv`.
- **glibc 2.28 or newer.** Alpine Linux uses musl, and the YARA package has no version for musl. Thus, you cannot use the
  lock file there. Read [Optional parts](install.md#optional-parts), and do not select `yara`. We never tested Cloud Disk
  Explorer on Alpine Linux.
