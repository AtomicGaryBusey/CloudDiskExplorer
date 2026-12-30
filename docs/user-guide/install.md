# Install

Cloud Disk Explorer is not on PyPI. Install it from a copy of its repository, or from a numbered release (see [Install a numbered release](#install-a-numbered-release)).

Cloud Disk Explorer supports Python 3.11 to 3.14. It does not support Python 3.15 at this time
([docs/platforms.md](../platforms.md)). If you can, use Python 3.12.12 or newer, or 3.13.6 or newer. The `tarfile` module
of these versions reads a damaged tar header correctly ([docs/platforms.md](../platforms.md)). The repository includes
the completed GUI. Node is necessary only to change the GUI ([frontend/README.md](../../frontend/README.md)).

```sh
git clone https://github.com/AtomicGaryBusey/CloudDiskExplorer.git && cd CloudDiskExplorer
python -m venv .venv
# Windows: .venv\Scripts\pip
.venv/bin/pip install --only-binary :all: --require-hashes -r requirements.lock
.venv/bin/pip install --no-deps -e .
```

These commands install the same versions that the tests of the stable builds use:

- The lock file gives one version of each package, and `pip` compares the SHA-256 of the package with the file.
- The commands also install the optional extras. `requirements-test.lock` adds the test tools.
- `pip` uses wheels only. Thus, it does not compile a package on your computer. If a platform has no wheel for a package,
  a marker tells `pip` not to install that package.
- The tests of each stable build do these same steps in a new virtual environment (the `install` step of `tools/ci.py`).
  We also did a test of `requirements-test.lock` on Windows 11 x64 and ARM64 (2026-12-02 and 03).

The next step on Windows is [Install on Windows](install-windows.md): it tells you which other items to install.

The `cdexp` command is then in `.venv/bin`. Activate the virtual environment, or type that path.

Then run `cdexp doctor`. It examines the Python build, the libraries, the extras, and the other programs that cdexp can use
(7-Zip, unrar, PhotoRec). For each missing item, it tells you what you cannot do. To see which extras have packages for
each platform, read [docs/platforms.md](../platforms.md).

## Without the lock files

Without the lock files, `pip` or `uv` installs the newest version of each dependency. The tests of the stable builds do not
use those versions. (`tools/ci.py` tries them and reports the result, but that result does not stop a stable build.)

```sh
# or: python -m venv .venv
uv venv
# or: .venv/bin/pip install -e .   (Windows: .venv\Scripts\pip)
uv pip install -e .
# optional extras: aws, apple, yara, mail, zstd, gzip, postgres
uv pip install -e ".[aws,apple]"
```

## Tested platforms

We do tests of cdexp on macOS 27 (Apple silicon), Windows 11 (x64 and ARM64) and Ubuntu 24.04 (ARM64). On Ubuntu 24.04
(x64), one full test run was successful, for release 0.1.1. We did no tests on other types of Linux or on Windows 10.

On an Intel Mac, you cannot install with the lock files, because one library in them has no build for that computer. You can
install without the lock files. `pip` then uses an old version of that library, which its developers no longer correct. We
tried this with Intel code on an Apple silicon Mac, but not on an Intel Mac ([docs/platforms.md](../platforms.md)).

## Install a numbered release

For the work on a case, install a numbered release:

- The tag and the checksum file of a release are signed. [Releases](../releasing.md) tells you how to check them.
- The lock file gives the hash of each dependency.
- The release notes tell you which validated functions changed after the last release.

## The two commands

The installation adds two commands. `CloudDiskExplorer` with no arguments opens the graphical interface. `cdexp` is the
short name, and the examples in this documentation use it.

An older version of the program had the name `azvhd`. The first time that you run `cdexp`, it moves the data that
`azvhd` saved.
