# Testing Cloud Disk Explorer

Cloud Disk Explorer has two kinds of tests:

- **Automated tests** in `tests/`, run with pytest. They need no network access and no cloud
  account. A local HTTP server stands in for a SAS URL; a stub EBS client stands in for AWS; a local copy
  of the reader VM's block server and a fake tunnel stand in for Google Cloud.
- **Cloud integration checks**: real VMs and snapshots seeded with known files and read with Cloud Disk
  Explorer, then the extracted files are verified against checksums recorded on the VM. These are run by
  hand, on Azure, AWS and Google Cloud ([Cloud integration checks](#cloud-integration-checks)).

## Running the tests

Set up a development environment (see [CONTRIBUTING.md](../CONTRIBUTING.md)):

```sh
uv venv .venv
uv pip install --python .venv/bin/python -e '.[dev]'
.venv/bin/pytest
```

Useful variants:

```sh
.venv/bin/pytest -q                      # quiet
.venv/bin/pytest tests/test_gui.py       # one file
.venv/bin/pytest -k ticket               # tests whose name matches
.venv/bin/pytest -x                      # stop at the first failure
```

pytest is configured in `pyproject.toml` (`testpaths = ["tests"]`). On macOS, with the `[dev]` extra
installed (it includes boto3, lzfse, libfshfs, dissect.apfs, zstandard and indexed_gzip), the suite collects
632 tests and reports `627 passed, 5 skipped` (as of 2026-10-14). By 2026-10-30 the suite had grown to 2,650 tests
(`2629 passed, 20 skipped` plus one failure fixed that day), taking 16½ minutes on an M3 MacBook Air.

**Disk and memory.** A full run unpacks its fixtures under pytest's temporary directory: on macOS that peaked at
**70 GB** (2026-10-30), so check free space first and pass `--basetemp` on a volume with room, or split the run by
test file (the heavy ones — `test_dedup.py`, `test_refs_*.py`, `test_vhdx.py`, `test_history.py`, `test_spaces*.py`
— alone). The fixtures are mostly zeros and are written with holes; on Windows that needs the destination marked
sparse (`cdexp/sparse.py`, used by the unpackers since 2026-10-30) — before that, NTFS allocated every hole and a run
reached 93 GB at 65%. A Windows 11 run on a 31 GB machine was also stopped at 79% for low memory (2026-10-30, cause
not yet pinned to a test); run file by file there and watch memory. A passed test's `tmp_path` is removed when
the test ends (`tmp_path_retention_policy = "failed"`), after conftest.py has closed the disks and indexes it opened:
Windows cannot delete an open file, and pytest ignores the failure, so closing them after the removal (as before
2026-11-25) left the folder on disk there. Module-scoped images are removed by their fixture
(`fixturecopy.remove`, which warns for each folder that stays); session-scoped ones stay to the end of the run, and
with your own `--basetemp` after it (5.0 GB on the Mac, 2026-11-25).

**Black-box tests.** `tests/blackbox` (161 tests, about 90 s and 5 GB of temporary space) was written from the
published requirements and the user documentation only, by an AI agent told not to read the code or the developers'
tests. Its README says how, what it read, and what that independence is not. It runs cdexp only as a program. When
you change cdexp, do not edit these tests to fit: if one fails, decide whether the program or the documentation is
wrong, and fix that, as was done for its six findings (2026-11-22). Each test names the requirements it checks in
its docstring, and `cdexp validation` cites it by them.

**Validation reports.** `cdexp validation --run --output-dir DIR` runs only the tests cited by each function's
requirements (52 test functions, about 25 s on an M3 MacBook Air, 2026-11-22). It writes the reports described in
[the CLI guide](user-guide/cli.md#validation). A test that knows its ground truth records it with
`validation.record(record_property, what, expected, found)`, and the report turns that into false positive and
negative counts. A test cited there must keep its name; `tests/test_validation.py` checks that every cited test
exists.

**Reproducibility.** `cdexp reproduce --output FILE` runs its 29 probes in about 7 s (M3 MacBook Air). Run it on
each platform with the same commit and compare the results with `cdexp reproduce --compare` (see
[platforms.md](platforms.md#reproducibility)).

### Platform notes

How Cloud Disk Explorer itself differs per platform, and the helpers the tests use to check the same thing on
each (`tests/portable.py`), are in [platforms.md](platforms.md).

Three fixtures provide real disk images:

- `multi_fs_image` (ext4, XFS and NTFS) and `luks_image` (LUKS2) are decompressed from committed
  files, so their tests run on every platform with no extra tools.
- The FAT images (`fat_image` and the FAT disks of `test_archives.py`, `test_cloud_targets.py`,
  `test_fat_names.py` and `test_pcap.py`) were built at test time with macOS `hdiutil`, so their 33 tests
  were skipped elsewhere. Since 2026-10-30 they are committed (`tests/fixtures/fat*.img.gz`, made by
  `make-fat-images.sh` on macOS) and run on every platform.

Five skips are expected everywhere: `test_planner_index_matches_plain_walk[ntfs]`, because NTFS has no
directory-walk builder to compare against; `test_every_file_from_aws` in `test_ebs.py`, which runs only
with `CDEXP_AWS_SNAPSHOT` set (see [AWS](#aws)); `test_real_lzx_cabinet_over_https` in `test_archives.py`,
which runs only with `CDEXP_NETWORK_TESTS=1`; and `test_extract_never_writes_outside_its_folder` in
`test_refs_reader.py` for two of its three volumes (one is enough). `ppmd.7z` in `test_archives.py` is
also skipped when neither bsdtar nor 7-Zip is installed.

`test_linux_tools.py` compares cdexp's readers of login records and dpkg's database with `utmpdump`, `last`, `lastlog`
and `dpkg-query` on files it makes from fixed seeds; each of its four parts is skipped where its tool is missing (all
of them off Linux). `CDEXP_LINUX_TOOLS_SEEDS=2000` runs 2,000 seeds of each part, in under a minute.

`test_archive_tools.py` compares the archive readers with the files that `tar`, `bsdtar`, `cpio`, `zip`, `7z`, `gzip`,
`bzip2`, `xz` and `zstd` made the archives from, and what it reads of archives cut short at generated places with what
`bsdtar`, `7z`, `gzip`, `bzip2` (and `bzip2recover`), `xz` and `zstd` give of them; each part is skipped where its tool is missing (all of them off Linux).
`CDEXP_ARCHIVE_TOOLS_SEEDS=100` runs 100 seeds of each part, in about eight minutes.

On Windows 11 (x64, 2026-12-03: 34 skips in a whole run, ARM64 alike), every skip is one of these, and none is a
check that could be written to run there:

- the platform has no such thing: FIFOs (2), macOS's `F_PUNCHHOLE`, `libcompression` and `mkbom`/`lsbom`, a
  folder removed while a file in it is open (`test_blob`), POSIX modes (black box), and, without Developer Mode,
  a symbolic link to a file (4; folder links are made as junctions and run; a machine with Developer Mode runs all);
- data or services kept off the repository: `CDEXP_TEST_POSTGRES` (4, a Postgres server), `CDEXP_AWS_SNAPSHOT`,
  `CDEXP_AD1_LOCAL` (2) and `CDEXP_FTK_LOCAL` (2), the local libewf export of the L01s (2; their by-URL check runs
  with `CDEXP_NETWORK_TESTS=1`), and the AFF4 reference images (9) without `CDEXP_NETWORK_TESTS=1`;
- the expected-everywhere skips above.

On Linux ARM64 (Ubuntu 24.04, Python 3.14.6, 14dd905b, 2026-12-11) a throwaway `postgres:16-alpine` container,
published on 127.0.0.1 only, with the client's password in a private PGPASSFILE rather than the URL: 7 passed, 0
skipped, then the container and its volume removed. The Postgres tests run on Windows too, given a server (x64, 2026-12-03, at 8e563fe4: `test_hashset_pg.py` 6 passed,
0 skipped, psycopg 3.3.9's binary wheel on CPython 3.13). No installer, service or administrator is needed: EDB's
portable binaries zip (`postgresql-16.16-1-windows-x64-binaries.zip`; `bin`, `lib` and `share` are enough), then

```
initdb -D DATA -U pgadmin --pwfile PWFILE -A scram-sha-256 -E UTF8 --locale=C      (then delete PWFILE)
pg_ctl -D DATA -l server.log -w -o "-p 54316 -c listen_addresses=127.0.0.1" start
```

a login role and a database for the tests, `CDEXP_TEST_POSTGRES=postgresql://ROLE@127.0.0.1:54316/DB` and the
password in `PGPASSWORD` for the pytest process only; `pg_ctl stop -m fast` and delete `DATA` after. Started from a
Python script, send `pg_ctl start`'s output to a file or `DEVNULL`: with it captured through a pipe, `pg_ctl` never
returns on Windows, because the server inherits the pipe's handles.

On Windows ARM64 the server can be the official `postgres:17` image in Docker, which has an arm64 build, published on
`127.0.0.1` only, with the administrator's password given as a file (`POSTGRES_PASSWORD_FILE`) and
`--auth-host=scram-sha-256`; the client needs a libpq built for ARM64 (docs/platforms.md, "The `[postgres]` extra on
Windows on Arm"). With both, `tests/test_hashset_pg.py` passed 6 of 6 there (2026-12-04, at 4c4a164a), its first run
on that platform. The client's password is best left to libpq's own password file (`%APPDATA%\postgresql\pgpass.conf`
on Windows, `~/.pgpass` elsewhere), in a folder private to the user, so that no URL or environment variable holds it.

`tests/test_dmg.py` is skipped as a whole when `libfshfs-python` or `dissect.apfs` is missing (without `lzfse`, LZFSE is decoded in Python and three tests that need the package itself skip)
(the `[apple]` extra). Some fixtures can only be rebuilt on macOS (`make-dmg.sh`, the `mac` part of
`make-optical.sh`) or in Docker; they are committed, so the tests themselves run anywhere.

## The examiner's own folders

Every test runs with configuration and cache folders of its own (`tests/conftest.py`, `_own_folders`): cdexp's
`cli.CONFIG` and `cli.CACHE`, and `CDEXP_CONFIG` and `CDEXP_CACHE` for the processes it starts. A run that changes the
real `~/.config/clouddiskexplorer/sources.json` fails at its end. Before 2026-12-03 a test that did not ask for
folders used the real ones: CI runs left three test disks (`r`, `w`, `p`) saved there on macOS and Windows.

## Files left open

A test that leaves a file or a SQLite connection open fails. `pyproject.toml` makes `ResourceWarning` an error
(and pytest's wrapper for one raised while an object is freed), and `tests/conftest.py` collects garbage as each
test ends, so the failure is that test's own: a file dropped without a reference fails the test where it was
dropped, one caught in a reference cycle errors at that test's teardown, and what a module's fixture opened is
reported at the module's last test. On Windows an open file cannot be deleted, so a leak there leaves a test's
temporary folder behind. Before 2026-12-03 these were warnings, counted, and attributed to whichever test the
collector happened to run in: the first Windows CI run named two tests that leak nothing.

To see where an object was opened, run the one test with `PYTHONTRACEMALLOC=25`. Things to know when a test fails
so: sqlite3's `with connect(...) as db:` commits and does not close (use `contextlib.closing`); an archive member
that an external tool unpacked is a temporary file (close it, or open it in a `with`); a module-scoped fixture is
outside the per-test `close_opened`, so it closes what it opens after its `yield`.

## Published datasets read where they are

NIST CFReDS' graphic file carving images are not in this repository, and need not be on the machine either.
`tests/test_carve.py::test_published_graphic_carving_images` (validation's carve-4) takes them:

- from `CDEXP_CARVING_IMAGES`, a folder holding `images/` and `graphic-src/`, when it is set (`tools/ci.py` sets it
  when `~/.local/share/cdexp-research/cfreds-carving/images-all` is there); or
- with `CDEXP_NETWORK_TESTS=1`, from NIST's server: `cdexp cp URL MEMBER...` reads the seven images, their logs and
  the 40 source pictures out of NIST's two bzip2 tar archives, and each is checked against the size and SHA-256
  in `tests/fixtures/cfreds-carving.json` (taken from copies checked against NIST's published MD5 and SHA-1). They
  are kept in `CDEXP_CARVING_CACHE` (default: `cdexp-cfreds-carving` in the temporary folder), 2.2 GB, so they
  are read once per machine; a file there that does not match is read again.

Without either, the seven cases skip and say both ways. The archives are bzip2, which cdexp reads by its blocks
(an index of each block's bit offset and decoded size, built in one pass and saved in the cache): the 40 pictures
come out of their 233 MB archive in 17 s on an M3 (259 s before the index, when every member was decompressed from
the archive's start), and one 137 MB image out of the 1.5 GB archive in 32 s, the index's own pass included.
`cdexp carve 'inner:URL#/images/NAME.dd'` reads an image inside the archive with no copy kept at all: 5 s once the
index is there (over ten minutes before).

The AFF4 Canonical Reference Images (Evimetry, github.com/aff4/ReferenceImages; no licence, so not copied here) are
taken the same way by `tests/test_aff4.py`'s 9 reference tests: from `CDEXP_AFF4_REFERENCE` when it names a folder
holding them, or with `CDEXP_NETWORK_TESTS=1` fetched from the repository at a pinned commit, each file checked
against `tests/fixtures/aff4-reference.json` and kept in `CDEXP_AFF4_CACHE` (default: `cdexp-aff4-reference` in
the temporary folder), 25 MB.

Digital Corpora's two L01s of an iPhone (2012 National Gallery DC scenario) are taken the same way by
`tests/test_l01.py::test_the_published_l01s_read_as_libewf_exports_them`: fetched with `CDEXP_NETWORK_TESTS=1`
(37 MB, `CDEXP_L01_CACHE`), each checked by SHA-256, then every file's bytes and every folder compared with what
libewf's `ewfexport -f files` wrote for them, through a digest of the sorted (path, SHA-256) lines kept in
`tests/fixtures/l01-ngdc.json` (9,219 and 13,867 files). The fuller check against libewf's export itself, file by
file, still runs where `tests/fixtures/get-l01-ngdc.sh` has made it.

First run over HTTPS, on Windows 11 ARM64 from a home connection (1abbf1b9, 2026-12-03): the whole fetch (both
archives' index, 14 image members and 40 pictures, each checked) 538 s, then each case 3 to 9 s; all seven passed
with PhotoRec 7.3-WIP. By hand there, `cdexp carve "inner:https://cfreds-archive.nist.gov/FileCarvingTestReport/
graphic-images.tbz2#/images/graphic-basic_1305121231.dd"` took 403 s cold (the archive's 1.5 GB is read once, for
the index's pass) and 19 s warm, with 47 files carved both times and no copy of the image kept.

## Local CI

`tools/ci.py run` is the project's continuous integration, run on this machine (the owner's decision, 2026-11-25:
no GitHub CI). One command runs every check a change should pass, and keeps a record of each run:

```
.venv/bin/python tools/ci.py run            # about an hour on the Mac
.venv/bin/python tools/ci.py run --skip sweep
.venv/bin/python tools/ci.py run --jobs 5      # the suite's parts all at once (opt-in, per machine)
.venv/bin/python tools/ci.py last           # the last run's summary
```

The environment must have this checkout installed, not another one: the black-box tests start `python -m cdexp` in other
folders. In a second worktree, make an environment of its own. `ci.py` does not start without it.

1. **The suite**, in four parts and the black-box tests, each part with its own temporary folder deleted after it.
   The test files are dealt by the latest earlier run's test times (its `suite-N.xml`), heaviest first to the part
   with the least time so far, so the parts take about as long as each other; the files that unpack the most are
   spread, two at most to a part, so each part's disk peak stays about one heavy file's. Without an earlier run's
   times, they are dealt round-robin by name (which put the two slowest files in part 1: 59% of its time on Linux).
   `--jobs N` runs N parts at once; the default, 1, runs them one after the other, and each machine opts in (the
   owner's choice, 2026-12-03, with 3 serial and 3 parallel runs compared on Linux first: there, about 7 minutes for
   the parts instead of 28). The parts share the disk: with `--jobs`, the 30 GiB floor below is shared too. A file or connection a test leaves
   open fails that test (see "Files left open", below). A part is stopped when free disk falls under 30 GiB.
2. **Every validation report** (`cdexp validation --run`), compared with the last run's (`--compare`).
3. **The GUI sweep** at both window sizes, as two whole sweeps at the same time (one per size, each with its own test
   disks, GUI server, configuration and cache, so they share nothing; `CDEXP_SWEEP_SERIAL=1` runs them one after the
   other on a machine short of memory). Each sweep sets up its own disks, so the 24 setup checks appear once per size:
   488 in all (on the Mac, 536 s against 1,043 s one after the other). Its contact sheets are kept with the run, in
   `sweep/SIZE`, and each size's log as `sweep-SIZE.log`. A sweep whose log gains no line for 20 minutes is stopped as
   hung, with the Playwright driver and browsers it started, and the run says so (`stalled` in `summary.json`): the
   Mac's sweep of 2026-12-13 sat seven hours on idle browsers, Playwright's own timeouts never firing.

Each run is a folder in `~/.local/share/cdexp-ci` named by its time and commit (`-dirty` when the tree had
uncommitted changes), with the logs, the reports, the sheets and `summary.json`; the last 20 are kept. The exit
status is 0 only when every step ran and passed. A release runs the validation reports again on its own commit
(docs/releasing.md); this is the check between releases.

## Fixtures

Defined in `tests/conftest.py`, plus a few per-file fixtures.

| Fixture | Scope | What it provides |
|---|---|---|
| `range_server` | function | A function `serve(path) -> url`. It starts a local `ThreadingHTTPServer` on `127.0.0.1` that serves the file with HTTP `Range` support: `HEAD` returns `Content-Length` and an `ETag`; `GET` requires a `Range: bytes=START-END` header and returns `206`. The URL has a fake SAS query, `?sv=test&sig=SECRET`, so tests can assert that `SECRET` never appears in output, logs, manifests or API responses. `serve.handler.requests_seen` records the requested ranges. The server does not implement Get Page Ranges, so `allocated` is `None` unless a test sets it. |
| `fat_image` | session | `tests/fixtures/fat32-test.img.gz` decompressed: a 40 MB disk image with an MBR and one FAT32 partition, holding `/Windows/System32/hello.txt` (`hello from fat\n`) and `/big.bin` (3 MiB + 123 seeded random bytes). Made on macOS by `tests/fixtures/make-fat-images.sh` (`hdiutil create -fs "MS-DOS FAT32" -layout MBRSPUD`, filled, converted to raw), which also makes the FAT images of `test_archives.py`, `test_cloud_targets.py`, `test_fat_names.py` and `test_pcap.py`. The script zeroes the free space and the leftovers of macOS's `._` files, so nothing of the Mac that made them is in the images. |
| `multi_fs_image` (`test_filesystems.py`) | session | `tests/fixtures/multi-fs.img.gz` decompressed to a temporary file. See [The multi-filesystem fixture](#the-multi-filesystem-fixture). |
| `luks_image` (`test_encryption.py`, `test_gui.py`) | session | `tests/fixtures/luks2.img.gz` decompressed to a temporary file. See [The LUKS fixture](#the-luks-fixture). |
| `luks_disk` (`test_gui.py`) | function | Adds `luks_image`, served through `range_server`, to the GUI server as disk `enc` |
| `env` (defined in 19 test files, among them `test_cli.py`, `test_gui.py` and `test_regressions.py`) | function | Points `cli.CACHE` and `cli.CONFIG` at a temporary directory, so tests never touch your real configuration or cache. |
| `fake` (`test_azure.py`) | function | Replaces `azure.az` with `FakeAz`, which records every call and returns canned JSON. `fake.writes()` lists the calls that would change Azure (`create`, `grant-access`, `revoke-access`, `delete`). |
| `server` (`test_gui.py`) | function | A GUI server on a random port in a background thread, with a `Client` that sends the token and Host header, records every response body, and asserts on every response that there is no `Access-Control-Allow-Origin` header and that `/api` responses have `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. |

### The multi-filesystem fixture

`tests/fixtures/multi-fs.img.gz` is a GPT disk image with three partitions:

| Volume label | Filesystem | Size | Notes |
|---|---|---|---|
| `0` | ext4 (4 KiB blocks) | 32 MiB | Populated with `mkfs.ext4 -d`; `/deleted.txt` removed afterwards with `debugfs` |
| `1` | XFS | 320 MiB | Four 80 MiB allocation groups, populated from a proto file |
| `2` | NTFS | 32 MiB | Populated through `ntfs-3g`; `known.txt:Zone.Identifier` stream; `/deleted.txt` deleted |

Each filesystem holds the same tree: `/known.txt`, `/random-1M.bin` (1 MiB + 17 bytes, seeded),
`/dir1/dir2/nested.txt`, 300 files in `/dir1` (a directory that spans several blocks), an empty
directory, and `/ünïcødé-名前.txt`. `tests/fixtures/manifest.json` lists the SHA-256 of every file
(`files`), the deleted path (`deleted`) and the alternate data stream (`ads`).

The image and manifest are committed, so running the tests needs no Docker. To rebuild them (for
example to add content), run from the repository root:

```sh
docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-images.sh
```

`--privileged` is needed to mount NTFS through FUSE. The script installs `e2fsprogs`, `xfsprogs`,
`ntfs-3g` and `fdisk` in the container, builds each filesystem image, assembles the GPT disk with
`sfdisk` and `dd`, and writes `multi-fs.img.gz` and `manifest.json` to `tests/fixtures/`. Commit
both together.

Because FAT stores some names as upper-case 8.3 names, tests look names up case-insensitively in
listings (for example `hello.txt` may be listed as `HELLO.TXT`) and then use the listed name.

### The LUKS fixture

`tests/fixtures/luks2.img.gz` is a 6 MiB LUKS2 volume with no partition table (volume `0`). It was
made with `cryptsetup luksFormat --type luks2` (PBKDF2 with 1000 iterations, so tests are fast) and
the passphrase `azvhd-test-passphrase`. Its data segment starts at 1 MiB, and it holds an ext4
filesystem (1 KiB blocks) with `luks-known.txt` and `sub/random.bin` (300,000 random bytes).
`tests/fixtures/luks2.sha256` lists their SHA-256.

To rebuild it, run from the repository root (Docker with dm-crypt is needed, hence
`--privileged`):

```sh
docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-luks.sh
```

The script writes `luks2.img.gz` and `luks2.sha256`. Commit both together. BitLocker has no
image fixture: it is covered by `test_fvefix.py` and by the Azure integration checks.

### Other fixtures

Most are built by a script next to them: in Docker (`--privileged`, for loop mounts), or on macOS with
`hdiutil` (`make-dmg.sh`, `make-floppy.sh`, the `mac` part of `make-optical.sh`). The Windows-made ones come
from seed scripts in `tests/azure/` run on Windows VMs. Some are upstream test files kept unchanged
(libarchive, libmspack, zip.js and retrocompressor; each folder has a README and the licence). The fixtures
made here record the view of the operating system or tool that made them (sizes and SHA-256 values) as
ground truth:

| Fixture | Script | Contents | Tests |
|---|---|---|---|
| `ntfs-logfile.vhd.xz`, `ntfs-logfile.json` | `tests/azure/make-ntfs-logfile.ps1` (Azure VM) | A 128 MiB NTFS volume Windows made, with eleven file operations on `/log` 1.5 s apart (create, append, rename, move, delete, a non-resident file, an attribute change), all still in its `$LogFile`; the UTC time after each step | `test_logfile.py` |
| `ntfs-longnames.vhd.xz`, `ntfs-longnames.json` | `make-ntfs-longnames.ps1` (Windows, elevated: diskpart; written by the Windows 11 ARM64 session, run in the Parallels VM) | Names Windows writes only through `\\?\`: two 255-unit names (Cyrillic, 510 UTF-8 bytes; ASCII), a trailing dot, a trailing space, a leaf whose export passes 260 characters, a folder named CON | `test_ntfs_longnames.py` |
| `ntfs-traps.img.gz`, `ntfs-traps.json` | `make-ntfs-traps.sh` | An ntfs-3g volume with what Windows refuses to create: case-only name differences, Win32-illegal names, 1,101 hard links, colon names | `test_ntfs_traps.py` |
| `vhdx-dynamic/fixed/dirty.vhdx.xz`, `vhd-dynamic.vhd.xz` | `make-vhdx.sh` (qemu-img and qemu-io in Docker, from `refs-2019.vhd.xz`) | The ReFS 2019 disk as a dynamic VHDX (1 MiB blocks), a fixed VHDX, a dynamic VHD, and a dynamic VHDX whose header names an unreplayed log entry (made from a real qemu log entry, see the script) | `test_vhdx.py` |
| `registry-dirty-win11.tar.xz` | `tests/azure/make-registry-hives.py` on Windows 11 build 26200, x64 | Three hives with their logs, read from the clusters while Windows had them loaded: log entries that follow the hive, entries that do not and are newer, and entries that do not and hold nothing newer; what Windows shows of each (keys, times, values' SHA-256). The base blocks' GUIDs held the machine's network address and were made up | `test_registry.py` |
| `registry-turns-win11.tar.xz` | `tests/azure/make-registry-turns.py` on Windows 11 build 26200, x64 | Seven hives, each with two logs in both orders, where a log was started again: what Windows shows of each. The pages are Windows' own; the logs were put together from them, and the base blocks' GUIDs were made up | `test_registry.py` |
| `spaces-mirror.tar.xz` | `tests/azure/seed-spaces-mirror.ps1` on Windows Server 2022 (four VHDX files pooled inside Windows) | A two-way mirror (1 column, 256 KiB), a two-way mirror (2 columns, 64 KiB) and a parity space (3 columns), NTFS with 42 files each; the manifest (files' SHA-256, `Get-PhysicalExtent` sizes, columns, copies and disks; host-bearing fields removed) | `test_spaces.py` |
| `spaces-spcache.tar.xz` | `tests/fixtures/make-spcache-windows.ps1` on Windows 11 build 26300 (Parallels VM) | A 3-column parity space with the default 1 GiB write-back cache (SPCACHE), NTFS and 35 stamped files, 46 chunks of them in the cache only; Windows' SHA-256 of every file (`manifest.csv`), `Get-PhysicalExtent` | `test_spaces.py` |
| `spaces-runs.tar.xz` | `tests/fixtures/make-spaces-runs-windows.ps1` on Windows 11 build 26300 (Parallels VM) | One pool: a fixed parity space split in two extent runs and a thin one (NTFS, Windows' hashes), a fixed raw space of two runs and a thin raw one with stamped 4 KiB blocks written to the disk (Windows' read-back hashes) | `test_spaces.py` |
| `spaces-moved.tar.xz` | `tests/fixtures/make-spaces-moved-windows.ps1` on Windows 11 build 26300 (Parallels VM), run once per stage | A fixed and a thin parity space (NTFS) whose member was pulled, written degraded, and repaired onto a new disk; the lost disk still listed (`repaired-*`) and removed (`removed-*`); the pulled disk as it was pulled; Windows' hashes at each stage | `test_spaces.py` |
| `spaces-runs-mirror.tar.xz` | `tests/fixtures/make-spaces-runs-mirror-windows.ps1` on Windows 11 build 26300 (Parallels VM) | One pool: a fixed two-way mirror and a fixed 3-column simple space, each in two extent runs, and a thin one of each, filled, emptied, trimmed and refilled; NTFS, Windows' SHA-256 of every file (`manifest-NAME.csv`), `Get-PhysicalExtent`, allocated sizes | `test_spaces.py` |
| `spaces-spcache-4k.tar.xz` | `tests/fixtures/make-spcache-4k-windows.ps1` on Windows 11 build 26300 (Parallels VM) | One pool of 4 KiB-sector members: a fixed 3-column parity space and a fixed two-way mirror, each with the default 1 GiB write-back cache and NTFS; a file pushed out of the cache and then overwritten in part; Windows' SHA-256 of every file (`manifest-NAME.csv`), `Get-PhysicalExtent` | `test_spaces.py` |
| `spaces-2025-wrap.tar.xz` | `tests/azure/seed-spaces-2025.ps1 -Stage wrap` on Windows Server 2025 (Azure VM) | A raw 3-column parity space whose write-back cache log wrapped twice (3,000 stamped 4 KiB writes into distinct chunks; checkpoints, destaging); Windows' read-back hash of every block | `test_spaces.py` |
| `spaces-2025-stale.tar.xz` | `tests/azure/seed-spaces-2025.ps1 -Stage stale` on Windows Server 2025 (Azure VM) | A parity space (NTFS) with one member detached while files were written (`away-*`: that member as detached, the others after the writes) and after it was attached again (`returned-*`); Windows' hashes at both points | `test_spaces.py` |
| `spaces-2022-logwrap.tar.xz` | `tests/azure/seed-spaces-2025.ps1 -Stage logwrap-small` on Windows Server 2022 (Azure VM) | A raw 3-column parity space with a 64 MB SPACELOG cache whose log went round three times (3,000 writes of 64 KiB, then 500 of them again); Windows' read-back hash of each | `test_spaces.py` |
| `spaces-2022-cut.tar.xz` | `tests/azure/seed-spaces-2025.ps1 -Stage cut` on Windows Server 2022 (Azure VM) | Two raw 4 GiB parity spaces (Cached, Bare), stamped writes logged as Windows completed them, then the system crashed: the members as the crash left them, and each block's stamp as Windows read it after recovering | `test_spaces.py` |
| `spaces-2025-regen.tar.xz` | `-Stage regen` on Windows Server 2025 (Azure VM) | A raw parity space whose member m1 was away while 6,144 writes were made, came back, and the system crashed at 17% of its regeneration; the read-back as above | `test_spaces.py` |
| `spaces-2025-repair.tar.xz` | `-Stage rebuild` on Windows Server 2025 (Azure VM) | The same with m1 retired and the space repaired onto a fourth member, crashed at 11% of the repair (four members); the read-back as above | `test_spaces.py` |
| `doc-textutil-table.doc` | `textutil -convert doc` on macOS 27, from an HTML file (UTF-8) with two paragraphs, a 2x2 table and non-ASCII text | A Word 97-2003 document in one UTF-16 piece, with table cell and row marks: `doc-meta`'s `text_preview` for a `.doc` (`tests/test_wordtext.py`) |
| `spaces-mirror-regen.tar.xz` | `tests/fixtures/make-spaces-mirror-repair-windows.ps1 -Stage regen` on Windows 11 build 26300 (Parallels VM) | A raw 2 GiB two-way mirror space (one column, three members) with m1 detached while it was written again, then attached; the members copied from a VSS shadow copy taken while Windows brought m1 up to date (m1's copy stale, a new one being regenerated), stamped writes logged as Windows completed them, and the log of a writer kept running during the repair, as the shadow copy held it | `test_spaces.py` |
| `spaces-mirror-rebuild.tar.xz` | `... -Stage rebuild` (as above) | The same, but m1 retired and the space repaired onto a fourth member, imaged at 24% (the write-back cache's copies still marked) | `test_spaces.py` |
| `spaces-2025-dual8.tar.xz`, `spaces-2025-dual9.tar.xz`, `spaces-2025-dual10.tar.xz` | `tests/azure/seed-spaces-2025.ps1 -Stage dual8` / `dual9` / `dual10` on Windows Server 2025 (Azure VM) | Clean dual-parity spaces of 8, 9 and 10 columns (6 to 8 data units), NTFS, 12 files; Windows' hashes. Windows gave each a write-back cache though asked for none | `test_spaces.py` |
| `spaces-2025-dual7.tar.xz`, `spaces-2025-lrc11.tar.xz` | `tests/azure/seed-spaces-2025.ps1 -Stage stale7` / `-Stage stale11` on Windows Server 2025 (Azure VM) | The stale-member scenario on a 7-column dual-parity space and an 11-column LRC space (seven and eleven members): `away-*` with m1 as detached, `returned-*` after it came back; Windows' hashes at both points. Their write-back caches are striped over two columns | `test_spaces.py` |
| `refs-efs.vhd.xz`, `refs-devdrive.vhdx.xz`, `refs-2025-efs.json` | `tests/azure/seed-refs-compress.ps1` on Windows Server 2025 | A ReFS 3.14 volume with EFS-encrypted files (two incompressible files' clusters zeroed afterwards, as the JSON says) and a Dev Drive in a VHDX whose last file is only in the log; Windows' hashes and the EFS export hashes | `test_refs_efs.py` |
| `refs-upgrade/stage0-formatted.vhd.xz`, `stage1-remounted.vhd.xz`, `stage2-upgraded.vhd.xz`, `log-2019.json`, `log-2025.json` | `tests/azure/seed-refs-upgrade.ps1` on Windows Server 2019, then 2025 (Azure VMs; the disk moved between them) | One 2 GiB ReFS volume in a dynamic VHD, copied after formatting (3.4), after a remount on 2019, and after Server 2025 mounted it (upgraded to 3.14); Windows' log of each step (UTC times, `fsutil fsinfo refsinfo`, the ReFS event of the 2025 mount) and the copies' SHA-256 | `test_refs_upgrade.py` |
| `refs-2012r2.vhd.xz`, `refs-2012r2.json.xz` | `tests/azure/seed-refs.ps1` in a Windows Server 2012 R2 guest (`tests/azure/refs1x/`: nested Hyper-V in Azure, from an ISO) | ReFS 1.2, 64 KiB clusters, the usual seed (no hard links or block clones on 1.2), and Windows' manifest | `test_refs_upgrade.py` | The upgrade fixtures: Windows' hashes; the creation time fixed and the last-mount time following each mount (against Windows' log and event); the backup of the volume information rewritten on each mount; the upgrade reported as one note, not as a damaged backup boot record; the files written at each stage |
| `test_refs1x.py` |
| `vhds-server2022.tar.xz`, `vhds-server2025.tar.xz` and their `.json` | `tests/azure/seed-vhd-set.ps1` on Windows Server 2022 and 2025 (Azure VMs, nested Hyper-V, Failover-Clustering installed for the shared VHDX filter) | Sets with checkpoints: the set and its `.avhdx` files just after the first checkpoint, and after the second and more writes (two snapshots); Windows' view of the set (`Get-VHDSet`, `Get-VHDSnapshot`), the files' SHA-256 and the set files' SHA-256 after every step | `test_vhdx.py` |
| `vhds-win11.tar.xz`, `vhds-win11.json` | `tests/azure/seed-vhd-set.ps1` on the same Windows 11 VM | `set.vhds` from New-VHD and the `.avhdx` it names, NTFS written through Mount-VHD of the set; Windows' SHA-256 of the files and of both files of the set. Checkpoints were not made: Windows 11 cannot share the set's disk (the manifest's `checkpoints` has Hyper-V's refusal) | `test_vhdx.py` |
| `avhdx-win11.tar.xz`, `avhdx-win11.json` | `tests/azure/seed-hyperv-checkpoints.ps1` on Windows 11 Pro ARM64 (the owner's Parallels VM, Hyper-V enabled, nested virtualization on) | base.vhdx (NTFS) and the two `.avhdx` files of two Checkpoint-VM checkpoints, each written to through Mount-VHD; Windows' SHA-256 of every file at each step and of each disk | `test_vhdx.py` |
| `vhdx-windows.tar.xz` | `tests/azure/seed-vhdx.ps1` on Windows Server 2022 (diskpart and the VirtDisk API) | Dynamic, differencing (two deep), fixed and 4 KiB-sector VHDX, a dynamic VHD and a differencing one, a copy of a VHDX taken while attached, and Windows' manifest of every layer's files | `test_vhdx.py`, `test_logfile.py` (its LFS 2.0 log) |
| `dedup-{2012r2,2016,2019,2022,2025}.vhd.xz` and their `.json` | `tests/azure/seed-dedup.ps1` on Windows Server 2012 R2, 2016, 2019, 2022 and 2025 (Azure VMs; 2012 R2 from the HPC Pack image), then `zero-free-clusters.py` | 1 GiB NTFS volumes Windows deduplicated: random, copied, edited, text and repeated files, a file under the minimum size, one optimized again after an edit, one written to after the last optimization (partly recalled); Windows' SHA-256 of every file after each step | `test_dedup.py` |
| `dedup-orphans-{2012r2,2016,2019,2022,2025}.vhd.xz` and their `.json` | `tests/azure/seed-dedup-orphans.ps1` on Windows Server 2012 R2, 2016, 2019, 2022 and 2025 (Azure VMs), then `zero-free-clusters.py` | 1 GiB NTFS volumes with dedup's schedules disabled, so garbage collection never ran: three files deleted and one rewritten after optimization, their streams still in the chunk store and in Windows' delete log; Windows' SHA-256 of every file before and after | `test_dedup.py` |
| `dedup-recall-{2012r2,2016,2019,2022,2025}.vhd.xz` and their `.json` | `tests/azure/seed-dedup-recall.ps1` on Windows Server 2012 R2, 2016, 2019, 2022 and 2025 (Azure VMs), then `zero-free-clusters.py` | 5 GiB NTFS volumes, schedules off: a 300 MiB file written to after optimization at 20 MiB and 200 MiB (recall bitmap pages past the first, in the `COW` file), a 3 GiB file (three stream references on 2016 and 2019, a three-segment stream map on 2012 R2; on 2019, 2022 and 2025 also written to at 2.5 GiB), all of one random 1 MiB block so the chunk store is small; Windows' hashes before and after the writes | `test_dedup.py` |
| `history.vhd.gz`, `history.json` | `tests/azure/seed-history.ps1` on Windows Server 2022, then `zero-free-clusters.py` | An NTFS volume Windows made with a 1 MiB change journal and two Volume Shadow Copies taken between bursts of activity: the live journal and log have forgotten the first files, the shadow copies have not. An API time change between the copies | `test_history.py` (stitching rules, and a SetMace-style forgery seen only with `--history`) |
| `timecheck.vhd.gz`, `timecheck.json` | `tests/azure/seed-timecheck.ps1` on Windows Server 2022, then `zero-free-clusters.py` | A small NTFS volume that Windows made, with real `$I30` index buffers, change journal and `$LogFile`; an API-timestomped file, a tunneled file, and targets that the test rewrites in the MFT as SetMace does | `test_timecheck.py` |
| `ntfs-meta.img.gz`, `ntfs-meta.json` | `make-ntfs-meta.sh` | An ntfs-3g volume with native-API metadata: extended attributes on a file and a directory, an object ID with birth IDs, hand-set 8.3 names, a domain-user owner, file slack | `test_ntfs_meta.py` (CLI and GUI; TxF on a synthetic record) |
| `ntfs-slack.img.gz`, `ntfs-slack.json` | `make-ntfs-slack.sh` | An ntfs-3g volume whose `/big` held 300 files, then had 40 deleted, 10 renamed and 5 moved to `/other`: their old entries are in `/big`'s `$I30` slack, and `/big`'s MFT record slack holds names from before its index grew out of the record | `test_indexslack.py` (`index-slack`, `stat` sequence and record slack, `cat --record-slack`) |
| `ntfs-tricks.img.gz`, `ntfs-tricks.json` | `make-ntfs-tricks.sh` | An ntfs-3g volume with the on-disk results of SEC Consult's NTFS tricks: `...`/`. .`/`.. `/`b ` directories, streams on directories, on `...`, on `test. .` and on the root, stream names with `<>"*?\|` and `..`, `file` / `file. .` twins, links named `...` | `test_ntfs_tricks.py` (CLI and GUI) |
| `wof/` | captured from Windows | `WofCompressedData` streams (XPRESS 4K, LZX) with Windows' hashes | `test_wof.py` |
| `prealloc-xfs.img.gz`, `prealloc-ext4.img.gz`, `prealloc.json` | `make-prealloc.sh` | `fallocate` over blocks of deleted files: an all-unwritten file, a partly written one, and one with a hole, an unwritten extent, then data | `test_prealloc.py` |
| `exfat.img.gz`, `exfat.json` | `make-exfat.sh` | 310 files: long and Unicode names, a 300-entry directory over several clusters, interleaved fragmented files, a file extended without writing, a recoverable deleted file | `test_exfat.py` |
| `emoji.img.gz`, `emoji.json` | `make-emoji.sh` (Docker) | ext4, XFS, NTFS, exFAT and FAT32 with emoji names (single, a ZWJ family, a skin tone, VS16, a flag, an emoji folder, a 60-emoji name), each file holding its own name; a lone UTF-16 surrogate patched into an NTFS name; non-UTF-8 bytes in an ext4/XFS name | `test_emoji.py` |
| `floppy-1440.img.gz`, `floppy-720.img.gz` | `make-floppy.sh` (macOS) | Raw sector dumps of a 1.44 MB and a 720 KB FAT12 floppy (no partition table, label FLOPPY): long names, a non-ASCII name, a 216 KB file over many clusters | `test_floppy.py` (CLI layers and the GUI API) |
| `refs-2019.vhd.xz`, `refs-2022.vhd.xz`, `refs-2025.vhd.xz` and their `.json.xz` manifests | `tests/azure/seed-refs.ps1` on Windows Server 2019, 2022 and 2025 (Azure VMs; launched with `tests/azure/launch-task.py`) | 2 GiB ReFS 3.4, 3.7 and 3.14 volumes (4 KiB clusters; a 64 KiB-cluster one is kept out of git, see the research log): small, large, fragmented, sparse, extended, block-cloned and integrity-stream files, named streams, hard links, symbolic links and a junction, 2,000 files in one directory, 12 nested levels, API-set times, Unicode names; deleted, renamed, moved and overwritten files. The manifest is what Windows saw | `test_refs_reader.py` |
| `optical-mac.iso.gz` | `make-optical.sh mac` (macOS, `hdiutil makehybrid`) | UDF + Joliet + ISO 9660; emoji stored as UTF-16 surrogate pairs | `test_optical.py` |
| `optical-xorriso.iso.gz`, `optical-udf.img.gz`, `optical-vat.img.gz` | `make-optical.sh linux` (Docker) | Rock Ridge + Joliet + ISO 9660 (xorriso); a UDF-only image written by the Linux driver (small files embedded in their file entries, a deleted file); an empty DVD-R file system from mkudffs (a virtual partition with a VAT) | `test_optical.py` |
| `udf-streams-win11-{201,250}.vhd.xz`, `udf-streams-win11.json` | `tests/azure/seed-udf-streams.ps1` on Windows 11 Pro (Parallels VM, `prlctl exec`) | 64 MiB disks, an MBR partition Windows formatted as UDF 2.01 and 2.50 (512-byte blocks; 2.50 with a metadata partition): alternate data streams on files, a directory and the root directory (UDF named streams), an empty one, one with a non-ASCII name, one removed again; Windows' SHA-256 of every stream | `test_optical.py` |
| `udf-grown.img.gz` | `make-udf-grown.sh` (Linux 6.8, udftools) | A 2 MB UDF volume with files that grew inside their last block, whose recorded lengths Linux left short |
| `optical-macfork.iso.gz` | `make-optical.sh macfork` (macOS, `hdiutil makehybrid -udf -udf-version 2.01`) | UDF with Macintosh resource forks (11 bytes and 300 KiB, the large one random from a seeded generator) kept as "*UDF Mac ResourceFork" extended attributes, and a file with Finder information but no fork | `test_optical.py` |
| `optical-macjoliet.iso.gz` | `make-optical.sh macjoliet` (macOS, `hdiutil makehybrid -iso -joliet`) | ISO 9660 and Joliet, with the Rock Ridge mark and no Rock Ridge names: Joliet must be volume `0` | `test_optical.py` |
| `optical-sparable.img.gz` | `make-optical.sh sparable` (Docker, `--privileged`), with `udf-spare-packets.py` | A CD-RW file system (sparable partition) from mkudffs, the test tree written by the Linux driver, then two packets moved to the spare area (the file set descriptor's and one inside `random.bin`), their old blocks overwritten with 0xEE; the build checks that the kernel reads every file the same through the sparing table | `test_optical.py` |
| `optical-session2.iso.gz` | `xorriso -as mkisofs -R -J -C 0,11700` (Docker) | A file system mastered for a second session starting at sector 11700 | `test_rawcd.py` (CD-Extra) |
| raw CD images (made at test time) | `make-rawcd.py` from `optical-xorriso.iso.gz` and `optical-session2.iso.gz` | BIN/CUE (single, mixed-mode, CD-XA), MDF/MDS (2448-byte sectors, DVD), NRG v1 and v2, CloneCD, CD-Extra as MDF/MDS, IMG/CCD, NRG (a CUEX and DAOX chunk per session) and a cue sheet with a FILE per track; sync, headers, EDC and P/Q parity per ECMA-130 | `test_rawcd.py` |
| `floppies/*` and `floppies/floppies.json` | `make-floppy-containers.py` (libdsk's dsktrans, dosfstools and mtools in Docker; our LZHUF encoder, checked by libdsk) | ImageDisk and Teledisk files of the 720 KB and 1.44 MB floppies written by libdsk; a Teledisk file with advanced compression; an ImageDisk file with a data-error, a deleted and an unavailable sector; a 160 KB DOS 1.x floppy without a BIOS parameter block | `test_floppy_containers.py` |
| `retro/*` and `retro/retro.json` | `make-retro-disks.py` (amitools' xdftool and rdbtool, VICE's c1541, dosfstools and mtools, Hatari's hmsa, in Docker) | Amiga OFS and FFS (directory cache, international names) disks with nested directories, a file over an extension block, protection bits and a deleted file; Amiga hard-disk files, bare and with an RDB and two partitions; Commodore 1541 (SEQ, PRG, a scratched file), 1571 (a file on both sides) and 1581 disks; an Atari ST disk and its MSA conversion | `test_retro_disks.py`: every file against the manifest, details, error bytes, damage refused, CLI and GUI |
| `archives/*` and `archives/archives.json` | `make-archives.py` (Python's zip and tar writers with fixed times; 7-Zip 26.04; gcab and GNU tar in Docker) | zip (deflate, stored, bzip2, LZMA, an NTFS times extra, a symlink, duplicate, `..`, absolute and drive-letter names, code page 437 and unflagged UTF-8 names, a self-extracting stub, an encrypted member), ustar/GNU/pax tar (long names, a hard link, a device, pax times) plain and in gzip, bzip2, xz and Zstandard, two concatenated gzip streams and two Zstandard frames, a GNU sparse tar, single .gz, .xz and .zst files, 7z (solid, non-solid, Deflate, Copy, BCJ + LZMA, PPMd, encrypted members and an encrypted file list), cab (MSZIP, stored) | `test_archives.py` |
| `archives/split/*` | `make-archives.py` (7-Zip `-v64k`, Info-ZIP `zip -s 64k`) | a 7z in four byte-split parts and a zip split into four parts, 200 KiB of random data plus a text file | `test_archives.py` |
| `wim-dism.tar.xz` | `make-wim.ps1`, run on Windows 11 (DISM) | WIM files of made-up files: stored, XPRESS, LZX, two images, one left after the other was deleted, a split set, a solid LZMS one, and what Windows said of each file (`wim-files.json`) |
| `wim-owners.wim`, `wim-owners.json` | `make-wim-owners.ps1`, run on Windows 11 as SYSTEM (DISM) | A WIM of eight made-up entries with different owners and access lists (denied, empty, none, audited, inherited), and Windows' own words for each (SDDL) |
| `archives/libarchive/rar[45]_*encrypted*.rar`, `cab_multi.p2.cab` | libarchive's test suite (BSD-2-Clause) | RAR 4 and 5 encrypted members, encrypted headers, solid and not (passwords `password`, `password2`); the second cabinet of a set | `test_archives.py` |
| `archives/libarchive/volumes/*` | libarchive's test suite (BSD-2-Clause) | RAR 5 solid volumes, RAR 4 compressed volumes, RAR 4 stored volumes (ten parts); `volumes.json` records each member's pieces and SHA-256 | `test_archives.py` |
| `archives/libarchive/*` | libarchive's own test suite, unchanged (BSD-2-Clause; see its README) | RAR 4 and 5 (stored, compressed, links, owners, Unicode names, encrypted headers, a multi-volume part), LZX cabinets, 7z coder chains (LZMA1 + BCJ/ARM, Deflate + Delta, BCJ2), malformed 7z and cab, self-extracting 7z and RAR 4/5 in Windows programs | `test_archives.py` |
| `archives/libmspack/*` | libmspack's and cabextract's test files, unchanged (LGPL-2.1; see its README) | A cabinet with one MSZIP, one LZX and one Quantum folder (the Quantum member decodes to the text and MD5 libmspack's test expects); crafted Quantum cabinets from three CVEs | `test_archives.py` |
| `archives/securezip/*` | zip.js's test data, unchanged (BSD-3-Clause; see its README); made with PKWARE's SecureZIP | PKWARE strong encryption: AES-256, -128 and -192 members, stored and Deflate64 members, a mixed archive, an encrypted central directory (password `lorem.txt`) | `test_archives.py` |
| `archives/ppmd-h-restarts.bin` | A benchmark encoder driving `rardec`'s PPMd model (see `test_ppmd_model_restarts`) | PPMd var.H data over 200 KB of text with a 1 MiB model, so the model fills and restarts; RAR's own test archives are too small for that | `test_archives.py` |
| `luks-detached.img.gz` | `make-luks-detached.sh` (Docker, `--privileged`) | An MBR disk: a FAT partition holding `/luks/header.img`, the detached LUKS2 header of the second partition, which has none of its own (as on Azure Disk Encryption's Linux OS disks); an ext4 file system with `luks-known.txt` inside | `test_diskcheck.py`, `test_gui_parity.py` |
| `ewf/*.E01`, `ewf/*.E02` | `ewfacquire` from libewf 20140817 (macOS), from `floppy-1440.img.gz`; the commands are in `ewf/README.md` | EnCase images of the 1.44 MB floppy with fictional case details: EnCase 6 with best compression (header2, digest and hash sections); FTK Imager and EnCase 6 uncompressed and split into two segment files (FTK's without a set GUID or digest); linen 6 with 4 KiB sectors and 256 KiB chunks. `ewfverify` passes on all four | `test_checksample.py` | `check-image --sample` and `--resume`: the choice of chunks fixed by the seed and spread; never said to verify; a damaged chunk inside and outside the sample; an interrupted run continued, reading only the rest; a changed or replaced image, another share or seed, a source that cannot show a change, and an unreadable progress file refused; Ex01, AFF4 block hashes; AFF and AFF4 without block hashes refused; the GUI API's options |
| `test_ewf.py` |
| `dmg-sparse.tar.xz`, `dmg-sparse.json` | `make-dmg-sparse.sh` (macOS, hdiutil) | An HFS+ sparse image in 4 KiB bands (band table over four headers), an APFS sparse image, an APFS sparse bundle in 1 MiB bands (most never written) and a UDZO image cut into four segments; the tree's SHA-256s and each whole disk's as macOS reads the attached image | `test_dmg.py` |
| `apfs-encrypted.tar.xz`, `apfs-encrypted.json` | `make-apfs-encrypted.sh` (macOS, hdiutil, diskutil) | An encrypted APFS volume macOS made (password `cdexp-test-only`, a hint), and the tree's SHA-256s as macOS read it | `test_dmg.py` |
| `apfs-snapshots.tar.xz`, `apfs-snapshots.json` | `make-apfs-snapshots.sh` (macOS as root with Full Disk Access, in a throwaway virtual Mac: tmutil, hdiutil) | A 40 MB APFS image whose volume has two Time Machine local snapshots macOS took, files changed, removed and added in between and after; what macOS read in each snapshot and the live volume | `test_dmg.py` |
| `apfs-clones.tar.xz`, `apfs-clones.json` | `make-apfs-clones.sh` (macOS, hdiutil, `cp -c`) | A 20 MB APFS image with a file, two clones of it (one changed in one block) and sparse files with holes before, between and after their data (one a clone); the SHA-256s macOS read | `test_apfsfix.py` |
| `apfs-times.tar.xz`, `apfs-times.json` | `make-apfs-times.sh` (macOS, hdiutil, osascript) | A 10 MB APFS image with files written, read, chmodded, renamed, moved, copied (`cp`, `cp -p`, `cp -c`, `ditto`, `tar`) and three with forged times (`touch -t`, Foundation's creation date, both); each file's four times to the nanosecond and its date added, as macOS reported them | `test_apfs_times.py`, GUI sweep |
| `apfs-compressed.tar.xz`, `apfs-compressed.json` | `make-apfs-compressed.sh` (macOS: hdiutil, libcompression, setxattr, chflags) | A 10 MB APFS image of four files compressed as afsctool writes them: LZVN and LZFSE, in the decmpfs attribute and in the resource fork, the LZVN fork's chunks followed by bytes with copies of the end opcode; each file's SHA-256 as macOS read it | `test_applecompress.py` |
| `parallels-bundle.tar.xz`, `parallels-bundle.json` | `make-parallels-bundle.sh` (macOS, Parallels Desktop: prl_disk_tool, prlctl) | A Parallels .hdd bundle of a 64 MB HFS+ disk, expanding, with two snapshots Parallels took (empty deltas); the disk's and files' SHA-256s and the snapshot tree | `test_parallels.py`, GUI sweep |
| `mac-xattrs.tar.xz`, `mac-xattrs.json` | `make-mac-xattrs.sh` (macOS, hdiutil, xattr, ditto) | The same tree on HFS+ and APFS with extended attributes, resource forks, compressed files and decmpfs attributes without the compressed flag; an HFS+ volume whose forks macOS scattered past eight extents; what `xattr -s` lists and the forks' SHA-256s | `test_dmg.py` |
| `hfs-catalog-overflow.tar.xz`, `hfs-catalog-overflow.json` | `make-hfs-catalog-overflow.sh` (macOS, hdiutil) | A 16 MB HFS+ volume macOS filled, fragmented and then filled with 6,000 names, so that its catalog (1,159 blocks) continues past the header's eight extents (317 blocks) in the extents overflow file; the names and contents as macOS listed and read them | `test_dmg.py` |
| `xattrs-ext4.img.xz`, `xattrs-ext2.img.xz`, `xattrs-xfs5.img.xz`, `xattrs-xfs4.img.xz`, `xattrs-linux.json.xz` | `make-linux-xattrs.sh` (Ubuntu 24.04 VM: setcap, setfacl, setxattr) | Extended attributes in every form ext and XFS keep them in, and Linux's own list of each file's (`tests/test_xattrs.py`) |
| `xattrs-btrfs.img.xz`, `xattrs-f2fs.img.xz`, `xattrs-erofs.img.xz`, `xattrs-more.json.xz` | `make-more-xattrs.sh` (Ubuntu 24.04 VM: setcap, setfacl, setxattr) | Extended attributes on Btrfs (a snapshot, two names of one hash), F2FS (in the inode, in a node) and EROFS (after the inode, shared), and Linux's own list of each file's |
| `ntfs-compressed.vhd.xz`, `ntfs-compressed.txt` | `make-ntfs-compressed.ps1` (Windows 11, build 26200) | NTFS with files that Windows compressed, some of whose last part takes as many bytes on the disk as the file has left, and each file's SHA-256 as Windows reads it |
| `xattrs-prefixes.img.xz`, `xattrs-prefixes.json` | `make-erofs-prefixes.sh` (Ubuntu 24.04 VM, erofs-utils 1.7.1) | EROFS with a table of long prefixes of attribute names, and the attributes as Linux lists them on the mounted image |
| `xfs-quota.img.xz`, `xfs-quota.json` | `make-xfs-quota.sh` (Ubuntu 24.04 VM, xfs_quota) | XFS with user, group and project quotas, and xfs_quota's report of them |
| `fscrypt-ext4.img.xz`, `fscrypt-ext4.json` | `make-fscrypt.sh` (Linux 6.8) | ext4 with folders that fscrypt encrypts: of one block, with an index, and one that ignores case; names, sizes and link targets as Linux showed them with and without the key, which is made up and in the script | `test_fscrypt.py` |
| `ext4-inline.img.gz`, `ext2-full-directory.img.gz`, `ext-directories.json` | `make-ext4-directories.sh` (e2fsprogs) | ext4 with `inline_data` (folders, files and a link kept in their inode); ext2 with a folder whose last entry fills its block and a file in the last inode; each file's size and SHA-256 as debugfs gave them | `test_ext_directories.py` |
| `hfs-finder.img.gz`, `hfs-finder.json` | `make-hfs-finder.sh` (macOS, hdiutil, newfs_hfs) | A 4 MB HFS+ volume whose hard links' private folder begins a catalog node, so that libfshfs finds none of the root's entries in the node before by ID; with Finder information on a file, a folder and a symlink, and times before 1970; each entry's inode, Finder information, date added and contents as macOS gave them | `test_dmg.py` |
| `hfs-links-linux.img.gz` | `make-hfs-links-linux.sh` (Linux 6.8, hfsprogs) | An 8 MB HFS+ volume whose hard links Linux made: numbered at random and not marked, as macOS before 10.5 left them |
| `hfs-links-mac.img.gz` | `make-hfs-links-mac.sh` (macOS, hdiutil) | A 5 MB HFS+ volume with a file and a folder of two names each, the folder's as Time Machine makes them |
| `dmg-hfs-zlib/adc/bzip2.dmg`, `dmg-apfs-lzfse/lzma.dmg`, `dmg-encrypted.dmg` | `make-dmg.sh` (macOS, `hdiutil create`) | HFS+ and APFS images in five chunk formats, and an AES-encrypted image (password `test`) | `test_dmg.py` |
| `btrfs-check.img.xz` | `make-btrfs-check.sh` (Ubuntu 24.04 VM, Linux 6.8) | Btrfs with trees of two levels, a snapshot and a log tree still to be replayed (`tests/test_btrfscheck.py`) |
| `ext4-given-again.img.xz` | `make-ext-given-again.py` (Ubuntu 24.04 VM, Linux 6.8) | An ext4 volume of 24 MB with random work, every 512 bytes of its files saying which file they are of: a deleted file whose blocks another file had since, as only the journal's block bitmaps show (`tests/test_ext_given_again.py`) |
| `kernel-xfs-unfinished-maps.img.xz`, `.json.xz` | `make-xfs-unfinished-maps.py` (Ubuntu 24.04 VM, Linux 6.8) | An XFS volume of 304 MB shut down while programs swapped the extents of its files: seven block map updates that its log had begun and not finished, and the size, blocks, extents and SHA-256 that Linux has of each file after it finished them (`tests/test_xfs_unfinished_maps.py`) |
| `kernel-xfs-named-by-two.img.xz` | `make-xfs-named-by-two.py` (Ubuntu 24.04 VM, Linux 6.8) | An XFS volume of 48 MB, every sector of its files saying whose it is: a deleted file with the blocks of three files that were deleted before it, two of whose inodes still name them, and a log that holds none of this (`tests/test_linux_kernel.py`) |
| `ext4-fast-NAME.img.xz`, `.json.xz` | Ubuntu 24.04 VM, Linux 6.8 | ext4 volumes of 12 MB with fast commits, copied while mounted, and what Linux lists before and after its replay of the journal (`tests/test_extfast.py`). NAME: what was done, and the volume's options (`x`: the defaults, `nocsum`: no checksums and no file types in folders, `noext`: no extents) |
| `xfs4-cut-145.img.xz`, `.json.xz` | `tests/linuxvm/cuts.py`, seed 145 of `xfs4` (Ubuntu 24.04 VM, Linux 6.8) | An XFS version 4 volume of random work, copied while mounted, and what Linux lists before and after its replay of the log (`tests/test_replayed_xfs.py`) |
| `btrfs-cut-N.img.xz`, `btrfs-cuts.json.xz` | `tests/linuxvm/cuts.py`, seeds N of `btrfs` (Ubuntu 24.04 VM, Linux 6.8) | Btrfs volumes of random work, copied while mounted, and what Linux lists after its replay of the log tree; of 140, that Linux refuses to mount it (`tests/test_btrfsreplay.py`) |
| `btrfs-log.img.xz`, `btrfs-log.json` | `make-btrfs-log.sh` (Ubuntu 24.04 VM, Linux 6.8) | Btrfs with a log tree that adds, renames, changes and removes files, and what Linux lists before and after its replay (`tests/test_btrfslog.py`) |
| `btrfs-two-copies.img.xz` | `make-btrfs-two-copies.sh` (Ubuntu 24.04 VM, Linux 6.8) | Btrfs with two copies of all data and metadata: a plain file, a compressed one, and one without checksums (`tests/test_btrfs_never_read.py`) |
| `btrfs-nodatacow.img.gz` | `make-btrfs-nodatacow.sh` (Ubuntu 24.04 VM, Linux 6.8) | Btrfs with files written without checksums (`chattr +C`): one of many blocks, a small one, an empty one and a hole; and one with them (`tests/test_btrfs_contents.py`) |
| `linuxaudit.img.xz` | `make-linuxaudit.sh` (e2fsprogs 1.47) | An ext4 volume with a made-up audit log and two old files of it, one packed |
| `containers-classic.img.xz`, `containers-containerd.img.xz`, `.json.xz` | `make-containers.sh` (Ubuntu 24.04 VM: Docker 29.1.3, Podman 4.9.3, containerd 2.2.1; no image downloaded) | Volumes of the engines copied while their containers ran, with Docker's own store and Podman, and with containerd's store; and what `docker inspect`, `podman inspect` and `ctr` said then |
| `kernel-*.img.xz`, `kernel-*.json.xz` | Small ext4, XFS and Btrfs volumes made by a real Linux 6.8 (`tests/linuxvm/recipes.py` says step by step, `tests/linuxvm/fixtures.py` makes them), and what Linux itself saw in each: names, times, link targets, sizes and SHA-256. Read by `test_linux_kernel.py` |
| `kernel-overlay-*.img.xz`, `.json.xz` | The same, by the recipe `overlay`: the lower and upper layer of an overlay that Linux 6.8 mounted with `metacopy` and `redirect_dir` on, on ext4, ext4 without extents, XFS (versions 5 and 4), Btrfs (with and without `no-holes`) and F2FS, and those of ext4 made into an EROFS image; and `/hand`, files with the same mark set by hand. Read by `test_overlayfs.py` and `test_linux_kernel.py` |
| `kernel-xfs-half-set.img.xz`, `.json.xz` | The same, by the recipe `xfs-half-set`: XFS shut down while it set a large attribute of a file that is one hole, so that the attribute is on the disk and marked as not whole. Read by `test_overlayfs.py` |
| `maildir-dovecot.img.xz`, `maildir-dovecot.json` | `make-maildir-dovecot.sh` (Ubuntu 24.04 VM, Dovecot 2.3.21) | A Maildir that Dovecot wrote (IMAP, its delivery agent and doveadm), on ext4: messages in `new` and `cur`, folders below the inbox, one folder packed with gzip and one with zstd, a name with a `#`; and what `doveadm fetch` says of each message. All made up. Read by `test_maildir.py` |
| `composefs.img.xz`, `composefs.json` | `make-composefs.sh` (Ubuntu 24.04 VM, composefs 1.0.8 built from its source) | An image of composefs, and its files as Linux shows them where it is mounted as EROFS: zeros |

**libmirage as an independent check.** The raw CD images are generated by our own script, so a reader that agreed with
that script would prove little. `tests/fixtures/rawcd-libmirage.py` reads every one of them with CDEmu's libmirage 3.3.3
(openSUSE Tumbleweed packages `libmirage-3_3`, `typelib-1_0-libmirage-3_2`, `python3-gobject`), printing the track
layout, the sector holding the ISO 9660 descriptor, and libmirage's own EDC/ECC verification. On 2026-10-13 every CD
image had the descriptor at sector 16 (11716 for the CD-Extra images; the NRG and CUE ones too, from 2026-10-17) and
verified EDC/ECC. The check corrected the generator three times (Nero stores track 1's pregap and needs CUEX/CUES
chunks; v1 cue points are MSF; Alcohol records a 150-sector pregap and session starts at index 0), and twice more for
the multi-session NRG and CUE (Nero stores each track's pregap, the audio track's too; libmirage reads a cue sheet's
sessions only with a FILE per session). This shows agreement with libmirage, not with files written by Alcohol 120%,
Nero or CloneCD themselves. To rerun it:

```sh
python3 tests/fixtures/make-rawcd.py SRC.iso OUT [SESSION2.iso 11700]
docker run --rm -v "$PWD/OUT:/w/out" -v "$PWD/tests/fixtures:/w/t" opensuse/tumbleweed bash -c \
  "zypper -q --non-interactive install -y libmirage-3_3 typelib-1_0-libmirage-3_2 python3-gobject >/dev/null; \
   python3 /w/t/rawcd-libmirage.py /w/out"
```

**hdiutil as ground truth for DMGs.** Twelve images from `hdiutil create` (UDRO, UDCO, UDZO, UDBZ, ULFO,
ULMO, each with HFS+ and APFS) decompressed through `udif.UdifDisk` byte-identical to
`hdiutil convert -format UDTO` (checked by hand on 2026-10-13, and again after the decompression caps of
commit ae3a28c). Since 2026-10-18 the reference for a whole disk is the image attached without mounting, its raw
device read whole: the conversion can write stale bytes into an image's trailing free space, where the attached
disk reads zeros ([findings/hdiutil-convert-ignored-chunks.md](findings/hdiutil-convert-ignored-chunks.md)).

## What each test file covers

### `tests/test_blob.py`: the remote block layer

| Test | Checks |
|---|---|
| `test_redact_drops_sas` | `redact` removes the query string |
| `test_random_reads_match` | Reads at assorted offsets and lengths, including across pages and at the end, match the source |
| `test_cache_persists_and_audit_has_no_secret` | A prefetch uses the expected number of requests; reopening reads everything from the cache with only a `HEAD`; `audit.jsonl` and `source.json` do not contain the SAS token; each opening writes one session line naming the build; every other audit line has a `method` |
| `test_unwritten_chunks_are_not_fetched` | Pages outside `allocated` are served as zeros without a request |
| `test_scattered_reads_fetch_only_needed_pages` | Prefetching small scattered ranges fetches one page per range, not whole megabytes |
| `test_legacy_chunk_cache_is_adopted` | A v0.1 `chunks.bitmap` is converted to the page bitmap |

### `tests/test_mftfast.py`: the NTFS MFT parser

Builds MFT records in memory (with update sequence arrays) and checks:

| Test | Checks |
|---|---|
| `test_parses_names_times_and_sizes` | Names, parent references, `$STANDARD_INFORMATION` times, resident and non-resident sizes, in-use and directory flags; empty slots are skipped |
| `test_torn_record_is_skipped` | A record whose sector ends don't match the update sequence number is rejected |
| `test_extension_record_names_merge_into_base` | Names and size from an extension record are merged into the base record |
| `test_alternate_data_streams` | Named `$DATA` attributes are reported as streams with sizes |
| `test_malformed_records_do_not_abort_parsing` | An attribute that would read past the record end, and a garbage record, don't stop the parse |
| `test_fuzzed_records_never_raise` | 3000 randomly mutated records never raise |
| `test_short_reads_keep_segments_aligned` | Short reads from the stream (as from a decrypting stream) don't shift segment numbers |

### `tests/test_fvefix.py`: the dissect.fve Encrypt-On-Write fix

| Test | Checks |
|---|---|
| `test_bitmap_runs_matches_bit_by_bit_reading` | `bitmap_runs` agrees with a naive bit-by-bit reading on random bitmaps |
| `test_reads_starting_mid_chunk_keep_chunk_boundaries` | For every start sector and several lengths, the patched run iterator gives each sector its chunk's encrypted or plain state |

These use a fake stream object, so they need `dissect.fve` installed but no BitLocker image.

### `tests/test_filesystems.py`: real ext4, XFS and NTFS

Reads the [multi-filesystem fixture](#the-multi-filesystem-fixture) through `range_server` and
`RemoteDisk`, so the page cache and the prefetch planners run as they do against Azure.

| Test | Checks |
|---|---|
| `test_index_and_extract_every_file[ext]`, `[xfs]`, `[ntfs]` | The volume is detected as the right filesystem; the index has every file in the manifest; each extracted file's SHA-256 matches; `/dir1` lists at least 300 children |
| `test_ntfs_deleted_entry_and_stream` | The deleted NTFS file is indexed with `deleted = 1`; `known.txt` lists the `Zone.Identifier` stream, and reading it returns its content |
| `test_planner_index_matches_plain_walk[ext]`, `[xfs]` | The index built with the prefetch planner has exactly the same live entries (path, kind, size) as a plain directory walk. (`[ntfs]` is skipped.) |
| `test_xfs_planner_prefetches_inode_chunks` | The XFS volume has at least 4 allocation groups, and after `_xfs_prefetch` the directory walk needs at most 2 more requests |
| `test_diff_volumes` | `cdexp diff --json` of a volume with itself is empty; ext4 against NTFS reports added (`/$MFT`) and removed (`lost+found`) entries; `--only added` keeps only additions |

### `tests/test_cli.py`: the command line

| Test | Checks |
|---|---|
| `test_fat_end_to_end[False]`, `[True]` (local file, remote) | `add`, `info`, `ls`, `cat`, `cp` (file contents, manifest SHA-256), `tree`, on the FAT image both as a local file and through `range_server`; `SECRET` never appears in output or the manifest |
| `test_unknown_disk` | An unknown name exits with an error |
| `test_safe_destination_blocks_traversal_and_collisions` | `..`, backslashes and NUL bytes are neutralized; colliding entries get ` (deleted, ref N)` and counters |
| `test_safe_destination_does_not_overwrite_existing_files` | An existing file gets a suffix instead of being overwritten |
| `test_target_patterns` | `collect` pattern semantics: `*`, `**`, `PATH:STREAM`, case sensitivity |

### `tests/test_azure.py`: the Azure subcommands

All with the `FakeAz` stand-in; no Azure access.

| Test | Checks |
|---|---|
| `test_disk_requires_explicit_snapshot_flag` | `azure open` on a disk without `--snapshot` stops and makes no writes |
| `test_open_snapshot_saves_secret_privately` | The SAS file has mode 0600, `sources.json` holds only a file reference, and the only write is `grant-access` |
| `test_close_refuses_to_delete_foreign_snapshot_without_changes` | `close --delete-snapshot` on a snapshot Cloud Disk Explorer didn't create makes no writes, not even a revoke |
| `test_open_disk_with_snapshot_then_close_deletes_it` | A snapshot created by `open --snapshot` is recorded as created by Cloud Disk Explorer, and `close --delete-snapshot` revokes then deletes it |
| `test_parse_duration` | `90m`, `4h`, plain seconds |

### `tests/test_gui.py`: the GUI server

Uses only `http.client`, so it tests the server as any client would see it.

| Test | Checks |
|---|---|
| `test_token_required` | No token, a wrong token, or a token in the query string get 401; the page shell needs no token |
| `test_no_cors_and_options_refused` | `OPTIONS` preflights get 405; a non-JSON POST body is refused |
| `test_browser_launch_keeps_token_out_of_argv` | The browser is opened on a `file://` URL with no token; the launch file is 0600 in a 0700 directory, contains the session URL, and is deleted |
| `test_no_browser_prints_session_url` | `--no-browser` prints the URL and writes no launch file |
| `test_unauthenticated_responses_never_contain_token` | No unauthenticated response body or header contains the token; there is no token exchange endpoint |
| `test_url_files_are_never_echoed` | The contents of an `@FILE` are never returned, whether added through the API or the CLI |
| `test_host_header_checked` | Wrong `Host` headers (other names, wrong port, missing port, `attacker.localhost`) get 421 |
| `test_add_disk_validation` | Name and URL validation; descriptions never include the SAS token; delete |
| `test_unreachable_disk_error_is_redacted` | Opening an unreachable URL gives 502 without the token |
| `test_browse_download_export[False]`, `[True]` (local file, remote) | The whole flow: `not_indexed`, index job, `ls`, `entry`, `find`, header download, tickets (single use, bound to one volume and path, expiry, token required to issue), export with manifest and hashes, repeated exports never overwrite, export validation |
| `test_export_uses_shared_safe_destination` | The GUI export uses `files.safe_destination`; hostile names stay inside the output folder; a planted symlink is refused |
| `test_shared_paths_resolve_by_ref` | With a live and a deleted entry on one path, `resolve_entry` picks by `ref` and defaults to the live one |
| `test_cp_manifest_header_matches_gui` | `cdexp cp` and the GUI export write the same manifest columns |
| `test_volume_labels_with_slashes_route` | An encoded `lvm:vg/lv` label routes as one segment |
| `test_unlock_luks_volume` | A locked LUKS volume is listed with `locked: true` and gets 423 on `ls`, `index` and `download`; unlock needs the token and JSON; a wrong passphrase gives 422 `bad_key` and saves nothing; malformed bodies and wrong methods give 400; an unknown volume gives 404; the right passphrase unlocks, saves the key and reports `ext`; the volume then indexes and lists; no key or guess appears in any response or on the console |
| `test_unlock_with_key_file_and_size_limit` | A key file over 64 KiB is refused; a key file unlocks and is saved as bytes |
| `test_unlock_rate_limit` | After 5 failed attempts, even the right key gets 429 `rate_limited` with `retry_after`, and nothing is saved; after the window, the key works |
| `test_unlock_from_key_vault` | With a stubbed `az`: no snapshot gives 400 `no_snapshot` without calling Azure; `keyvault` must be `true`; with a snapshot, the secret is read and the volume unlocks; an Azure error gives 502 `keyvault_failed` |
| `test_unlock_from_vault_without_ade_settings` | A data disk added after Azure Disk Encryption, whose snapshot has no encryption settings: the vault is found through the disk's VM and the right secret among several unlocks the volume; a malformed vault name and a vault given with a passphrase give 400; a vault in which no key fits gives 422 `bad_key` and saves nothing; no secret appears in any response |
| `test_cli_unlock_seen_after_refresh` | A key saved by `cdexp unlock` shows up after `GET /api/disks/{disk}?refresh=1` |
| `test_refresh_reopens_replaced_source` | A disk whose source was replaced with `cdexp add` keeps its old source until a refresh, which reopens it |
| `test_head_does_not_consume_ticket` | A `HEAD` with a ticket does not use it up; the following `GET` downloads the file; a second `GET` gets 401 |
| `test_bad_content_length` | A non-integer or negative `Content-Length` gives 400 `bad_request` |
| `test_layout_failure_is_read_failed_everywhere` | When the layout cannot be read, both the disk and volume endpoints give 502 `read_failed` |

### `tests/test_encryption.py`: LUKS

Reads the [LUKS fixture](#the-luks-fixture) through `range_server` and `RemoteDisk`.

| Test | Checks |
|---|---|
| `test_detects_luks_and_rejects_wrong_key` | The volume is detected as LUKS; a wrong passphrase raises `UnlockError` |
| `test_locked_volume_is_reported_not_parsed` | `get_volume` without a key returns the volume locked, with no filesystem parsed |
| `test_unlock_index_and_extract` | With the passphrase, the volume unlocks as ext; its offset is the 1 MiB data segment offset, so planners prefetch the right ciphertext; the index is built and each file's SHA-256 matches `luks2.sha256` |

### `tests/test_regressions.py`: fixed bugs

Tests for bugs found in a documentation review.

| Test | Checks |
|---|---|
| `test_forbidden_sas_fails_fast_without_leaking_token` | A 403 on the first `HEAD` raises `RemoteError` without the token, after one request (4xx is not retried), and the attempt is logged in `unopened-requests.jsonl` without the token |
| `test_cli_prints_scrubbed_one_line_error` | A network error in `cdexp info` exits 2 with no traceback and no token on stderr |
| `test_scrub` | `blob.scrub` removes a SAS query string from a `requests` error message |
| `test_key_bytes_round_trip` | Key values that are bytes (including a binary passphrase) are read back as bytes |
| `test_key_file_never_stores_a_sas_url` | A key saved for a raw SAS URL does not contain the token |
| `test_printable_round_trips[...]` | `_printable` output is printable and `_unescape` turns it back into the original name, for control characters, a right-to-left override, an emoji and DEL |
| `test_fat_lookups_are_case_insensitive` | `ls /windows/system32` finds `/Windows/System32` on FAT |
| `test_unknown_volume_label_is_a_clean_error` | `-v 9` ends with a one-line `no volume ...` message |
| `test_directory_loop_terminates` | A directory that contains its ancestor's inode is walked once, and `directory_loops` is 1 |
| `test_cp_copies_explicitly_named_deleted_entry` | `cp` of a deleted path named explicitly copies it |
| `test_cp_recursive_skips_deleted_without_flag` | A recursive `cp` leaves deleted entries out unless asked |
| `test_extracted_files_and_cache_are_private` | Extracted files are mode 0600, and nothing in the cache is readable by group or others (the umask) |
| `test_ntfs_paths_are_case_insensitive` | `cat /KNOWN.TXT` finds `/known.txt` on NTFS |
| `test_ext_paths_stay_case_sensitive` | The same lookup fails on ext4 |
| `test_ext4_btime_is_creation_time_not_change_time` | An ext4 entry's `btime` is the inode's `crtime`, with no fallback |
| `test_unlock_records_inner_filesystem` | `unlock` writes `luks:ext` for the volume to `volumes.json` |
| `test_fat_directory_loop_terminates` | A FAT directory whose entry points back at its own first cluster is walked once |
| `test_head_without_size_is_a_clean_error` | A `HEAD` response with no size raises `RemoteError` (`did not report a size`) |
| `test_windows_safe_export_names[...]` | Export names Windows would refuse (`CON`, `nul.txt`, `COM1.log`, trailing dot or space, `:`, `\|`) get a `_`; ordinary names are unchanged |
| `test_undecodable_names_are_indexed` | A name that is not valid UTF-8 is indexed, shown as `\xNN` text |
| `test_manifest_keeps_an_older_header` | Appending to a manifest written before the `notes` column keeps its 16 columns, before `tool_version` its 17, before `sha384` its 18; before `clusters` its 19, before `not_whole` its 21; a new one has 22 |
| `test_efs_files_are_flagged` | An EFS-encrypted file's export gets a note in `notes`; its other streams and plain files do not |
| `test_efs_tail_keeps_the_whole_last_block` | `files.efs_tail` returns the bytes after the file's end up to the next 512-byte boundary |

One fix has no test here: `cp` and `collect` exiting 1 on failures.

### New test files (2026-10-12 and 13)

| File | Covers |
|---|---|
| `test_never_read.py` | Files on sectors the acquisition could not read: the image's record (overlaps, entries past the end, 4 KiB sectors, several segments), where each file lies checked against the disk's bytes on six fixtures, the manifest, `hashset` and `diff --hash` by CLI and GUI. Its E01s are made by the test from ewfacquire's |
| `test_overlayfs.py` | A file of a container's upper layer that overlayfs marks as metadata only is refused by `cat`, `cp`, `hashset`, `grep`, `stat` and the API's download, and one with the mark and any block or contents of its own is read |
| `test_linuxaudit.py` | The Linux audit log: events of several records, hex values, commands in pieces, forged text, numbers that are missing or start again, packed old files; typed text never shown |
| `test_containers.py`, `test_bolt.py` | Docker's, Podman's and containerd's containers, images and volumes against what the engines said of themselves; damaged lists and databases; no variable's value shown |
| `test_not_whole.py` | Copies that are not whole files: the manifest's column for each reason, older manifests by their words, whole copies never marked (every file and stream of an NTFS volume, sparse files), the case report's top, rows and statement, seals old and new, GUI exports, downloads and bookmarks |
| `test_ebs.py` | `ebs://` sources against a stub EBS client serving `multi-fs.img.gz` block by block (paged listing, tokens and their renewal, a block failing its SHA-256, unlisted blocks read as zeros, the page cache on a second open, no token in the audit log); `aws open`/`close` rules (a volume needs `--snapshot`; only snapshots Cloud Disk Explorer made are deleted); what the listing says of an encrypted snapshot, and a KMS key refused (through botocore's own error parser); the GUI's `/api/aws` endpoints and `ebs://` disks; `test_every_file_from_aws` against a real snapshot when `CDEXP_AWS_SNAPSHOT` is set |
| `test_gcp_reader.py` | The reader VM's block server run locally: every fixture file read through `RemoteDisk`, requests and answers authenticated with HMACs made with the token (the token itself never sent), only `evidence`/`evidence-N` devices served, ranges, nothing but reads |
| `test_gcp_connections.py` | The reader VM's server against clients without its token: a silent one, one that drips and one whose requests are refused are ended in time; the client gets in past any number that wait; one that holds the token stays until it is idle |
| `test_bounded_answers.py` | A server's answer read no further than what was asked for, against servers that send terabytes (said, chunked, or with no length), another range or none, a compressed body, a redirect with a body of its own, or a byte now and then of any part of an answer; an honest slow one is read whole, and connections are used again |
| `test_redirects.py` | Where a redirect may lead: followed among like servers and logged; never nearer to this computer (written as an address, by name, by a name that changes its address, over a kept connection, by a way out and back, through a proxy), never from https to http, without passwords, not for what changes something or a timestamp |
| `test_claimed_size.py` | What the size that a server claims costs: a 256 TiB disk's page map in no memory and no disk space, older caches taken over a piece at a time, a size no cloud has read and not kept, an end to the list of written ranges |
| `test_fetch_limit.py` | `diff --fetch-limit`: the command and the API stop before they ask remote sources for more than was allowed, counted as the requests go out; each try, reads on other threads, bytes that are not kept, and AWS blocks count |
| `test_pattern_limit.py` | A request's regular expression in its own process: the same answers as Python's `re` (texts, bytes, a file in pieces), a match without end stopped, a cancel heard inside one, no process left, also when cdexp is killed; a job so stopped is an error with `pattern_timeout`, keeps the rows it had, and says that the search did not end |
| `test_gcp_ownkey.py` | A reader's own private key: the script that makes it, run with the real `bash` and `openssl` and then served from; the same key after a restart; a certificate of any other form refused; the wait for it, its end, a missing permission, another VM in the reader's place, and that nothing is left when it fails. Google is a stand-in |
| `test_gcp_tls.py` | TLS to a reader, over real sockets on this computer: its own certificate believed; another key, another name, plain HTTP and changed bytes refused without a second try; a relay that passes everything on reads none of it; no authority, proxy or password from the environment; a cut connection, a silent one, a time limit and a cancel; no client answered but the reader's own (none, a stranger's, another reader's, an expired one, the reader's own key), whose key is in no file in the clear; the record kept of a reader, and one of an earlier version refused. Not on a real VM |
| `test_gcp_made.py` | What `gcp close` and `gcp cleanup` may delete, against a made-up project: a disk given the reader's labels, another resource of the name, another zone or project, a forged firewall rule, and a lost or damaged record delete nothing; what was made here still goes |
| `test_manifest_custody.py` | The manifest a case's record names is the one the export or carve wrote, also when another folder is put at its path as it ends; a draft certifies nothing from another or edited manifest |
| `test_gcp.py` | `gcp://` sources end to end against a local reader and a fake tunnel; the stable cache key; `gcp open`/`close` with gcloud replaced: `--snapshot`, sharing a running reader (`evidence-2`), `--hours` bounds, Spot, cleanup of leftover disks, refusing to delete what was not made here; customer-supplied and Cloud KMS keys in the listing and at `gcp open`; the GUI's `/api/gcp` endpoints, options and cleanup |
| `test_about.py` | `cdexp about`, `/api/info` and the README carry the same independence statement; the notices link opens |
| `test_emoji.py` | Every emoji name read back on all five file systems through the index, `cat`, `find`, export, the timeline and the GUI (ls, entry, download); lone surrogates and non-UTF-8 names; the ZWJ display rule |
| `test_optical.py` | The ISO planner finds every directory of both descriptors and keeps a remote open to a few requests; each tree as a volume; every file from the UDF, Joliet and Rock Ridge trees; ISO 9660 names; UDF embedded files and a deleted identifier; a UDF virtual partition; `RunStream` with unrecorded extents; the CLI and GUI |
| `test_isowalk.py` | Damaged ISO 9660 discs: the tolerant reader agrees with pycdlib on every sound fixture; every byte of the root folder damaged in turn loses no file without a word; damaged records, two places for one file, folder loops, folders only the path table names, crafted discs that cost little |
| `test_rawcd.py` | Raw images alone (BIN, XA, 2448-byte MDF, CloneCD IMG, NRG v1/v2), with CUE/MDS/CCD descriptors, CUE/MDS/NRG/CCD layouts, refusing an audio track, CD-Extra through MDS, CCD, NRG (also opened alone) and a cue sheet, where a cue sheet's sessions put each track on the disc and which ones are refused, `SessionView`, the GUI's `optical:` sources |
| `test_reading_order.py` | Searches, hashes, copies and the GUI's export read files that are packed together (a solid `.esd` or 7z) in the order they lie in; hashes are given by path all the same; an archive of files by themselves is not asked |
| `test_rar7_unpack.py` | A RAR 7 member with a 4,224 MiB dictionary through RARLAB's `unrar` (about 4 GB of memory; skipped without it): `tools/ci.py` runs this file alone, after the other parts |
| `test_archives.py` | Every member of every archive fixture against its manifest (kinds, links, contents; encrypted members refused); the libarchive corpus against its recorded results and stored CRC-32s; `stat` details (zip NTFS times, pax times, owners, modes, hard links, devices); a tar member opened by its header offset without a listing; sparse tar holes; concatenated gzip streams; Zip64 records with and without a stub in front; a 7z header with impossible counts, cut-short zip and gzip; zlib states kept by `Decompressed`; listing a remote zip from its end (bytes fetched); `inner:` sources (a FAT floppy in a zip, a zip on a FAT volume); the GUI on a 7z and an `inner:` disk; `check-archive` on clean archives and on damaged copies (deflate data, stored 7z data, a cabinet block, a gzip stream, a zip local header name), and in the GUI; self-extracting archives found in programs, a decoy signature in a program skipped; Zstandard tars, frames and the message without a decoder; split sets from their first part (local, HTTP, old RAR naming, a raw image in `.001` parts) and as `parts:`, the last part of a split zip alone, RAR volume sets member by member, the GUI on sets; decryption of ZipCrypto, WinZip AES (AE-1, AE-2 with its HMAC), 7z AES (members and file list) and RAR 3/4 and 5 (members, headers, solid; two passwords in one archive) with right, wrong and no passwords; `unlock --password-file/--password-stdin` and the GUI's archive unlock, a RAR with encrypted headers browsed after it; cabinet sets by recorded names and as `parts:`; LZX frames that continue the bitstream; `test_real_lzx_cabinet_over_https` (opt-in, `CDEXP_NETWORK_TESTS=1`): Microsoft's wsusscn2.cab over HTTPS |
| `test_ownsize.py` | An image cut short of a file system with no partition table: said by the size that each kind records, not said of the whole image, and a split set of one |
| `test_cache_of_all_sources.py` | What is kept of a disk that reads several files, one at a URL, is kept under the versions of all of them, and only for the session when one has none |
| `test_lzms.py` | The LZMS decompressor by itself: its filter for machine code against a compressor's side written for the test, code tables, noise and damage (whole files that DISM packed: `test_wim.py`) |
| `test_wim.py` | WIM files that DISM made against what Windows said of every file in them (contents, sizes, times, attributes, streams, links); data left by a deleted image; the recorded SHA-1s; solid blocks (`.esd`), their limits and what a read of them costs; a part by itself; crafted and damaged metadata bounded and an error |
| `test_qcow_datafile.py` | qcow2 images whose data is in an external file against qemu-img's reading (its first cluster at byte 0, a raw data file, over a backing file with subclusters); the file found by name only, never by a path the image gives, in an archive too; a cut one is an error; an index is not kept past its change |
| `test_qcow_snapshots.py` | A qcow2 image at each of its internal snapshots, against a copy that qemu-img took back to it (compressed clusters, a disk made larger since, a backing file, version 2); IDs that are missing, given twice or unprintable; a damaged snapshot table; one state's index and kept clusters never used for another; saved names, archives, the GUI |
| `test_qcow_subclusters.py` | qcow2 images with extended L2 entries against qemu-img's reading (parts stored, zero and left to a backing file in one cluster; compressed clusters; the smallest clusters); entries that contradict themselves are errors |
| `test_vmdk_second.py` | The second copy of a VMDK's grain directory and tables: used for a sector of the first that holds zeros, cannot be read or names a place past the file's end (in a snapshot too), never otherwise; the two compared by `check-disk`; the warning |
| `test_dmg_check.py` | `check-image` on a DMG: five fixtures and a segmented image verify; a damaged chunk named with its file, contents changed under a valid chunk, a changed table, a partition with no CRC-32, the data fork's checksum, zero chunks summed without being built, a source that does not answer, no sample; `info` and the GUI |
| `test_dmg.py` | APFS snapshots (`apfs-snapshots.tar.xz`): listed oldest first with name, time and transaction, each read as macOS read it, an extended attribute in a snapshot, `diff` between two, a missing number refused, the GUI's list, folder and download; a locked volume's snapshots locked with it (the 423 names the volume, Unlock… on a snapshot unlocks it); FileVault keys tied to a Secure Enclave said so. The HFS+ planner reads the catalog extents; every file from five DMG fixtures, APFS volumes listed by name (in a bare container too), an encrypted DMG without its password refused with the unlock command; encrypted images (`dmg-encrypted.tar.xz`: AES-256 UDZO, AES-128 read-write, AES-256 sparse image, AES-256 sparse bundle with a deleted and a shortened band, and `dmg-encrypted.dmg`) byte-identical to macOS's attached reading, every file read back, a wrong password refused, `unlock -v image` from the CLI (passwords tried in order, saved, then `cat`), the GUI's `image_locked` answer and `unlock-image` (bad requests, a wrong password, then the right one; nothing echoed; a disk that is not an encrypted image; the rate limit; a sparse bundle added by its folder), crafted headers refused (version, cipher, block size, key entries, iteration count, salt, 3DES, no passphrase entry, an entry past the header); ADC, prefetch mapped to compressed chunks, the GUI, and decompression bombs (zlib, bzip2, LZMA capped; LZFSE refused before decompressing; chunks over 64 MiB refused) |

### Security review tests (2026-10-15)

Each file holds regressions for one group of fixes from the security review. Crafted inputs are built by the
tests (or are small changed copies of committed fixtures), so they need no network beyond 127.0.0.1.

| File | Covers |
|---|---|
| `test_secreview_archives.py` | zip end-record search bounded (a candidate at offset 0, a Zip64 record at the end of a raw disk), the central directory read in pieces, an encrypted central directory not inflated past its size; members for `bsdtar` taken from the central directory entry, checked against its CRC-32, never given to a tool when the local header says encrypted; tools run without the terminal and stopped at the member's size; no tool runs for many symbolic links; 7z coder loops, huge encoded headers, file counts and kept decompressors; tar negative sizes, long-name headers and sparse maps; deep member paths; cabinet partial checksums, MSZIP block sizes and out-of-order reads; xz without a check reported `unchecked`; the gzip index location of an `inner:` file; Amiga repeated data blocks and hard links |
| `test_secreview_cloud.py` | Get Page Ranges `NextMarker` continuations (and one that never ends); prefetch ranges cut to the disk; tokens kept out of connection errors and GUI responses; the cache identity keeping non-credential query parameters; a blob that changes after it is opened refused (`If-Match`); the Google Cloud reader's mutual authentication (a listener on the tunnel port gets no token and is not believed, replayed requests refused, only IAP's range served) and firewall rule ownership; `azure preserve --resume` needing `--compare`, a blob that is not a copy, custody records never overwritten (nor written through a planted symlink); `add`, `remove` and the GUI refusing names opened through a cloud; saved keys bound to the evidence a name stands for |
| `test_secreview_containers.py` | Differencing VHD and VHDX that name themselves, chain depth, absolute and non-local parent locators, a parent that is not a regular file, a VHDX without `parent_linkage`; block tables and data blocks past the end of the file; VHDX log zero ranges, over-long entries and sector bitmaps read through the log; LUKS PBKDF2, Argon2, header-size and stripe limits (and real cryptsetup settings still accepted, the fixture still unlocking); GPT entry arrays, a stray MBR entry, a VSS catalog that names itself, negative seeks, the detached-header read; Storage Spaces part counts and entry sizes; DMG raw and zero chunks; ImageDisk padding; split-set cache identity, cabinet-set loops, and audited split-set discovery over HTTP |
| `test_secreview_filesystems.py` | APFS and HFS+ walks that skip unreadable records; names with `/` (walked, FAT long names, UDF) kept in their directory; schema 9; the XFS and ext planners' checks; FAT entries sharing a name, looping FAT chains (`fatfix.py`); ext extent DAGs and block maps (`extfix.py`); XFS bmbt DAGs and level checks; the `$MFT` prefetch cut to `$MFT`'s size and the volume; deep paths under `/$Orphan`; short reads not exported as complete; a file and a directory of one name both exported; `$DATA`, `$EA` streamed and huge `$EFS` refused; NTFS streams differing in case, ambiguous unnamed `$DATA`, lone-surrogate stream names; the Interix SYSTEM rule and the extension-record merge rule; `collect --max-size`; UDF aliased directories, directory and VAT sizes; WOF chunk tables and sizes; the LZX over-subscribed code; `check-volume`'s allocation survey, `$BadClus` runs and chunked slack and extraction; `check-disk` markers (`ferP`, GRUB, core.img) and large runs read in windows |
| `test_secreview_gui.py` | A download that fails after its headers is reported as failed (file and result downloads), a complete one is chunked and whole; only the two download routes skip the token; `ls` paged; `find` stops reading at its limit; index file names never collide, and an index of another volume is not used (GUI and CLI); the frontend's `printable` matching the CLI's `_printable`; a failed export copy removed; the internal-error log line escaped |
| `test_secreview_rar.py` | RAR 3/4 Delta and Audio channel counts, filters past the end, pending-filter and PPMd model limits; RAR 5 block output not held, history bounded by the declared sizes (and a match past 256 MiB inside a large dictionary still decoded), filter limits; the encrypted reader linear and chunked; the RAR 5 key-derivation budget |
| `test_rar_copy.py` | An encrypted RAR member that only an outside tool unpacks: read through bsdtar; only that member (and those it is unpacked from) decrypted, in pieces, removed after use; nothing decrypted without a tool, nor unpacked into a full disk |
| `test_secreview_refs.py` | B+ trees whose rows share children (3.x and 1.x), an out-of-range checkpoint offset, a short page reference; `lookup` by path and file ID; names with `/` or NUL; shared-cluster counting; `check-volume --integrity` reading each directory once and streams in chunks; a FILETIME past the year 9999; recovery refusing a stream larger than the volume; `index-slack --extract` never overwriting its manifest; allocation sets cut to the image; `--old-pages` skipping pages inside live data; `check-volume` surviving a bad superblock copy and a bad time |
| `test_secreview_terminal.py` | `log` escaping every message; index-build, `cp` and `info` (Storage Spaces names), `stat` (EA names), `aws disks` (name tags), `unlock` and `check-archive` text escaped; a differencing disk's parent error scrubbed and escaped; a failed copy removed; bodyfile names that survive `mactime`; CSV formula cells guarded; CSV escaped to a terminal and exact to a pipe; `diff` reporting a second entry at one path; the libraries' log messages and Python warnings escaped and scrubbed |

`test_mftfast.py` (its extension record is now listed in the base's `$ATTRIBUTE_LIST`), `test_refs_reader.py`
(the scan's new options) and `test_gcp_reader.py` (the HMAC authentication) were adjusted for these fixes, and
`test_preserve_clouds.py` gained a test that `gcp preserve --resume --compare` refuses a name that no longer reads
through the reader `gcp open` started for it.

### Other test files

| File | Covers |
|---|---|
| `test_spaces.py` (the mirror part) | The Windows-made mirror pool: slab records against `Get-PhysicalExtent` (data and side objects), every file of both mirrors with all four members and with one missing, copy comparison (one `$LogFile` range) and `copy=N`, parity and lost slabs refused, `check-disk` in the CLI and the GUI |
| `test_refs_efs.py` | EFS on ReFS (ciphertext and `$EFS` exports matching what Windows' raw EFS backup holds; every other file against Windows' hashes); a Dev Drive whose newest changes are only in the metadata log (`mlog` marks them `in_checkpoint = no`, a clean volume has none); the GUI's `mlog` and entry view |
| `test_refs1x.py` | The ReFS 1.2 volume: checkpoint and checksums, every one of 2,040 entries against Windows' manifest (IDs, times, attributes, sizes, file and stream SHA-256), links and the junction, `ls`/`cat`, node slack and `--old-pages` recovery against Windows' hashes, `check-volume` clean and with a damaged block, the change journal against Windows' actions, `mlog` refusing 1.x, the GUI |
| `test_floppy_containers.py` | Every ImageDisk and Teledisk fixture's sectors against the manifest (geometry, worn-disk notes, advanced compression); `info` and `cat` inside them; a DOS 1.x floppy's files; a Teledisk file over HTTP; cut-short ImageDisk, damaged compressed data and a bad header CRC refused; LZHUF; Teledisk 1.05 and 2.15's own files (`floppies/teledisk-real/`, from retrocompressor, MIT): both compressions decode to the programs' uncompressed images; the GUI on an ImageDisk file |
| `test_vhdx.py` | qemu-made VHDX (dynamic, fixed, one needing a log replay) and dynamic VHD read byte for byte against the ReFS disk inside; what [MS-VHDX] says to refuse (bad headers, unknown required regions); every file of every layer of Windows-made VHDX and VHD chains (two-deep differencing, 4 KiB sectors, fixed) against Windows' manifest; partially present blocks split per sector at a block boundary; a VHDX copied while attached (7 log entries replayed; the one block Windows had not logged is absent); `chain:` sources, wrong and missing parents; a parent found beside a URL with the same query; `info`, the GUI's layout and a GUI `chain:` disk; parents found by their locators' file name beside the child (a relative path made to miss) and in `parents:` folders (Hyper-V's chain split across two folders, the grandparent too), only file names taken from absolute paths, SAS tokens hidden and malformed `parents:` refused in the GUI; VHD Sets (Windows' own, a newer or damaged header, names that are paths refused) |
| `test_ewf.py` | EnCase images: every fixture read byte for byte against the floppy, with its case details, segment count and stored MD5 and SHA-1; reads across chunk boundaries; `info` finding `.E02` and showing the case; `check-image` verifying; a missing, repeated or foreign segment refused (segment number, set GUID); a damaged stored or compressed chunk an error, and `check-image` failing on it; a damaged table read from its `table2` copy, and both damaged refused; hostile sections, tables and sizes ending in errors; L01 and Ex01 refused by name; segment names past `.E99`; an E01 inside a zip through `inner:`; the GUI's evidence facts and Check image (disk-level only); a split set found at a URL with the same query and checked there, its query kept out of the output. Damaged and hostile images are changed copies of the fixtures |
| `test_allocation.py` | `check-volume`'s allocation checks: clusters marked used that no file owns, whole clusters allocated beyond a stream's size, a larger `$Boot`, RAM slack (opt-in), a non-default cluster size (on `ntfs-meta.img.gz`) |
| `test_case.py` | The examination record (`cdexp/case.py`): nothing recorded with no case open; a case's commands (a failed one with its status), authority changes and an export's manifest and rows; a changed, removed, inserted or reordered line found by `verify`; a record that does not verify not reopened; secret options kept out, and URLs (a `chain:`'s parts too) recorded as host and file name, so a token in a path or query is not; four processes appending at once keep one chain. In `test_gui.py`, `test_an_open_case_records_what_the_gui_reads_and_exports`: a download, an export and an unlock recorded (its password not), browsing not |
| `test_build.py` | The exact build (`cdexp/build.py`): the version with the commit, `.dirty` and `.unknown-tree`; an installed wheel's `_build.json`; a git checkout's tracked changes counted and untracked files not; the parser libraries without the test tools; `--version`; `OUTPUT.provenance.json` (SHA-256, analysis, build, and `read_from`: the disk and volume a `timeline` read) from `_emit`; the index's `tool_version` and `tool_libraries` |
| `test_dir_data.py` | A directory's unnamed `$DATA` attribute (which NTFS never creates and Windows never shows), added to a directory of an ntfs-3g volume as a disk editor would |
| `test_diskcheck.py` | `check-disk` (space outside every partition) and `check-volume`'s slack: planted data is reported and exported, known structures are explained |
| `test_fastcrypto.py` | The native XTS path produces exactly what dissect.fve's own implementation produces |
| `test_gui_parity.py` | Every analysis run through the GUI's API saves the same bytes as the CLI prints with the same options; the GUI exposes the CLI's other options (`find --with`, `cat` variants, `cp --no-streams`, `collect`, `unlock --header`, remove, `diff --root-a/--root-b`, whose bad folder is the CLI's own message) |
| `test_dedup.py` | Deduplicated files rebuilt from the chunk store, every file against Windows' hash on Server 2012 R2, 2016, 2019, 2022 and 2025; reparse formats 0x0201, 0x0102 and 0x0103 (0x0201 layouts not seen refused); the partly recalled file (inline bitmap from 2019 on, the COW bitmap file on 2012 R2, in 512-byte units, and 2016) and the chunk store's earlier version of it; an index without the reparse tag; a damaged chunk, stream map entry or stream map header reported, not returned; writes past a recall bitmap's first page (512-byte and 4 KiB units), a file over three streams (2016) and over a three-segment stream map (2012 R2), a segment that does not point back at the one before refused, a chain bounded in total; `dedup`: deleted and rewritten files rebuilt from streams no file names (against Windows' hashes from before), the delete log (an entry failing its CRC-32 is not taken), only streams in use after garbage collection, and the GUI's analysis saving the CLI's CSV |
| `test_journal.py` | `cdexp journal`: the change journal listed with reasons, reconstructed paths, filters and rules (on `history.vhd.gz`, whose journal has wrapped) |
| `test_logfile.py` | The `$LogFile` of a volume Windows made: all its records read (pages that begin with the end of the record before them too), and the eleven steps found in order with the times Windows wrote between each step and the one before; `cdexp logfile` with `--record`; the decoder on random records; LFS 2.0 on `vhdx-windows.tar.xz`'s copy taken while attached, whose newest records are only in the fast pages |
| `test_ntfs_damage.py` | A sector of `$MFT` that cannot be read, holds zeros or other bytes: only its records are lost, a lost folder's files stay together, the first records come from `$MFTMirr`, and a source that does not answer is raised (on copies of `ntfs-traps.img.gz` and `ntfs-meta.img.gz`). `tools/damage_sweep.py` slides such a range over every file system's tables |
| `test_fat_damage.py` | FAT32 and exFAT volumes with a sector unreadable, zeros or random: the boot sector's copy, the second FAT, a folder's sectors, a broken cluster chain, the allocation bitmap, and a request that fails at each place of a listing (on changed copies of `fat32-names.img.gz`, `exfat.img.gz` and `exfat-deleted-dirs.img.gz`) |
| `test_hfslinks.py` | HFS+'s hard links: the names Linux gave a file, those macOS gave a file and a folder, a link whose file is not there, only the root's private folders counted, and the attributes of many names bounded |
| `test_udftail.py` | UDF files that Linux made longer inside their last block: read to their end, said, and no further than that block; exact times |
| `test_fscrypt.py` | Encrypted folders of ext4 and F2FS: the names and targets Linux shows without the key, and that `stat`, `cat`, exports, `hashset`, bookmarks and a download's header say that the contents are encrypted. EFS too: each stream of an NTFS file by itself, and a real file on ReFS |
| `test_superblock_copies.py` | HFS+, UFS, QNX6 and F2FS volumes whose superblock is zeros, something else or unreadable, opened by the second copy with the same files; copies that are not in their place, and a volume formatted again (on changed copies of `hfs-finder.img.gz`, `ufs*.img.gz`, `qnx6-*.bin.gz` and `f2fs-default.img.gz`) |
| `test_apfs_superblock_copy.py` | An APFS container whose block 0 is zeros, something else or unreadable, opened by a checkpoint's superblock with the same files and snapshots; checkpoints left under something else, and a superblock whose checksum does not hold (on changed copies of `apfs-times.tar.xz` and `apfs-snapshots.tar.xz`) |
| `test_reader_faults.py` | A disk of two volumes, the first a UFS one with a zero that its reader divides by: the second is still listed, and the first says why it is not (on a changed copy of `ufs2.img.gz`) |
| `test_ntfs_boot_copy.py` | An NTFS volume with a damaged boot sector opens by the copy at its end, and not when another file system, encryption, LVM or swap is there now; `check-volume` and `check-times` on an `$MFT` with a sector that cannot be read (on copies of `ntfs-meta.img.gz` and `ntfs-traps.img.gz`) |
| `test_mftmirror.py` | `$MFTMirr` compared with `$MFT`, and a broken `$MFT` record 0 read from the mirror (on damaged copies of `ntfs-tricks.img.gz`) |
| `test_placement.py` | Where each saved disk lives (the GUI's Explorer tree, `cdexp sources --tree`), with `az` stubbed out |
| `test_preserve.py` | `cdexp azure preserve` without Azure: a fake Blob service that "copies" by serving a file, with the source and copy as real HTTP range servers; the sampled comparison's picks differ from run to run and are repeated exactly from the recorded seed |
| `test_preserve_clouds.py` | `aws preserve` and `gcp preserve` offline: a stub EBS service holding the source and the copy, a fake EC2 and a fake gcloud. The copy's calls and tags, the checks and hashes, a governance lock only once the copy verifies, a copy that differs (reported, not locked), `--resume`, argument checks, and the GUI endpoints |
| `test_refs.py` | ReFS recognized from its boot record; a volume whose metadata cannot be read says why (the reader itself: `test_refs_reader.py`) |
| `test_rename.py` | Compatibility with installs from before the rename (azvhd to Cloud Disk Explorer / cdexp) |
| `test_volcheck.py` | `check-volume`: the backup boot sector and clusters `$BadClus` marks bad (on changed copies of `ntfs-tricks.img.gz`) |
| `test_apfsfix.py` | dissect.apfs: a read that crosses from one extent into the next starts at that extent's beginning (and an encrypted one counts its tweak from the block read); a B-tree node with no keys finds nothing; a hole reads as zeros; the DIR_STATS_KEY field parses as its 8-byte key; clones and sparse files (`apfs-clones.tar.xz`) read as macOS read them. All six fail on dissect.apfs 1.1 as released |
| `test_apfs_cloud_folders.py` | APFS folders that macOS marks dataless, as those that are only in iCloud: the index, `ls`, `stat`, `tree`, `info`, an export's manifest and the API say that not all of a folder's files are on the disk. The mark is set in the bytes of `apfs-times.tar.xz` |
| `test_apfs_times.py` | APFS times as macOS reported them to the nanosecond and the date added (`apfs-times.tar.xz`); the date added keeps the real time of forged files, copies and moves get a new one, a rename does not; `check-times` on APFS names exactly the forged files, and its order rules (modified or changed before birth inconsistent, changed before added a note); NTFS options refused; `stat` shows the date added in nanoseconds |
| `test_macos_targets.py` | The `macos` collect set takes every artifact seen holding a session's activity on a macOS 27 Data volume; it is the default on APFS and HFS+; an attribute name with a colon (`com.apple.metadata:kMDItemWhereFroms`); on APFS only files that have the attribute give it, while NTFS keeps taking `$UsnJrnl:$J` |
| `test_parallels.py` | Parallels bundles: the Parallels-made fixture read as its disk at the current state and at each snapshot, its files and `info`'s snapshot lines; bundles built in the test: a split plain disk read across its parts, expanding images in both header formats under a snapshot that rewrote one cluster (read at the top and at the base), an image marked empty reading its parent, a DMG image found beside the bundle and never at the descriptor's path; refused: a DTD, an encrypted disk, an image outside the folder or a link to an examiner's file, a looping snapshot tree, storages with a gap, a missing image, a BAT past the end of its file; the image files change the cache identity |
| `test_apfs_merged.py` | The Mac as it boots (stand-in volume readers): firmlinked folders show the Data volume, the whole Data volume under /System/Volumes/Data, each entry its own reference, files and attributes read through their own volume, `origin` for stat; a system folder's own entries hidden and reported, a firmlink to a missing folder kept and reported; installs paired by volume group; the merged volume listed beside the others; opened with the Data volume's saved password |
| `test_gui_bigrefs.py` | Numbers past 2^53 (a macOS system volume's inodes) sent to the browser as text, and a ref sent back as text names its entry (a deleted twin at the same path too); the rounded number a browser made of one named nothing |
| `test_apfsfast.py` | The faster B-tree reading against dissect.apfs's own functions, on every record of every APFS fixture volume (the encrypted one unlocked): keys, tables of contents (file-system and object-map trees), an object's records (or the same error), directory entries, inodes and their extended fields, object-map lookups; the node cache never shares a node between ciphers, and is bounded |
| `test_applecompress.py` | Compressed APFS files (`apfs-compressed.tar.xz`) read as macOS read them with dissect.util's decoders forbidden (so through Apple's library), and the same with Apple's refused (the fallback); the end of an LZVN stream found past 20 false copies of its opcode, the size held to the chunk's, the tries bounded; an LZFSE chunk declaring another size refused from its headers, not decompressed; without the library nothing changes |
| `test_diff_backups.py` | `diff` with Time Machine backups (laid out as on a disk macOS 27 wrote): two backups compared from inside their dated folders; a backup's Data folder against the Mac's volume (`root_b`) without Time Machine's ACL, xattrs, sub-2-microsecond time shifts or record numbers, while a real change and what Time Machine excluded are still listed; nothing left out without a backup; a root that is not a folder refused |
| `test_vssfix.py` | dissect.volume VSS: a shadow copy without a previous bitmap reads unchanged blocks from the volume |

## GUI checks in a browser

`CDEXP_SWEEP_MAC=<a macOS system disk>` adds the `mac_real` step: the disk's merged volume (`CDEXP_SWEEP_MAC_VOLUME`,
default `1:apfs0+apfs4`), and Properties of `/bin/ls` with its exact inode number and owning volume. No such disk can be
made here, so none is committed; it was run on the macOS 27 virtual Mac (research log 36).

`tests/test_gui.py` drives the GUI's HTTP API. What a person sees is checked in a headless browser with Playwright,
the standard for any GUI change since 2026-10-18, by one command:

```sh
.venv/bin/python tests/gui/sweep.py                    # both window sizes; about 4 minutes
.venv/bin/python tests/gui/sweep.py --steps menus,unlocks --sizes 1100x750
.venv/bin/python tests/gui/sweep.py --clouds           # also the Azure, AWS and Google Cloud views (read-only)
```

The `cloud_search` step checks the cloud views' search box without any sign-in: Playwright answers the views'
`/api/aws`, `/api/azure` and `/api/gcp` calls with fixed lists, so it runs in every sweep.

It needs the `dev` extras (Playwright) and, once per machine, `.venv/bin/python -m playwright install
chromium` (a headless Chromium, about 100 MB in `~/Library/Caches/ms-playwright`). On an Ubuntu 24.04 server, install
the package `libatomic1` first: Playwright's own Node does not start without it. The sweep builds its test disks from the
fixtures (NTFS with metadata and shadow copies, five file systems with emoji names, LUKS, a 7z with an encrypted file
list, an encrypted DMG and sparse bundle, a Hyper-V chain split across folders as a `parents:` source), starts
`cdexp gui` on throwaway config and cache folders (no saved disk or key is touched), adds and indexes the disks through
the API, and then works every screen at 1400 x 900 and 1100 x 750: the folder view, search, the export dialog, every
analysis dialog, a timeline's results, the LUKS, archive and image unlocks, the volume tables, downloads, an export,
every Add disk source form, and the right-click menus with their keyboard reach.

Each step records checks in `report.json` and prints them; the exit status is 1 when one fails. Checks compare with an
independent reference where there is one: each download (file, file slack, MFT record slack, and the slack picked from
the right-click menu) and each exported file against `cdexp cat`, the export's manifest against its files, a saved
result against its `.provenance.json`, the export and analysis dialogs' suggested folders against the home folder
and the clock (UTC, with its `Z`), the case badge against `cdexp case open` and `close`, the unlocks against the
fixtures' passwords, the volume tables' buttons and the folder toolbar against the pane's edges. Look at
the contact sheets too (`<out>/sheets`, four screenshots each, named): tests catch wrong data, the screenshots catch
what tests do not, such as an alarming message. The output goes to `.cache/gui-sweep/<time>` (ignored by git) unless
`--out` says otherwise; `--keep` keeps the test disks and the GUI's folders. The session token is read from the GUI's
output and never printed, and `--clouds` only lists and expands, with the machine's own az, aws and gcloud sign-ins.

What a browser does with a download that fails part way (the server can only end a chunked response early once
its headers are sent; `test_secreview_gui.py` checks that it does) is checked separately, in each engine:

```sh
.venv/bin/python tests/gui/download_failure.py         # chromium,firefox,webkit
```

It serves a 3 MiB download that then fails as a read error would, and the same 3 MiB completed, and checks that the
first is reported as failed with no file kept and the second is saved whole. It needs `python -m playwright install
firefox webkit` as well (Chromium, Firefox and WebKit together took 593 MB here). WebKit is Safari's engine, not the
Safari app. Results are in [research-log.md](research-log.md) section 25; Playwright's Firefox does not start on
macOS 27.0.1.

What it found on 2026-10-18, all fixed: the folder toolbar hid Show deleted and Properties in a narrow pane; the volume
table cut off its buttons; the tree said "Can't open" for an image that was only locked; the unlock dialog started at
Azure Key Vault for local disks; long cloud errors ran off their panel; an unresolvable host was reported as urllib3's
exception chain; the Add disk field could not be read back.

## File systems compared with Linux

`tests/macos/compare.py` does the same with macOS itself, on any Mac and with no virtual machine: it makes disk images with
`hdiutil` (APFS and HFS+, each also case-sensitive), fills them with random made-up files, asks macOS for every name, size,
time, owner, mode, extended attribute and content, and compares cdexp's answers. `tests/test_macos_compare.py` runs one
volume of each kind; more: `PYTHONPATH=.:tests python tests/macos/compare.py --seeds 10 --steps 500`.

`tests/linuxvm/` makes random ext2, ext3, ext4, XFS and Btrfs file systems with a real kernel in a throwaway virtual
machine and compares every entry, and every deleted file, with what cdexp reads. Run it after changing one of those
readers. It needs `/dev/kvm`, QEMU and Ubuntu's packages: see its
[README](https://github.com/AtomicGaryBusey/CloudDiskExplorer/blob/main/tests/linuxvm/README.md).

## Cloud integration checks

The checks below were run by hand against real cloud resources; no automated test reaches a cloud
except `test_every_file_from_aws` when `CDEXP_AWS_SNAPSHOT` is set.

### AWS

`tests/aws/make-snapshot.py IMAGE --profile P --region R --name NAME` writes an EBS snapshot straight from
a local image with the EBS direct write APIs (`StartSnapshot`, `PutSnapshotBlock`, `CompleteSnapshot`;
no instance), tagged `CreatedBy=CloudDiskExplorer`. With `multi-fs.img.gz` (29 blocks) and
`CDEXP_AWS_SNAPSHOT=ebs://SNAPSHOT?region=R&profile=P`, `test_every_file_from_aws` checks every file on
ext4, XFS and NTFS against the manifest. On 2026-10-12 it passed in us-east-2, and a 1 GiB volume was
snapshotted with `aws open --snapshot`, read, closed with `--delete-snapshot` and deleted.

### Google Cloud

In a test project (2026-10-12): a 1 GiB disk made from `multi-fs.img` (uploaded as a Compute image) and its
snapshot were read through `gcp open`, the files checked against the manifest; sharing a reader, the time
limit (a Spot reader deleted by Google at 10 minutes) and `gcp cleanup` were run for real. A Windows
Server 2022 VM ran `tests/gcp/seed-windows.ps1`, which writes test files, publishes their SHA-256 values
(computed by Windows) as the guest attribute `cdexp/manifest`, and shuts down; `gcp open --snapshot` of its
50 GB disk then matched 7 of 7 files and an alternate data stream. Details and what was not shown (the
deleted file) are in [design/gcp.md](design/gcp.md).

### Optical images over HTTP

The Ubuntu 24.04.5 server ISO and the Windows Server 2025 evaluation ISO were read with range requests
from their publishers' servers (2026-10-13): Ubuntu's Rock Ridge tree against its `md5sum.txt` (336 of 336
files under 20 MiB), Windows' UDF tree structurally (PE and Authenticode blocks, WIM header). See
[design/optical-and-apple-images.md](design/optical-and-apple-images.md).

### Azure

Unit tests can't show that Cloud Disk Explorer reads real Azure disks correctly: real NTFS and ext4 volumes, LVM,
BitLocker under Azure Disk Encryption, fragmented files, and Azure's managed-disk export endpoints.
For that, Cloud Disk Explorer is checked against test VMs seeded with known content.

> [!NOTE]
> The procedure below is manual. No pytest test reads Azure.

#### Seed scripts

| Script | Target | Runs as |
|---|---|---|
| `tests/azure/seed-linux.sh` | Linux VM | root, through `az vm run-command invoke` |
| `tests/azure/seed-windows.ps1` | Windows VM | SYSTEM, through `az vm run-command invoke` |
| `tests/azure/seed-linux-ade.sh` | Ubuntu VM with a data disk at LUN 0, before enabling Azure Disk Encryption | root, through `az vm run-command invoke`; then run `seed-linux.sh` too |
| `tests/azure/seed-spaces-mirror.ps1` | Windows Server 2022 VM (parameter `Dir`) | SYSTEM, through `az vm run-command invoke` (a few minutes); zip the folder and copy it out of a snapshot like the VHDX fixtures |
| `tests/azure/seed-spaces-2025.ps1` | Windows Server 2025 VM (Server 2022 for the logwrap and cut stages; parameters `Dir`, `Stage`, `Upload`, `Phase`) | SYSTEM, through `tests/azure/launch-task.py` (stages may be chained in one task); each stage zips its folder and PUTs it to the container named by `Upload` (a container URL with a write-only SAS) as `<Stage>.zip`, so run one VM per stage name or the uploads overwrite each other. The cut, regen and rebuild stages crash the VM (one VM each) and arm a startup task that runs `-Phase after` when it restarts; wait for `<Stage>-after.done`. If that task is missing after the restart, launch the same script with `-Phase after` (it keeps the crash copies already made) |
| `tests/azure/seed-refs-compress.ps1` | Windows Server 2025 VM (parameter `Dir`) | SYSTEM, through `launch-task.py`; it writes `progress.txt` (poll it) and per-volume JSON; pack the folder with `tar.exe -czf` (fixed VHDs are over 2 GiB) |
| `tests/azure/seed-dedup.ps1` | Windows Server 2012 R2 or later VM (2012 R2: restart once after the first launch installs the feature) with a data volume (parameters `Dir`, `Tag`) | SYSTEM, through `launch-task.py` (about 10 minutes, most of it hashing the VHD); copy the VHD and manifest out of a snapshot with `cdexp cp`, check `vhd_sha256`, zero free clusters, `xz -9` |
| `tests/azure/seed-dedup-orphans.ps1` | The same as `seed-dedup.ps1` (about 15 minutes). `launch-task.py` embeds the script in what it prints: generate it again after editing the seed | The same |
| `tests/azure/seed-dedup-recall.ps1` | The same; it hashes a 5 GiB VHD. With `Get-FileHash` (4 KiB reads) that took 47 minutes on 2016 on an 8 GiB Standard SSD data disk and 2 on 2012 R2; read 1 MiB at a time it took 1.5 minutes on 2019. Give `wait-task.sh` an hour | The same |
| `tests/azure/seed-vhd-set.ps1` | Windows with Hyper-V (parameters `Dir`, `Tag`). For checkpoints, Windows Server with the Failover-Clustering feature installed (it brings the shared VHDX filter, `svhdxflt`; no cluster is made) on a VM size with nested virtualization (Standard_D2s_v3, security type Standard) | As SYSTEM, through `launch-task.py` on Azure (`prlctl exec` on the owner's Windows 11 VM). It attaches the filter to the set's volume and takes each checkpoint as a recovery checkpoint of a VM group (Checkpoint-VM refuses a VM with a shared drive). Each step's files are copied to `DIR\vhds-TAG-STEP`; on storage that cannot share a disk (Windows 11) it stops after the base step and says why in the manifest. Under a minute |
| `tests/azure/seed-hyperv-checkpoints.ps1` | Windows with Hyper-V (parameters `Dir`, `Tag`) | As SYSTEM via `prlctl exec` on the owner's VM; the chain is copied to `DIR\avhdx-TAG-disks` before the VM is removed (removing it merges the checkpoints into the base and deletes the `.avhdx` files). Right after Checkpoint-VM, Get-VMHardDiskDrive can still name the previous disk; the seed waits for the new `.avhdx` (writing to the parent instead broke the chain on the first run). Under a minute |
| `tests/azure/seed-udf-streams.ps1` | Windows 10/11 or Server 2019+ (parameters `Dir`, `Tag`); the fixtures came from the owner's Windows 11 Parallels VM | As SYSTEM: `prlctl exec VM powershell -File` on a copy in the guest (the Mac's home is `\\Mac\Home` there), results copied back the same way; check `vhd_sha256` per volume, `xz -9`. It takes under a minute |
| `tests/azure/seed-vhdx.ps1` | Windows Server 2022 VM (parameter `Dir`) | SYSTEM, through `launch-task.py`; zip the folder, copy it out of a snapshot with `cdexp cp`, check the hashes against `manifest.json` |
| `tests/azure/seed-refs.ps1` | Windows Server 2019, 2022 or 2025 VM (parameters `Dir`, `Tag`, `ClusterKB`, `SizeMB`) | SYSTEM, as a scheduled task started by `tests/azure/launch-task.py` (run-command ends long scripts early); it writes `refs-TAG.progress`, `.transcript` and `.error` beside the VHD |

Seeds started by `launch-task.py` run as a scheduled task. Give it every seed a VM is to run, as further
`SCRIPT ARGS` pairs, so the VM goes from one to the next without waiting for another launch (for example
`seed-dedup.ps1` then `seed-dedup-orphans.ps1`). Wait with `tests/azure/wait-task.sh`, one per VM in the
background, so each VM is copied out and deleted as soon as it is done rather than when the slowest one is; it
gives up after twice the expected time.

`seed-refs.ps1` builds `DIR\refs-TAG.vhd` (a ReFS volume, detached at the end) and `refs-TAG.json` (Windows'
manifest of it). Copy both out of a snapshot of the VM's disk with `cdexp azure open --snapshot` and
`cdexp cp`, check the VHD's SHA-256 against `vhd_sha256` in the manifest, then compress them with `xz -9`.
Never attach the VHD on another Windows version: mounting upgrades a ReFS volume. If the VHD sat on a
BitLocker volume (the Server 2022 test VM's `T:`), its unwritten space reads as random bytes (BitLocker
decrypting zeros) and does not compress: zero every block whose ciphertext on the disk is all zeros first,
as was done for `refs-2022.vhd.xz` (see the research log, section 24).

`seed-linux-ade.sh` partitions and formats the LUN 0 data disk as ext4 (label `azvhd-data`) if it
has no partition yet, mounts it at `/data` by UUID through `/etc/fstab` (as Azure Disk Encryption
requires), and writes `/data/evidence-data/` with `data-known.txt`, `random-20M.bin` and a
`SHA256SUMS`. After enabling encryption, both the OS and data volumes can be unlocked with
`cdexp unlock ... --keyvault` and checked. The OS volume uses a detached LUKS header on the boot
partition (`/luks/osluksheader`), which Cloud Disk Explorer finds by itself; the data volume has its header in
place.

`seed-linux.sh` creates `/evidence-test/` with:

| Item | Exercises |
|---|---|
| `known.txt` | Basic read |
| `random-50M.bin` (50 MiB from `/dev/urandom`) | A large file with several extents |
| `ünïcødé-名前.txt` | Non-ASCII names |
| A file whose name contains ANSI escape sequences | Terminal-escape handling |
| `sub/deeper/nested.txt`, `.hidden/secret.txt` | Nesting, hidden directories |
| `link-to-known` (symbolic link), `hardlink-to-known` (hard link) | Links |
| `user.azvhd` extended attribute on `known.txt` (if `setfattr` exists) | Extended attributes |
| `deleted.txt`, written, synced and removed | Deleted file handling (ext deleted entries are not indexed) |
| `SHA256SUMS` | `sha256sum` of every regular file, relative paths |
| A `curl ... | bash` line appended to `/root/.bash_history`, and `/etc/cron.d/azvhd-test` | Content for `collect -t linux` to find |
| `lsblk.txt`, `df.txt` | The VM's view of its disks, for comparison with `cdexp info` |

`seed-windows.ps1` creates `C:\EvidenceTest\` with:

| Item | Exercises |
|---|---|
| `known.txt` | Basic read |
| `random-50M.bin` (50 MiB, seeded `Random(42)`) | A large file |
| `invoice.pdf` with a `Zone.Identifier` alternate data stream | `PATH:STREAM`, `stat` streams |
| `ünïcødé-名前.txt` | Non-ASCII names |
| `sub\deeper\nested.txt` | Nesting |
| `deleted.txt`, written then removed | Deleted MFT records |
| `hardlink-to-known.txt` | NTFS hard links (same `@N`) |
| `SHA256SUMS.txt` | Lower-case SHA-256 and relative path (with `\` separators) of every file |
| Scheduled task `AzvhdTestPersistence` | Content for `collect -t windows` to find |

Addresses in the seeded content use `198.51.100.7`, from the TEST-NET-2 documentation range.

#### Procedure

Use a dedicated test subscription or resource group. Never use production VMs.

1. Create the test VMs (for example a Windows Server VM, an Ubuntu VM, a RHEL VM with LVM, and VMs
   with Azure Disk Encryption enabled).
2. Seed each one:

   ```sh
   az vm run-command invoke -g RG -n VM --command-id RunShellScript --scripts @tests/azure/seed-linux.sh
   az vm run-command invoke -g RG -n VM --command-id RunPowerShellScript --scripts @tests/azure/seed-windows.ps1
   ```

3. Snapshot the OS disk and open it with Cloud Disk Explorer:

   ```sh
   cdexp azure open VM-OS-DISK --snapshot --name test-linux
   cdexp info test-linux
   ```

   For Azure Disk Encryption, also run `cdexp unlock test-linux -v LABEL --keyvault`.
4. Extract the seeded directory and check it:

   ```sh
   cdexp cp test-linux /evidence-test -r -o ./out-linux
   (cd ./out-linux/evidence-test && sha256sum -c SHA256SUMS)     # macOS: shasum -a 256 -c
   ```

   `cp` replaces control characters in file names with `_`, so the file whose name contains escape
   sequences is written under a different name and `sha256sum -c` reports it as missing. Compare
   its hash in `cdexp-manifest.csv` instead.

   On Windows evidence, `SHA256SUMS.txt` uses `\` in paths and CRLF line endings, and may start
   with a UTF-8 byte order mark (Windows PowerShell 5 writes one). Convert it before checking:

   ```sh
   cdexp cp test-win /EvidenceTest -r -o ./out-win
   cd ./out-win/EvidenceTest
   perl -pe 's/^\xEF\xBB\xBF// if $. == 1; s/\r$//; s#\\#/#g' SHA256SUMS.txt | sha256sum -c
   ```

5. Check the other features by hand:
   - `cdexp cat test-win '/EvidenceTest/invoice.pdf:Zone.Identifier'` shows the `HostUrl` line.
   - `cdexp ls test-win /EvidenceTest -l` shows `deleted.txt` with the `x` flag and `invoice.pdf`
     with one stream.
   - `cdexp ls test-linux /evidence-test` shows the escaped name, and your terminal colors don't
     change.
   - `cdexp stat` on `known.txt` and `hardlink-to-known.txt` shows the same `ref`.
   - `cdexp collect ... --dry-run` lists `.bash_history`, the cron file, or the scheduled task.
   - The manifest's SHA-256 values match `SHA256SUMS`.
6. Clean up: `cdexp azure close NAME --delete-snapshot`, and delete the test VMs.

Record results, timings and any differences in the [research log](research-log.md).

## Adding tests

- **Bound work over evidence with `cdexp/bounded.py`.** Evidence is the attacker's input: a list kept from it is a
  `Capped` (the first N, the rest counted and said), a set of its values a `Distinct` (capped by distinct values),
  and a time from it goes through `local_time` or `utc_text` (they never raise; Windows' `fromtimestamp` refuses any time before 1970 or past 3001).
  `tests/test_bounded.py` holds the raw forms (`len(x) < MAX_...` caps, bare `fromtimestamp`) at their counts of
  2026-12-19, so a new one fails there; lower the counts as old code moves over. These patterns were 15 of 78
  commits on 2026-12-19, each a commit security review's follow-up.
- **Count work, not seconds.** A test that hostile input costs little gives the most it may take with
  `tests/workcount.py`: `at_most(N, module)` counts the Python run in a module and stops it past N, and `Bytes` counts
  what is searched and copied of a file. A bound on the time fails on a busy machine, passes a lost guard on a fast one,
  and is looked at only after a call that may never return. Give N as two to six times what the code takes now, and see
  the test fail with the guard taken out. Neither count sees inside other C calls: a regular expression's backtracking,
  a real timeout or a child process keeps a clock, several times wider than it needs, and says why.
- **Put tests next to the matching file**: `test_blob.py` for `blob.py`, and so on. Add a new
  `tests/test_<module>.py` for a new module.
- **Never touch real configuration.** Use the `env` fixture pattern (`monkeypatch.setattr(cli,
  "CACHE", ...)` and `CONFIG`) for anything that goes through `cli`.
- **Never call Azure.** Stub `azure.az` as `test_azure.py` does, and assert on `fake.writes()` for
  anything that could change a subscription.
- **Filesystem behavior goes against real filesystems.** Prefer adding content to the
  multi-filesystem fixture (edit `make-images.sh`, rebuild, commit the image and manifest) over
  mocking dissect. A new prefetch planner needs a test that its index equals a plain walk, like
  `test_planner_index_matches_plain_walk`.
- **Remote paths go through `range_server`.** Parametrize with `remote` in `[False, True]`, as
  `test_fat_end_to_end` does, so the local and HTTP paths are both covered.
- **Check for secret leaks.** The `range_server` URL contains `sig=SECRET`. Assert that `SECRET`
  is absent from anything a new feature prints, logs, writes or returns.
- **Treat parsers as attack surface.** For new parsing code, add a malformed-input test and a fuzz
  loop like `test_fuzzed_records_never_raise`. Hostile names (`..`, `/`, `\`, NUL, control and
  escape characters) belong in path-handling tests.
- **GUI security properties are tested through HTTP.** Use the `server` fixture's `Client`, which
  already checks CORS and cache headers on every response.
- **Keep tests offline and fast.** The full suite runs in well under a minute on a laptop. Large
  fixtures should be session-scoped, like `fat_image`.
- **Images that need a platform tool** at test time should skip cleanly when it is missing, as
  `fat_image` does with `pytest.skip`. Better, generate them once and commit them compressed, as
  with `multi-fs.img.gz`. Keep committed fixtures small.
- **Don't commit evidence or secrets.** No real disk images, SAS URLs, subscription IDs or keys in
  tests. Use the documentation address ranges and the all-zero subscription ID that
  `test_azure.py` uses.


## Fuzzing

`tests/fuzz/fuzz_filesystems.py` corrupts random bytes in the metadata area of the multi-filesystem
fixture. That covers ext4 group descriptors and inode tables, XFS AG headers and inode B+trees, the
NTFS MFT, and the GPT. Each corrupted image goes through the full open, prefetch and index
pipeline in a subprocess with a time limit.

```sh
python tests/fuzz/fuzz_filesystems.py 200 SEED ext,xfs,ntfs,gpt
```

The acceptable outcomes are "indexed" (with whatever can still be read) and a clean "rejected".
A hang, a crash or an internal error counts as a failure. The script exits non-zero on a hang or
crash.

Latest runs (2026-10-12): 380 corrupted volumes, then 310 more (exFAT included) that also read every
file's contents. The first run found an ext4 crash on names that
aren't valid UTF-8 (fixed). Since then there have been no timeouts, crashes or internal errors.
`tests/test_mftfast.py` separately fuzzes the MFT record parser with 3,000 mutated records.

`tests/fuzz/fuzz_wof.py` mutates, truncates and extends the captured WOF streams (XPRESS and LZX).
Each one must either decode to the full size or raise `WofError`. The first run of 3,000 found 542
crashes, all one bug: XPRESS code lengths that over-subscribe the Huffman code overflowed the lookup
table with `IndexError`. After the fix, 6,000 runs with two seeds produced no failures.
`tests/test_wof.py` runs 300 of them on every test run.

`tests/fuzz/fuzz_spaces.py` corrupts the `SDBB` records and the disk GUID of one member of the
synthetic Storage Spaces pool, then parses, reassembles and reads the space. 150 runs: 63 clean
`SpacesError` rejections, 87 reassembled (the damage hit fields Cloud Disk Explorer doesn't use, or the
interleave check still found exactly one layout), and no other exceptions, hangs or crashes. Rerun after
mirror support (2026-10-13): 150 runs, 90 reassembled, 60 `SpacesError`, no other failures.

`tests/fuzz/fuzz_lvm.py` corrupts the LVM label, metadata header and text metadata of a disk image
you provide. No LVM fixture is committed, because the test disk's metadata names a real VM. On
the RHEL 9 test disk, 200 runs each listed all 5 logical volumes or cleanly none, with no
exceptions, hangs or crashes.
