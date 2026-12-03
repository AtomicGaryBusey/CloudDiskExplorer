# Black-box tests of Cloud Disk Explorer

A test set written from Cloud Disk Explorer's published requirements and user documentation only, as
ISO/IEC 27041 (5.9.1, 7.2) asks: tests that do not share the developers' assumptions because they were not
written from the code or from the developers' own tests.

## How it was written

- The requirements are those `cdexp validation` publishes (10 functions, 43 requirements, each with an
  expected result). The "test:" lines name the developers' tests; those files were not opened.
- The tests were written by an AI agent (Claude, an Anthropic model) that was told not to read the source
  (`cdexp/`, `frontend/`, `hatch_build.py`), the developers' tests (`tests/*.py`, `tests/conftest.py`,
  `tests/helpers/`, `tests/gui/`, `tests/fuzz/`), `TODO.md`, `CHANGELOG.md`, `docs/research-log.md`,
  `docs/architecture.md`, `docs/reference/` or the git history.
- **This is independence of process, not of organisation.** The agent is a model of the same family the
  developers used to write cdexp and its tests, so it may share their habits of thought. The reading rule was
  an instruction the agent followed, not something a tool enforced. A reviewer should weigh the set
  accordingly; an independent organisation's test set would be stronger evidence.
- cdexp is driven only as a program: `python -m cdexp ...` in a subprocess, and the tests examine stdout,
  stderr, the exit status and the files it writes. Nothing imports cdexp. Each test has its own
  `CDEXP_CONFIG` and `CDEXP_CACHE` in its `tmp_path`.
- Expected values come from the documentation, from the fixtures' ground-truth files and build scripts,
  or from computation here (hashlib, sqlite3, zipfile, and inputs built here). No expected value was taken
  from cdexp's output. The agent did run cdexp on test inputs while writing the tests to learn the shape of its
  output (column names, which stream a note is on, the wording of a line the documentation quotes only in
  part); where an assertion uses such wording, the fact asserted is the documented one.
- Inputs the documentation gives no fixture for are built here (`bb_builders.py`): zip archives (an archive
  opens as volume 0, so this is how the tests put their own files in front of cdexp), SQLite databases with
  deletions, a `-wal` and a dropped table, Windows registry hives with old- and new-format transaction logs
  (from the published regf format description; each hive is first checked with regipy, an independent parser,
  and the Marvin32 used for the new-format logs was written from its description), and CRC-32C for VHDX header
  edits (MS-VHDX).
- Damaged inputs are made from copies; nothing in `tests/fixtures/` is changed.

## Amendments

Changes the developers made to this set after it was written, each because a published requirement or the
documentation changed. They weaken its independence for the tests named, and are listed so a reviewer can see them.

- 2026-12-03, `test_bb_export.py::test_a_short_read_is_an_error_and_leaves_no_partial_file`: a file that could not be
  copied now has a manifest row noting `NOT EXPORTED` (cli.md, "The manifest", from 2026-12-02; requirement
  export-6). The test asserted the earlier behaviour, that such a file has no row; it now asserts the row.
- 2026-12-03, `test_bb_export.py::test_a_planted_symlink_does_not_lead_outside`: it skipped on all of Windows
  ("symbolic links need privileges"). It now runs there: with a symbolic link where Windows allows one, and with a
  junction where it does not. What it asserts is unchanged.

## Running

```sh
.venv/bin/python -m pytest -q -p no:cacheprovider --basetemp /tmp/bb-temp tests/blackbox
rm -rf /tmp/bb-temp
```

About 90 seconds on a MacBook Air (the VHDX tests read three 2 GiB disks whole). The run needs about 5 GB of
temporary space and no network. pytest also loads `tests/conftest.py`; this set uses none of its fixtures.
Findings are marked `xfail(strict=True)`, so the run stays green while they are open and turns red when one
is fixed (then remove the mark).

## Files

| File | Covers |
|---|---|
| `conftest.py` | the `cdexp` runner (isolated config and cache), unpacked fixtures |
| `bb_builders.py` | inputs built here: zip, SQLite, regf hives and logs, Marvin32, CRC-32C |
| `test_bb_ewf.py` | ewf-1 to ewf-5; info's case details; extra and truncated segments; check-image on other sources |
| `test_bb_vhdx.py` | vhdx-1 to vhdx-5; info's image line; a missing parent; `parents:` and `chain:` |
| `test_bb_hashset.py` | hashset-1 to hashset-4; `--show`, PATHs, registered sets, JSON |
| `test_bb_grep.py` | grep-1 to grep-4; `--name`, `--under`, `--exclude`, `--max-size`, JSON rows |
| `test_bb_fat.py` | fat-1 to fat-5; the image before deletion |
| `test_bb_listing.py` | listing-1, listing-3; info, cat ranges, streams, stat, `@N`, case rules, ls order, tree, find, exit statuses, read-only evidence, index metadata |
| `test_bb_export.py` | export-1, export-3, export-4 (the part every platform has); streams, no overwriting, short reads, permissions, planted symlinks, collect |
| `test_bb_registry.py` | reg-1 to reg-5; case-insensitive keys, case duplicates, damaged hives |
| `test_bb_sqlite.py` | sqlite-1 to sqlite-5; `-wal` alone, filters |
| `test_bb_timeline.py` | timeline-1, timeline-2 (with `mactime` when installed); `--fractions`, deleted entries, ext and XFS |
| `test_bb_robustness.py` | damaged MFT records, zip members, gzip streams, a truncated image, terminal escapes |

### Not covered

- **listing-2** (the prefetching index is the plain walk's): the prefetch planners cannot be switched off
  from the command line, so a black-box test cannot compare the two.
- **export-2** (the GUI's manifest has the CLI's columns): the GUI was out of scope; the CLI's header is
  checked against cli.md's column list instead.
- **export-5** (stop before the destination disk fills): needs a nearly full destination file system, which
  could not be made without mounting a disk image on the test machine.
- **export-4**, Windows part: names Windows cannot hold are changed only on Windows (cli.md); on macOS only the
  platform-independent sanitising (control characters, `..`) is tested, and the manifest's reason column for a
  renamed row is not asserted.
- **ewf-1** asks for agreement with dissect.evidence; this set compares with the raw floppy the images were made
  from (ewf/README.md), which is stronger ground truth but not the requirement's wording.
- **reg-3**'s published Marvin32 vectors were not available offline. The evidence instead is that the Marvin32
  written here from its description and cdexp's agree on every entry (an entry is applied only when its hashes
  check, and a changed byte stops it).

## What was read

- `cdexp validation` (requirements; the `test:` file names were not opened) and `--help` of `reg`, `sqlite`,
  `hashset`, `grep`, `fat-orphans`, `check-image`, `timeline`, `cp`.
- `docs/user-guide/cli.md`: Installation, Command summary, Concepts (DISK argument, VHD and VHDX, Volume labels,
  Archives, EnCase images, L01, Split sets, inner:, Path syntax, The index, Deleted FAT entries, Output
  conventions, Timestamps), and the commands info, index, ls, tree, reg (with Transaction logs), find, stat, File
  types, cat, read, hashset, sqlite, cp and The manifest, collect, check-archive, fat-orphans, grep, check-image,
  timeline; Exit status, Environment variables, Files keys and caches, The audit log.
- `docs/forensics/evidence-handling.md`, `docs/platforms.md`, and the "Fixtures" section of `docs/testing.md`.
- Ground truth: `tests/fixtures/manifest.json`, `ewf/README.md`, `ntfs-meta.json`, `timecheck.json`,
  `avhdx-win11.json`, the `manifest.json` inside `vhdx-windows.tar.xz`; the build scripts `make-images.sh`,
  `make-vhdx.sh`, `make-floppy.sh`, `make-ntfs-meta.sh`, `make-fat-deleted-windows.ps1`,
  `make-fat-orphan-windows.ps1`, and the four lines of `tests/azure/seed-timecheck.ps1` that stomp
  `api-stomped.txt` (found with grep in that one file).
- `pyproject.toml`'s `[tool.pytest.ini_options]`; regipy's own `RegistryHive.__init__` (to see that it takes the
  first cell as the root key).

## FINDINGS

The agent marked each finding's tests `xfail(strict=True, reason="finding N: ...")`. The developers then
checked each one against the code. All six were real, and all six were fixed in the same change that added this
set (2026-11-22). The xfail marks are removed, so the tests now pass. Commands are as the tests run them, with
`CDEXP_CONFIG` and `CDEXP_CACHE` set to empty folders.

| Finding | Cause, as the developers found it | Fix |
|---|---|---|
| 1 | dissect.util's `wintimestamp` converts a FILETIME through a float, which loses about a microsecond at present-day times | key times are read from the key's FILETIME itself, exact to 100 ns (`registry.key_written_ns`), everywhere a key's time is used |
| 2 | cli.md had not followed eleven schema changes | cli.md states the current number; a developer test and this set's test hold it to the code |
| 3 | SQLite writes a 4-byte freeblock header over each deleted cell, and with small numbers that destroys the record's header | such cells are read from the types that follow, inside the page's freeblocks, where what was lost is known; the rowid is reported lost |
| 4 | the set-GUID check ran only when both segments carried one | a later segment with no GUID, where the first records one, is refused |
| 5 | listing a bare `.gz` decompresses it, and that step was outside the check's error handling | a `bad` row for `(archive)`, exit status 1 |
| 6 | a torn record, or attributes that stop short of their end marker, were dropped without being counted | both are counted and warned of; a damaged record keeps what it held before the damage (index schema 21) |

The findings as the agent wrote them:

**Finding 1. `reg --json` does not give a key's write time as written.**
`test_bb_registry.py::test_reg_json_written_time_is_exact`. A hive built here (in a zip at
`/Windows/System32/config/SYSTEM`) gives key `Test` the FILETIME 133594529291234567, that is
2024-05-06T07:08:09.1234567Z. `cdexp reg --json hive.zip /Windows/System32/config/SYSTEM Test` prints
`"written": 1714979289123455000`; the exact value is 1714979289123456700 ns (FILETIME has 100 ns steps, so it
converts exactly). The result is 1.7 µs off, and is not the microsecond value either (that would end in
...123456000). reg-2 expects "the key's written time as written"; cli.md "Timestamps" says times are kept as
nanoseconds. The text output (whole seconds) is right.

**Finding 2. The index schema version in cli.md is out of date.**
`test_bb_listing.py::test_index_schema_is_the_documented_one`. cli.md "The index": "An index is reused only if
it was completed, has the current schema version (9)". `cdexp index -v 0 multi-fs.img` prints
`"schema": "20"`. Probably the documentation, not the program, is behind.

**Finding 3. `sqlite` recovers no deleted row from a freeblock.**
`test_bb_sqlite.py::test_live_and_deleted_rows[middle]`, `[three-adjacent]`, `[two-apart]`. A database
`people(id INTEGER PRIMARY KEY, name TEXT, note TEXT)` with five rows inserted in id order, then rows deleted
(`PRAGMA secure_delete=OFF`, the SQLite default; this Python's build has it on), in a zip:
`cdexp sqlite --format csv s.zip /data/people.db`. When the deleted row is the last one inserted (its cell next to
the page's unallocated space) it is listed as `deleted` with its values. When it is any other row, it becomes a
freeblock (its first four bytes overwritten by the freeblock header, the rest of the record left as it was:
the bytes `person-3` and its note are in the file) and cdexp lists nothing for it. Deleting ids 1, 2 and 3
together (one merged freeblock, in which the cells of ids 1 and 2 keep their headers intact) recovers none of
the three. sqlite-1 expects "the deleted one as deleted with its values"; cli.md says deleted records are
"carved from a page's free space". A dropped table's rows on the freelist (sqlite-3) are recovered.

**Finding 4. An E01 set accepts a second segment without the set's GUID.**
`test_bb_ewf.py::test_a_segment_without_the_sets_guid_is_refused`. `case.E01` = `ewf/encase6-split.E01`
(EnCase 6, which records a set GUID), `case.E02` = `ewf/ftk-split.E02` (segment 2 of FTK Imager's acquisition
of the same floppy, which carries no GUID). `cdexp info case.E01` succeeds and shows
`set GUID: 88fa7bb4-...`, and `cdexp check-image case.E01` reports `md5 check: matches`,
`sha1 check: not stored in the image`, `verified: True`. cli.md: each segment "must carry the next segment
number and, when the writer records one, the set's GUID"; "a missing, extra or foreign segment stops the
command"; ewf-4 expects "belongs to another image". The bytes read are right (the same media), so no wrong data
results here, but the set is not the one acquired, and a verification report says it verified.

**Finding 5. `check-archive` stops with an unexpected error on a damaged gzip stream.**
`test_bb_robustness.py::test_a_damaged_gzip_stream_is_reported_bad[trailer]`, `[body]`. A gzip file made with
Python (`gzip.compress(bytes(range(256)) * 400, mtime=0)`) with one bit changed in its CRC-32 or in its
compressed body: `cdexp check-archive --csv bad.bin.gz` prints `cdexp: error: ArchiveError: corrupt compressed
data: Error -3 while decompressing data: incorrect data check` and exits 2. cli.md "check-archive": a gzip
stream is checked by its own CRC-32 and size, problems met while listing are `bad` rows for `(archive)`, and
"the command exits with status 1 when any member is `bad`"; cli.md "Exit status" reserves 2 for argument errors
and unexpected errors. Nothing is read as other data (`cat` fails too), so this is a reporting defect.

**Finding 6. A damaged NTFS MFT record disappears from the index silently.**
`test_bb_robustness.py::test_a_malformed_mft_record_is_counted[length]`, `[garbage]`, `[fixup]`. In a copy of
`multi-fs.img`, the MFT record of `/dir1/many-150.txt` (found by `FILE` and its UTF-16 name) is damaged three
ways: its first attribute's length set to 0x00FFFFF0; everything after the 0x30-byte header overwritten with a
byte pattern; the update sequence bytes at the end of its first sector changed. In each case
`cdexp index -v 2 mft.img` exits 0 with `"corrupt_records": "0"` and no warning, `names` drops from 323 to 322
(and `records` from 372 to 371 for the last two), and `stat`/`find` no longer know the file
(`not found: /dir1/many-150.txt`). cli.md "The index": "Malformed MFT records are skipped and counted. The build
prints `warning: N MFT records could not be parsed (segments ...)`"; evidence-handling.md tells the examiner
to watch the corrupt-record count. Every other file still reads correctly
(`test_other_files_survive_a_damaged_mft_record` passes).

### Documentation ambiguities

- **A1. ntfs-meta.json's stomped file cannot show $FILE_NAME's own times.** make-ntfs-meta.sh sets
  `/stomped.txt`'s times through ntfs-3g (`system.ntfs_times`), which writes them into `$FILE_NAME` as well;
  `cdexp stat` shows both sets equal, which is consistent with the image. timeline-1 is therefore tested on
  `timecheck.vhd`, whose `api-stomped.txt` Windows stomped through the API (only `$STANDARD_INFORMATION`
  changes); there the `($FILE_NAME)` line has its own times, as required. Not a cdexp defect.
- **A2. A mixed E01 set whose first segment has no GUID.** `ftk-split.E01` with `encase6-split.E02` (each from
  a different acquisition) is read, and check-image compares the media with the other acquisition's stored
  SHA-1 (`sha1 check: matches`, `verified: True`). cli.md does not say what is checked when the first segment
  records no GUID; the test asserts only that the bytes read are the media's.
- **A3. Transaction log entries older than the hive.** With a hive whose secondary sequence number is 20 and a
  new-format log holding entries 9 and 10, cdexp applies nothing and says nothing, and `--apply-unordered-logs`
  applies nothing either. cli.md says "Log entries that do not continue the hive's sequence are reported, not
  applied" and that `--apply-unordered-logs` applies them "from the first entry the logs hold". Entries newer
  than the hive (25 and 26 against 20) are reported and applied with the flag as documented. Whether the
  documentation means older entries too is not clear; the test asserts only that they are not applied.
- **A4. ewf/README.md and FTK's SHA-1.** README gives `-d sha1` for all four sets but also says FTK's has no
  digest section; check-image reports `sha1 check: not stored in the image` for it, which ewf-2's expected
  result ("sha1 check: matches") does not allow for. The test expects "not stored" for FTK's set.
- **A5. `grep`'s columns.** (Answered 2026-11-25: cli.md lists `note` and what it holds.) cli.md lists `path`, `offset`, `pattern`, `encoding`, `context`, `size`, `deleted`,
  `ref`; the output also has `note`, which is where grep-3's "more" marker is. The tests accept the extra column.
- **A6. `cp` of a path that is not in the volume.** (Answered 2026-11-25: cli.md says a path not found stops
  the command before anything is copied.) cli.md "cp" (Errors) describes per-file failures (`! PATH`,
  the summary, status 1); a path that is not found instead stops the command before anything is copied
  (`not found: PATH`, status 1). Both are status 1; the tests assert only that.
