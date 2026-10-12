# Testing azvhd

azvhd has two kinds of tests:

- **Automated tests** in `tests/`, run with pytest. They need no network access and no Azure
  account. A local HTTP server stands in for a SAS URL.
- **Azure integration checks**: real VMs seeded with known files, snapshotted and read with azvhd,
  then the extracted files are verified against checksums recorded on the VM. These are run by hand.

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

pytest is configured in `pyproject.toml` (`testpaths = ["tests"]`).

### Platform notes

Two fixtures provide real filesystem images:

- `multi_fs_image` (ext4, XFS and NTFS) is decompressed from a committed file, so its tests run on
  every platform with no extra tools.
- `fat_image` is built at test time with macOS `hdiutil`. On other platforms its tests are
  **skipped** (pytest reports them as `s`). They include the end-to-end CLI tests and the GUI
  browse, download and export tests. Check the skip count before relying on a run made on Linux or
  Windows.

One skip is expected everywhere: `test_planner_index_matches_plain_walk[ntfs]`, because NTFS has no
directory-walk builder to compare against.

## Fixtures

Defined in `tests/conftest.py`, plus a few per-file fixtures.

| Fixture | Scope | What it provides |
|---|---|---|
| `range_server` | function | A function `serve(path) -> url`. It starts a local `ThreadingHTTPServer` on `127.0.0.1` that serves the file with HTTP `Range` support: `HEAD` returns `Content-Length` and an `ETag`; `GET` requires a `Range: bytes=START-END` header and returns `206`. The URL has a fake SAS query, `?sv=test&sig=SECRET`, so tests can assert that `SECRET` never appears in output, logs, manifests or API responses. `serve.handler.requests_seen` records the requested ranges. The server does not implement Get Page Ranges, so `allocated` is `None` unless a test sets it. |
| `fat_image` | session | A 40 MB disk image with an MBR and one FAT32 partition, built with `hdiutil create -fs "MS-DOS FAT32" -layout MBRSPUD`, mounted, filled with `/Windows/System32/hello.txt` (`hello from fat\n`) and `/big.bin` (3 MiB + 123 random bytes), detached, and converted to a raw `.cdr` image. Skipped if `hdiutil` is missing. |
| `multi_fs_image` (`test_filesystems.py`) | session | `tests/fixtures/multi-fs.img.gz` decompressed to a temporary file. See [The multi-filesystem fixture](#the-multi-filesystem-fixture). |
| `env` (`test_cli.py`, `test_gui.py`) | function | Points `cli.CACHE` and `cli.CONFIG` at a temporary directory, so tests never touch your real configuration or cache. |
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

## What each test file covers

### `tests/test_blob.py`: the remote block layer

| Test | Checks |
|---|---|
| `test_redact_drops_sas` | `redact` removes the query string |
| `test_random_reads_match` | Reads at assorted offsets and lengths, including across pages and at the end, match the source |
| `test_cache_persists_and_audit_has_no_secret` | A prefetch uses the expected number of requests; reopening reads everything from the cache with only a `HEAD`; `audit.jsonl` and `source.json` do not contain the SAS token; every audit line has a `method` |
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

### `tests/test_cli.py`: the command line

| Test | Checks |
|---|---|
| `test_fat_end_to_end[local]`, `[remote]` | `add`, `info`, `ls`, `cat`, `cp` (file contents, manifest SHA-256), `tree`, on the FAT image both as a local file and through `range_server`; `SECRET` never appears in output or the manifest |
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
| `test_close_refuses_to_delete_foreign_snapshot_without_changes` | `close --delete-snapshot` on a snapshot azvhd didn't create makes no writes, not even a revoke |
| `test_open_disk_with_snapshot_then_close_deletes_it` | A snapshot created by `open --snapshot` is recorded as created by azvhd, and `close --delete-snapshot` revokes then deletes it |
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
| `test_browse_download_export[local]`, `[remote]` | The whole flow: `not_indexed`, index job, `ls`, `entry`, `find`, header download, tickets (single use, bound to one volume and path, expiry, token required to issue), export with manifest and hashes, repeated exports never overwrite, export validation |
| `test_export_uses_shared_safe_destination` | The GUI export uses `files.safe_destination`; hostile names stay inside the output folder; a planted symlink is refused |
| `test_shared_paths_resolve_by_ref` | With a live and a deleted entry on one path, `resolve_entry` picks by `ref` and defaults to the live one |
| `test_cp_manifest_header_matches_gui` | `azvhd cp` and the GUI export write the same manifest columns |
| `test_volume_labels_with_slashes_route` | An encoded `lvm:vg/lv` label routes as one segment |

## Azure integration checks

Unit tests can't show that azvhd reads real Azure disks correctly: real NTFS and ext4 volumes, LVM,
BitLocker under Azure Disk Encryption, fragmented files, and Azure's managed-disk export endpoints.
For that, azvhd is checked against test VMs seeded with known content.

> [!NOTE]
> `pyproject.toml` declares a pytest marker, `azure` ("needs AZVHD_TEST_SAS_DIR with live SAS
> URLs"), but no test uses it yet. The procedure below is manual.

### Seed scripts

| Script | Target | Runs as |
|---|---|---|
| `tests/azure/seed-linux.sh` | Linux VM | root, through `az vm run-command invoke` |
| `tests/azure/seed-windows.ps1` | Windows VM | SYSTEM, through `az vm run-command invoke` |
| `tests/azure/seed-linux-ade.sh` | Ubuntu VM with a data disk at LUN 0, before enabling Azure Disk Encryption | root, through `az vm run-command invoke`; then run `seed-linux.sh` too |

`seed-linux-ade.sh` partitions and formats the LUN 0 data disk as ext4 (label `azvhd-data`) if it
has no partition yet, mounts it at `/data` by UUID through `/etc/fstab` (as Azure Disk Encryption
requires), and writes `/data/evidence-data/` with `data-known.txt`, `random-20M.bin` and a
`SHA256SUMS`. After enabling encryption, both the OS and data volumes can be unlocked with
`azvhd unlock ... --keyvault` and checked.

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
| `lsblk.txt`, `df.txt` | The VM's view of its disks, for comparison with `azvhd info` |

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

### Procedure

Use a dedicated test subscription or resource group. Never use production VMs.

1. Create the test VMs (for example a Windows Server VM, an Ubuntu VM, a RHEL VM with LVM, and VMs
   with Azure Disk Encryption enabled).
2. Seed each one:

   ```sh
   az vm run-command invoke -g RG -n VM --command-id RunShellScript --scripts @tests/azure/seed-linux.sh
   az vm run-command invoke -g RG -n VM --command-id RunPowerShellScript --scripts @tests/azure/seed-windows.ps1
   ```

3. Snapshot the OS disk and open it with azvhd:

   ```sh
   azvhd azure open VM-OS-DISK --snapshot --name test-linux
   azvhd info test-linux
   ```

   For Azure Disk Encryption, also run `azvhd unlock test-linux -v LABEL --keyvault`.
4. Extract the seeded directory and check it:

   ```sh
   azvhd cp test-linux /evidence-test -r -o ./out-linux
   (cd ./out-linux/evidence-test && sha256sum -c SHA256SUMS)     # macOS: shasum -a 256 -c
   ```

   `cp` replaces control characters in file names with `_`, so the file whose name contains escape
   sequences is written under a different name and `sha256sum -c` reports it as missing. Compare
   its hash in `azvhd-manifest.csv` instead.

   On Windows evidence, `SHA256SUMS.txt` uses `\` in paths and CRLF line endings, and may start
   with a UTF-8 byte order mark (Windows PowerShell 5 writes one). Convert it before checking:

   ```sh
   azvhd cp test-win /EvidenceTest -r -o ./out-win
   cd ./out-win/EvidenceTest
   perl -pe 's/^\xEF\xBB\xBF// if $. == 1; s/\r$//; s#\\#/#g' SHA256SUMS.txt | sha256sum -c
   ```

5. Check the other features by hand:
   - `azvhd cat test-win '/EvidenceTest/invoice.pdf:Zone.Identifier'` shows the `HostUrl` line.
   - `azvhd ls test-win /EvidenceTest -l` shows `deleted.txt` with the `x` flag and `invoice.pdf`
     with one stream.
   - `azvhd ls test-linux /evidence-test` shows the escaped name, and your terminal colors don't
     change.
   - `azvhd stat` on `known.txt` and `hardlink-to-known.txt` shows the same `ref`.
   - `azvhd collect ... --dry-run` lists `.bash_history`, the cron file, or the scheduled task.
   - The manifest's SHA-256 values match `SHA256SUMS`.
6. Clean up: `azvhd azure close NAME --delete-snapshot`, and delete the test VMs.

Record results, timings and any differences in the [research log](research-log.md).

## Adding tests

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
