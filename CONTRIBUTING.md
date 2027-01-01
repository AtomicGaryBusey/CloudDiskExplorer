# Contributing to Cloud Disk Explorer

Thank you for helping. Cloud Disk Explorer is a forensic tool: people use its output as evidence. Contributions
are held to that standard. The tool must be correct, must not change what it reads, and must stay
safe when the evidence is hostile.

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md). A change to the GUI also
follows [ACCESSIBILITY.md](ACCESSIBILITY.md#for-contributors).

- [Development setup](#development-setup)
- [Project layout](#project-layout)
- [Code style](#code-style)
- [Tests](#tests)
- [Commit messages](#commit-messages)
- [Security-sensitive areas](#security-sensitive-areas)
- [Documentation](#documentation)
- [Reporting bugs](#reporting-bugs)
- [License](#license)

## Development setup

You need Python 3.11 to 3.14 (as `requires-python` in pyproject.toml says) and [uv](https://docs.astral.sh/uv/) (or `pip` and `venv`).

```sh
git clone https://github.com/AtomicGaryBusey/CloudDiskExplorer.git
cd CloudDiskExplorer
uv venv .venv
uv pip install --python .venv/bin/python -e '.[dev]'
.venv/bin/cdexp --help
.venv/bin/pytest
```

The `dev` extra installs pytest and the optional libraries the tests use: boto3 (the `[aws]` extra),
lzfse, libfshfs-python and dissect.apfs (the `[apple]` extra), zstandard (the `[zstd]` extra) and indexed_gzip
(the `[gzip]` extra). pycdlib (ISO 9660) is a regular dependency.
Some tests build a FAT image with macOS `hdiutil` and are skipped on other platforms. See
[docs/testing.md](docs/testing.md).

| Extra | Installs | For |
|---|---|---|
| `[aws]` | `boto3[crt]` | `cdexp aws` and `ebs://` sources (the CRT part is needed for `aws login` credentials) |
| `[apple]` | `lzfse`, `libfshfs-python`, `dissect.apfs` | DMGs with LZFSE chunks, HFS+ and APFS |
| `[zstd]` | `zstandard` | Zstandard archives (`.tar.zst`, `.zst`, zstd members of zip and 7z) on Python before 3.14 |
| `[gzip]` | `indexed_gzip` | Large `.tar.gz` and `.gz` (32 MiB or more): seek points saved in the cache, so a reopened archive is not decompressed again |

To work on the `azure` subcommands or `unlock --keyvault`, install the
[Azure CLI](https://aka.ms/azure-cli); for `gcp`, the [Google Cloud CLI](https://cloud.google.com/sdk);
for `aws`, the AWS CLI (to sign in). Use test accounts, subscriptions and projects.

### Frontend

The GUI frontend in `frontend/` is React, TypeScript and Vite, with Fluent UI. Its production build
is committed to `cdexp/gui/static/`, so users don't need Node.js. If you change anything in
`frontend/`, rebuild and commit the result in the same change:

```sh
cd frontend
npm ci
npm run build        # type-checks, then writes ../cdexp/gui/static/ and its THIRD_PARTY_NOTICES.txt
```

For live development, run the backend on a fixed port and the Vite dev server, which proxies `/api`:

```sh
cdexp gui --no-browser --port 8799
cd frontend && npm run dev            # http://localhost:5173/#token=TOKEN
```

See [frontend/README.md](frontend/README.md) for details.

## Project layout

| Path | Contents |
|---|---|
| `cdexp/` | The Python package. See [docs/architecture.md](docs/architecture.md) for each module. |
| `cdexp/gui/` | The GUI server, and `static/` with the built frontend |
| `frontend/` | GUI frontend source |
| `tests/` | pytest tests |
| `tests/fixtures/` | Committed test images and the scripts that build them: file systems and names (`make-*.sh`, Docker), optical images (`make-optical.sh`: macOS and Docker parts), DMGs (`make-dmg.sh`, macOS only), raw CD images (`make-rawcd.py`, generated at test time, cross-checked with `rawcd-libmirage.py`), archives (`make-archives.py`: 7-Zip, Info-ZIP zip and Docker), floppy containers (`make-floppy-containers.py`, Docker: libdsk), Amiga, Commodore and Atari disks (`make-retro-disks.py`, Docker), qemu-made VHDX and VHD images (`make-vhdx.sh`, Docker). See [docs/testing.md](docs/testing.md#fixtures) |
| `tests/azure/` | Scripts that seed Azure test VMs with known files |
| `tests/aws/` | `make-snapshot.py`: an EBS snapshot written from a local image, for the live AWS test |
| `tests/gcp/` | `seed-windows.ps1`: seeds a Google Cloud Windows VM and publishes Windows' own hashes |
| `tests/linuxvm/` | Random file systems made by a real Linux kernel in a throwaway VM, compared with what cdexp reads from them. See [its README](tests/linuxvm/README.md). Not run by `pytest` |
| `docs/` | Documentation. See [docs/README.md](docs/README.md). |
| `spike/` | Early experiments. Not part of the package. |

## Code style

There is no formatter or linter configured. Match the code around you:

- `from __future__ import annotations` at the top of each module, and type hints on public
  functions.
- A module docstring that explains what the module is for and any non-obvious constraints. Comments
  explain *why*, not *what*.
- Lines up to about 120 characters.
- Standard library first. A new dependency needs a good reason; say why in the commit message, and
  add it to [CREDITS.md](CREDITS.md). So does a specification, article, tool or project whose work the
  code follows. A bug reported to another project goes in [UPSTREAM_ISSUES.md](UPSTREAM_ISSUES.md).
- Small, direct functions. No frameworks, no classes where a function will do.
- Error messages for users are one line, start in lower case, and say what to do next where
  possible (for example `unlock it first with \`cdexp unlock ...\``). The CLI raises
  `SystemExit(message)` for expected errors.
- Anything printed that came from the evidence goes through `cli._printable`.
- In the frontend, match the existing TypeScript and Fluent UI patterns, and keep `api.ts` in step
  with `cdexp/gui/server.py`.

## Tests

Every change needs tests, and `pytest` must pass. In particular:

- Bug fixes come with a test that fails without the fix.
- New parsing code comes with malformed-input and fuzz tests.
- Anything that handles names from the disk is tested with hostile names (`..`, `/`, `\`, NUL,
  control and escape characters).
- Anything that handles URLs is tested for SAS leaks: the test URL contains `sig=SECRET`, and
  `SECRET` must not appear in output, logs, files or API responses.
- Changes to the GUI server keep `tests/test_gui.py`'s security tests passing, and add new ones for
  new endpoints.
- Changes to the manifest keep `cp`, `collect` and the GUI export in step
  (`test_cp_manifest_header_matches_gui`).

If a change affects how real cloud disks are read (the block layer, volumes, encryption, parsers),
also run the [cloud integration checks](docs/testing.md#cloud-integration-checks) and record the
results in [docs/research-log.md](docs/research-log.md) or the matching design note.

## Commit messages

Follow the style in `git log`:

- A short summary line in the imperative or descriptive form, without a trailing period. Prefix it
  with the area when that helps: `gui: ...`, `cp: ...`, `collect: ...`, `fvefix: ...`.
- A blank line, then a body that explains what changed and why. Bulleted lists are fine for
  several related changes. Mention measured effects with the numbers.
- One logical change per commit. Commit the rebuilt `cdexp/gui/static/` with the frontend change
  that produced it.

Examples from the history:

```
cp: prefetch all target files in parallel batches before copying
Harden against hostile evidence: parser faults, ambiguity, terminal escapes
gui: download tickets, single-use launch code, collision-free exports
```

## Security-sensitive areas

Read [SECURITY.md](SECURITY.md) before changing any of these.

### Evidence is hostile

Disk images can be crafted by an attacker. Assume every byte read from the disk is malicious:

- **Parsers** (`mftfast.py`, the index builders, anything that calls dissect) must not crash, hang
  or run out of memory on malformed input. Catch errors per record or per directory, count them,
  and keep going. Report counts to the user.
- **Names** must never reach the terminal unescaped (`cli._printable`) or be used to build a local
  path without `files.safe_destination`.
- **Exports** must never write outside the output directory and never overwrite a file (open with
  mode `"xb"`).
- **Ambiguity** (several entries on one path, hard links, orphans) must be visible to the user, not
  silently resolved in a way that hides evidence.

### Never print SAS tokens

A SAS URL grants read access to the disk to anyone who has it.

- Display URLs with `blob.redact()`. Pass message text that may contain a URL through
  `blob.scrub()` (CLI) or `gui.state.scrub()` (GUI messages). Network and HTTP failures in
  `blob.py` raise `blob.RemoteError`, whose message is already safe.
- Never put a URL with its query string in logs, the audit log, `source.json`, key files, the
  manifest, error messages, exceptions you raise, or API responses.
- Store secrets with `azure.write_secret()` (mode 0600, directory 0700).
- Exception messages from `requests` and `urllib3` include the URL. Don't pass them through
  unscrubbed.

### Read-only toward Azure, AWS and Google Cloud

- `blob.py` sends only `HEAD` and `GET` to the storage service. Keep it that way.
- Only the `azure` subcommands (`open`, `renew`, `preserve`, `close`) change anything in Azure, and only when
  the user asks: snapshot creation needs `--snapshot`, and deletion needs `--delete-snapshot` and is
  refused for snapshots Cloud Disk Explorer did not create. `preserve` writes only to the destination
  container it is given: the copy (never over an existing blob), its metadata and `BLOB.custody.json`, and on
  request the container itself (`--create-container`), a legal hold or an unlocked retention policy; it
  never locks a policy. `unlock --keyvault` and the GUI's Key Vault unlock
  read a Key Vault secret and change nothing.
- Cloud Disk Explorer never grants access to a disk directly, only to snapshots.
- Tests must not call Azure; stub `azure.az`.
- The same rules hold for AWS and Google Cloud: only `aws open --snapshot`, `aws preserve`, `gcp open` and
  `gcp preserve` create anything (snapshots, and for Google Cloud a disk copy, a reader VM and an IAP
  firewall rule), everything created is tagged `CreatedBy=CloudDiskExplorer` or labelled
  `created-by=clouddiskexplorer`, and deletion checks the tag or label first. Preserved copies are tagged
  `CreatedBy=CloudDiskExplorer-preserve` or labelled `created-by=clouddiskexplorer-preserve` instead, so
  `close --delete-snapshot` never deletes one; `aws preserve` locks only in governance mode, never in
  compliance mode. Tests stub `aws`/`ebs` clients and `gcp` functions (see `tests/test_ebs.py`,
  `tests/test_gcp.py`, `tests/test_preserve_clouds.py`); none reach a cloud, except the opt-in
  `CDEXP_AWS_SNAPSHOT` test.

### The GUI server

The server is reachable by any local process and any web page in the user's browser. Keep the
Host check, the token header, the no-CORS rule, the JSON content-type requirement, single-use
tickets, and the response scrubbing. Never accept the token in a URL. Never echo unlock keys, or
exception text from an unlock, in a response, error or log, and keep the limit on failed unlock
attempts.

## Documentation

User-facing changes need documentation updates in the same change: the
[CLI reference](docs/user-guide/cli.md), the [GUI guide](docs/user-guide/gui.md), the
[API reference](docs/reference/gui-api.md) and the [architecture](docs/architecture.md) as
relevant. The [CHANGELOG](CHANGELOG.md) is written from the commit messages by `tools/changelog.py`, so don't edit it:
say what users will notice in the commit message.
Don't quote performance figures in the docs without a measurement in the
[research log](docs/research-log.md).

## Reporting bugs

For security vulnerabilities, **don't open a public issue**. Follow [SECURITY.md](SECURITY.md).

For other bugs, [open an issue](https://github.com/AtomicGaryBusey/CloudDiskExplorer/issues/new/choose) and choose a
form. It asks for:

- the Cloud Disk Explorer version (`cdexp --version`), your operating system and, if you can, the output of
  `cdexp doctor` (its paths can hold your user name),
- the command you ran and its full output, **with SAS tokens, subscription IDs, resource names and
  evidence file names removed or replaced**,
- the filesystem and volume layout from `cdexp info` (redacted as above),
- what you expected to happen.

Cloud Disk Explorer removes SAS query strings from its error messages, and from the traceback printed with
`CDEXP_DEBUG=1`, but check any output before you paste it. Never attach disk images, cache directories (`chunks.bin` holds evidence), indexes, keys or
`~/.config/clouddiskexplorer` to an issue. If a bug only reproduces with specific evidence, say so and a
maintainer will arrange a private way to investigate.

## License

Cloud Disk Explorer is licensed under AGPL-3.0-or-later. By contributing, you agree that your contributions are
licensed under the same terms.
