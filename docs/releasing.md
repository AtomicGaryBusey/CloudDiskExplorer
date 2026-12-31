# Releases

A release is the unit a practitioner validates, not a commit. Each release has a number (`MAJOR.MINOR.PATCH`), a
signed git tag (`vMAJOR.MINOR.PATCH`), and a folder of signed files. Its notes say which validated functions changed
since the previous release (standards plan, workstream A3). Under ANAB AR 3125 7.2.2.2 (note), a change to data
analysis is a change to a validated method, so an accredited laboratory must be able to tell from a release's notes
which functions it changed.

## What a release holds

| File | What it is |
|---|---|
| `dist/*.whl`, `dist/*.tar.gz` | The wheel and the source distribution, built from the tagged commit. The wheel names that commit (`cdexp --version`); the sdist holds the tests and their fixtures, so it is large |
| `requirements.lock` | Every dependency at an exact version with its SHA-256 hashes, for all platforms (the runtime extras) |
| `requirements-test.lock` | The same, with the test tools added: the environment the validation ran in |
| `requirements-build.lock` | The build backend (`hatchling`) and its dependencies, with their hashes: what the wheel and sdist were built with |
| `release.json` | The manifest: version, tag, the full release commit, the previous release and its commit, the validated functions, and the build environment (Python, platform, uv, git, the backend's versions) |
| `validation/` | The validation report of each function (`cdexp validation --run`), run on that commit in an environment made from `requirements-test.lock` only, with `index.json` and `pytest.log` |
| `functions-code.json` | The code each function's tests ran: every Python function, method, class body and module, and every library with its version. The next release is compared with this. |
| `RELEASE-NOTES.md` | The validated functions changed and the code behind each change, the validation verdicts, and the CHANGELOG section |
| `SHA256SUMS`, `SHA256SUMS.sig` | The SHA-256 of every file above, and the release key's SSH signature over that list |

The three lock files are also committed in the release commit, so the tag holds them too. The signed tag's message
ends with `Release-SHA256SUMS: <digest>`, the SHA-256 of this folder's `SHA256SUMS`, so the tag names one set of
files, not only a commit.

0.1.0 was made before the manifest, the build lock and that tag line existed. `verify` checks it under the legacy
rules: the commit is read from its signed notes, and its tag is checked to be on that commit.

## How "changed" is decided

The notes do not rely on anyone remembering what changed. `tools/release.py build` runs every validated function's
tests with a tracer (`validation.run(..., code_map=...)`), which records each Python code object the tests start.
Then it compares the release commit with the previous release's commit (`git diff`), on both sides: the new code
against this release's code map, and the old code against the previous release's code map (its
`functions-code.json`). So code deleted since the last release still counts against the functions that ran it. A
function is **changed** when one of these holds:

- A definition its tests ran differs, on either side. A definition is a function, method or class, and every
  definition around a changed line counts. Definitions are matched by file and first line, not by name, because
  Python 3.10's traces have no qualified names (`read`, not `Reader.read`).
- Module-level code differs in a file its tests ran code from, or in a file its test files import at module level
  (directly, or through the files they import, the tests' own helpers included). Module-level code is what lies
  outside every definition, such as constants and imports. An import inside a function counts only when that
  function ran in its tests (the code map says which, by first line), with what the imported file imports at module
  level: `cli.py` imports nearly everything that way, and counting every function's imports would tie every
  change to every function.
- Its tests reach different code: a definition or library they ran before and not now, or now and not before.
- A library its tests ran, on either release, is locked differently in `requirements.lock`. Every entry is compared
  whole: version, environment marker and hashes. A universal lock can name a package once per marker (in 0.1.0,
  `pillow` 12.3.0 for Python 3.10 and 13.0.0 for later), and each is compared on its own.
- One of its own test files changed.

The notes also mark a function **new** (no report in the previous release), list functions **removed**, and mark
every function **unknown** when the previous release's code map was not compared (`--without-previous`). "Unknown"
is never shown as "no".

Changed code that no validated function's tests ran is listed separately in the notes, and so is every changed file
the tracer cannot see (test fixtures, shared test code, the GUI's JavaScript, `pyproject.toml`), so no change is left
out. "No" means the function's tests ran no changed code. That is evidence for a laboratory's own review, not proof
that the function behaves the same.

Some code is attributed more widely than it runs. A function is given everything its test *files'* cited tests ran,
not only its own tests. This is because a module-scoped fixture runs inside whichever test first asks for it. So a
release can mark a function changed that a closer look would clear, but it does not miss one the tests reach.

**Not seen** this way:

- code that a test runs in a subprocess;
- module-level code (constants, tables, imports) as such: it runs at import, before the tracer starts. A change
  there counts against every function whose tests ran other code of that file, or whose test files import it at
  module level (since 2026-11-25; the first real build, a test 0.1.1, listed `cdexp/__init__.py` as code no
  function's tests ran, though every function imports it), or whose traced code imports it inside a function
  that ran (since 2026-11-25 too). A file imported only inside a function no test ran is listed, not attributed;
- changes outside cdexp's Python code, such as test fixtures and the GUI's JavaScript (listed, not attributed);
- functions with no validation report yet (`NOT_COVERED` in `cdexp/validation.py`).

The notes say all four. The CHANGELOG section, which is also in the notes, describes every change in words.

## The signing key

The release key is an Ed25519 SSH key.

- **Private half:** it is held in 1Password, item `cdexp-release-signing` in the Agents vault. `build` reads it with
  `op-agents` into an ssh-agent of its own, signs, and stops that agent. The key is never written to disk.
- **Public half:** `release/release-key.pub` holds the key. `release/allowed_signers` names it as `cdexp-release` for
  the `file` namespace (the checksum file) and the `git` namespace (the tag).
- **Fingerprint:** `SHA256:Wdw9PQcnFniw/nfIN73US0pE2BzCv8lWhr6ef0jxqtU` (ED25519). `ssh-keygen -lf
  release/release-key.pub` prints it, and `verify` prints the fingerprint of each key in the signers file it uses.

### The post-quantum key

From 0.1.1 every release also carries `SHA256SUMS.mldsa`: an ML-DSA-87 signature (FIPS 204, post-quantum) over the
same `SHA256SUMS`, with the context string `cdexp-release-v1` (the owner's decisions of 2026-12-11). SSH keys cannot
be post-quantum, so this key is apart from the SSH one:

- **Private half:** a 32-byte seed in 1Password, item `cdexp-release-mldsa` in the Agents vault (made 2026-12-11).
  `build` reads it with `op-agents` into memory, signs, and keeps nothing (`--pq-key` names another item).
- **Public half:** `release/pq-signers.json`, which also names the first version that must carry the signature
  (`required_from`: 0.1.1). `verify` reads it from beside the signers file (`--pq-signers FILE` for another).
- **Fingerprint:** `ml-dsa-87:SHA256:mIgShOyvZubl6MAMr49tGZSiZP3Nfo7J+OyLj32LVtE` (SHA-256 of the raw public key).

`verify` checks the ML-DSA-87 signature straight after the SSH one, before reading anything else in the folder. A
release from 0.1.1 on without it, or with one no trusted key made, fails; a missing `pq-signers.json` fails too,
never falling back to the SSH signature alone. 0.1.0, made before, is checked on its SSH signature, and `verify` says
so. Trust the post-quantum fingerprint as you trust the SSH one (below): from a source the release does not control.

### Trusting the key

A signers file is only as good as where it came from. A copy taken from the release being checked, or from the
tagged commit, proves nothing: a forged release would carry its own key. Check the fingerprint against a source
the release does not control before trusting the key, at least once:

- this page as you read it on a site you trust, an earlier copy of the repository, or a release you checked before;
- the signing keys on the owner's GitHub and Forgejo accounts, which show the tag as **Verified** (that badge is
  the platform's own check of the same key).

Then keep that signers file, and give it to `verify --signers FILE`.

**A new key, or a key withdrawn:** the old line stays in `release/allowed_signers` with a `valid-before="YYYYMMDD"`
option, and the new key is added with `valid-after`, so earlier releases still check with the key that signed them.
A compromised key is removed instead, and the releases it signed must be checked again by other means. Each such
change is noted in the CHANGELOG with both fingerprints.

GitHub and Forgejo show a tag as **Verified** once the public key is added to the account as a *signing* key:
on GitHub under Settings > SSH and GPG keys > New SSH key > Key type "Signing Key", and on Forgejo under Settings >
SSH / GPG Keys. Both are set up (the owner's step, done after 0.1.0). The checks below do not depend on it.

## Making a release

1. Start from a named stable build ([stable-builds.md](stable-builds.md)): a release is made only from a build
   that both tier-1 platforms (macOS and Windows x64) have passed.
2. Make sure the CHANGELOG's `## Unreleased` section says everything this release changes. Its newest entries
   are written from the commit messages by `tools/changelog.py` (one per commit since its marker, commits that
   touch only TODO.md or the stable record left out; `--check` says whether they are current), so a commit's
   message is its CHANGELOG entry: entries before 2026-12-19 were written by hand and are kept.
3. Prepare the release: `python tools/release.py prepare 0.1.1`. This writes the generated entries, dates the
   CHANGELOG section
   (`## 0.1.1 (YYYY-MM-DD)`), sets the version in `pyproject.toml` and `cdexp/__init__.py`, and writes the three
   lock files with `uv pip compile --universal --generate-hashes`. That step reads the package index.
4. Run the full test suite, on macOS and on Windows (docs/platforms.md). Then `git add requirements.lock
   requirements-test.lock requirements-build.lock` and commit everything as "Release 0.1.1".
5. Build the release: `python tools/release.py build 0.1.1 --out ~/.local/share/cdexp-releases/0.1.1 --previous
   ~/.local/share/cdexp-releases/0.1.0 --key op://Agents/cdexp-release-signing`. This:
   1. checks the previous release's folder in full (as `verify` does), and that its tag's commit is an ancestor of
      the release commit: that folder's code map is the base the functions are compared with;
   2. makes a worktree of the release commit and a new environment from `requirements-test.lock` only;
   3. runs every validation report there. It stops unless pytest exited 0, every function of the release commit
      has exactly one report, each verdict is "met" or "partly met", and the tracer recorded each function's code;
   4. builds the wheel and the sdist with the backend `requirements-build.lock` pins, by hash; checks that both
      hold the release commit's own `cdexp/` files, byte for byte, and that the wheel is stamped with that commit,
      clean; unpacks the sdist and builds a wheel from it with the same pinned backend, and stops unless that wheel
      is the release's byte for byte, member by member, the build stamp apart (`cdexp/_build.json` and its `RECORD`
      line: a build from the sdist has no `.git` to stamp from); then installs the wheel (not the tree) in a new
      environment from `requirements.lock` and checks the version it reports;
   5. writes the notes, `release.json` and `SHA256SUMS`;
   6. signs `SHA256SUMS` and checks the signature, then makes the signed tag and checks it, then checks the whole
      folder as `verify` does.

   All of it is made in a private folder of its own, and moved to `--out` only when every check has passed. A
   build that stops leaves `--out` as it was, and a tag it made is deleted again, so it can be run again. It
   never deletes a tag it did not make, and it does not push.

   Without `--key`, it makes an **unsigned candidate**: no signature and no tag, and its notes say so. Without
   `--previous`, it stops, unless `--without-previous` is given, which marks every function unknown.
6. Check the release folder: `python tools/release.py verify ~/.local/share/cdexp-releases/0.1.1`.
7. Push the tag: `git push origin v0.1.1` and `git push hobby v0.1.1`.
8. Publish the release pages: `python tools/release.py publish 0.1.1 --dir ~/.local/share/cdexp-releases/0.1.1
   --forgejo-token op://Agents/ITEM/FIELD`. It checks the folder as `verify` does and that the tag is on both
   remotes, then makes the tag's page on GitHub (`gh`) and on Forgejo (its API, the token read from 1Password and
   never printed). A page's text is the release line, the table of the validated functions and what is known to be
   wrong (the whole notes run past GitHub's 125,000 characters); its files are the wheel, the sdist, `SHA256SUMS`, `SHA256SUMS.sig`, the whole notes, and
   the release folder as a `.tar.gz`, whose SHA-256 the text gives. A page that exists is left as it is.
9. Attest it on GitHub: `gh workflow run attest-release.yml --ref v0.1.1`. GitHub's machine downloads the published
   release, checks it as `verify` does, builds the wheel and the sdist again from the tag, and attests them only if
   they are the release's byte for byte (`tools/release.py rebuild`). It runs from the tag, so the attestation names the
   release's commit. The first release it can attest is 0.1.1, whose tag holds the workflow.
10. Open the next version: `python tools/release.py next 0.1.1`. This sets the version to `0.1.2.dev0` and adds a new
   `## Unreleased` section. Commit and push it.

The release folders are kept outside git, in `~/.local/share/cdexp-releases`. Release pages since 2026-11-25 (the
owner's decision): v0.1.0's is on GitHub; Forgejo's waits for an API token.

## Checking a release yourself

`python tools/release.py verify DIR --signers FILE` makes every check below. It reads nothing in the folder before
the signature over `SHA256SUMS` checks, and it runs nothing from the folder. It checks, in order:

1. the signature over `SHA256SUMS`, with the signers file you give (see "Trusting the key");
2. every file against `SHA256SUMS`: no file missing, changed or unlisted, no path listed twice or in any form but
   a plain relative one, and no symbolic link or special file anywhere;
3. that the folder holds every file a release must hold (the list above);
4. the tag: a tag object split as git splits it, at the first line that begins with any of git's signature
   markers. It must hold exactly one signature, an SSH one (git would check an OpenPGP one against your own GPG
   keyring), and no carriage return. That signature is checked by `ssh-keygen -Y verify -n git -I cdexp-release`
   itself, not through git. The tag must be on the commit `release.json` names, and its message must name this
   folder's `SHA256SUMS` digest;
5. the wheel and the sdist: one of each, named for the version. The wheel holds that commit's `cdexp/` files,
   byte for byte, and its `dist-info` (`METADATA`, `WHEEL`, `RECORD`, `entry_points.txt`, `licenses/`), and
   nothing else: no `.pth` file, no `.data` folder, no other name, no name twice. It is stamped with that commit,
   clean, its `entry_points.txt` is byte for byte the text built from `pyproject.toml`'s `[project.scripts]`, and
   `RECORD` gives every member's hash. `METADATA` gives `pyproject.toml`'s name, version, Python range, extras
   and dependencies, compared as parsed requirements, with no direct URL and no header that could change what is
   installed. `WHEEL` is hatchling's, for a pure-Python `py3-none-any` wheel. The
   sdist is that commit's tracked files exactly, plus `PKG-INFO`. `cdexp/__init__.py` at the commit gives the
   version, since that is what an installed cdexp reports;
6. the three locks: the ones committed in that commit;
7. the validation reports, as `build` requires them.

Check the folder from a copy you hold: a folder someone else can write to while it is checked can change after.

**GitHub's attestation** (from 0.1.1) says the same files came out of a second build, made on GitHub's machine from the
signed tag. It rests on GitHub and Sigstore, not on the release key:

```sh
gh attestation verify clouddiskexplorer-0.1.1-py3-none-any.whl --repo AtomicGaryBusey/CloudDiskExplorer \
    --source-ref refs/tags/v0.1.1
```

With stock `git`, OpenSSH (8.2 or later) and `shasum` alone, and no cdexp:

```sh
# the files are the ones the release key signed
ssh-keygen -Y verify -f allowed_signers -I cdexp-release -n file -s SHA256SUMS.sig < SHA256SUMS
shasum -a 256 -c SHA256SUMS
# the tag is signed by the same key, is on the commit release.json names, and names this SHA256SUMS
git -c gpg.ssh.allowedSignersFile=allowed_signers tag -v v0.1.1
git rev-parse 'v0.1.1^{commit}'                      # the "commit" in release.json
git cat-file tag v0.1.1 | grep Release-SHA256SUMS    # the same digest as:
shasum -a 256 SHA256SUMS
# install exactly what was validated
python -m pip install --require-hashes -r requirements.lock
python -m pip install --no-deps dist/clouddiskexplorer-0.1.1-py3-none-any.whl
cdexp --version            # 0.1.1+g<the first 8 hex digits of the tagged commit>
```

For 0.1.0, the commit is in the first lines of `RELEASE-NOTES.md`, and its tag has no `Release-SHA256SUMS` line.
Its package also reports `0.1.0.dev0+gda696402`, not `0.1.0+gda696402`: `prepare` set the version in
`pyproject.toml` only, not in `cdexp/__init__.py`. The commit it names is right. `verify` gives that as a note.

## What these checks do not establish

- That the sdist rebuilds to the same wheel on another machine: `build` checks it on the machine that builds the
  release (since 2026-11-25), and `verify` does not rebuild it.
- That a function marked "no" behaves the same: its tests ran no changed code, which is evidence, not proof.
- That a release is correct: the reports support a laboratory's own validation, they do not replace it.

The version a release build reports is `0.1.1+g<commit>`. The commit is still stamped on every output, so an output
names both the release and the exact commit.

## Repeating the validation

A laboratory reruns the reports on its own platform (ILAC G19 3.10) from a checkout of the tag:

```sh
python -m venv v && v/bin/pip install --require-hashes -r requirements-test.lock && v/bin/pip install --no-deps -e .
v/bin/cdexp validation --run --output-dir my-reports
```
