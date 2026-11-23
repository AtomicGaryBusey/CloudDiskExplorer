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
| `validation/` | The validation report of each function (`cdexp validation --run`), run on that commit in an environment made from `requirements-test.lock` only, with `index.json` and `pytest.log` |
| `functions-code.json` | The code each function's tests ran: every Python function, method, class body and module, and every library with its version. The next release is compared with this. |
| `RELEASE-NOTES.md` | The validated functions changed and the code behind each change, the validation verdicts, and the CHANGELOG section |
| `SHA256SUMS`, `SHA256SUMS.sig` | The SHA-256 of every file above, and the release key's SSH signature over that list |

Both lock files are also committed in the release commit, so the tag holds them too.

## How "changed" is decided

The notes do not rely on anyone remembering what changed. `tools/release.py build` runs every validated function's
tests with a tracer (`validation.run(..., code_map=...)`), which records each Python code object the tests start.
Then it compares the release commit with the previous release tag (`git diff`). A function is **changed** when one
of these holds:

- A definition its tests ran differs. A definition is a function, method or class, and every definition around a
  changed line counts.
- Module-level code differs in a file its tests ran code from. Module-level code is what lies outside every
  definition, such as constants and imports.
- A library its tests ran is at another version in `requirements.lock`.

Changed code that no validated function's tests ran is listed separately in the notes, so no change is left out.

Some code is attributed more widely than it runs. A function is given everything its test *files'* cited tests ran,
not only its own tests. This is because a module-scoped fixture runs inside whichever test first asks for it. So a
release can mark a function changed that a closer look would clear, but it does not miss one the tests reach.

**Not seen** this way:

- code that a test runs in a subprocess;
- changes outside Python, such as test fixtures and the GUI's JavaScript;
- functions with no validation report yet (`NOT_COVERED` in `cdexp/validation.py`).

The notes say all three. The CHANGELOG section, which is also in the notes, describes every change in words.

## The signing key

The release key is an Ed25519 SSH key.

- **Private half:** it is held in 1Password, item `cdexp-release-signing` in the Agents vault. `build` reads it with
  `op-agents` into an ssh-agent of its own, signs, and stops that agent. The key is never written to disk.
- **Public half:** `release/release-key.pub` holds the key. `release/allowed_signers` names it as `cdexp-release` for
  the `file` namespace (the checksum file) and the `git` namespace (the tag).

GitHub and Forgejo show a tag as **Verified** once the public key is added to the account as a *signing* key:
on GitHub under Settings > SSH and GPG keys > New SSH key > Key type "Signing Key", and on Forgejo under Settings >
SSH / GPG Keys. That is the owner's step. The checks below do not depend on it.

## Making a release

1. Make sure the CHANGELOG's `## Unreleased` section says everything this release changes.
2. Prepare the release: `python tools/release.py prepare 0.1.0`. This dates the CHANGELOG section
   (`## 0.1.0 (YYYY-MM-DD)`), sets the version in `pyproject.toml`, and writes both lock files with
   `uv pip compile --universal --generate-hashes`. That step reads the package index.
3. Run the full test suite. Then `git add requirements.lock requirements-test.lock` and commit everything as
   "Release 0.1.0".
4. Build the release: `python tools/release.py build 0.1.0 --out ~/.local/share/cdexp-releases/0.1.0 --key
   op://Agents/cdexp-release-signing`. This:
   1. makes a worktree of the release commit and a new environment from `requirements-test.lock` only;
   2. runs every validation report there, and stops if any requirement is not met;
   3. builds the wheel and the sdist, and writes the notes and `SHA256SUMS`;
   4. signs `SHA256SUMS` and makes the signed tag.

   It does not push.
5. Check the release folder: `python tools/release.py verify ~/.local/share/cdexp-releases/0.1.0`.
6. Push the tag: `git push origin v0.1.0` and `git push hobby v0.1.0`.
7. Open the next version: `python tools/release.py next 0.1.0`. This sets the version to `0.1.1.dev0` and adds a new
   `## Unreleased` section. Commit and push it.

Releases are tags only for now. The release folders are kept outside git, in `~/.local/share/cdexp-releases`.
Nothing goes on a GitHub or Forgejo release page until the owner says so.

## Checking a release yourself

Everything below uses stock `git`, OpenSSH (8.2 or later) and `shasum`. It does not depend on cdexp.

```sh
# the files are the ones the release key signed
ssh-keygen -Y verify -f release/allowed_signers -I cdexp-release -n file -s SHA256SUMS.sig < SHA256SUMS
shasum -a 256 -c SHA256SUMS
# the tag is signed by the same key
git -c gpg.ssh.allowedSignersFile=release/allowed_signers tag -v v0.1.0
# install exactly what was validated
python -m pip install --require-hashes -r requirements.lock
python -m pip install --no-deps dist/clouddiskexplorer-0.1.0-py3-none-any.whl
cdexp --version            # 0.1.0+g<the tagged commit>
```

Take `release/allowed_signers` from a copy you trust, such as an earlier release you checked or the repository at
the tag. Do not take it from the folder you are checking.

The version a release build reports is `0.1.0+g<commit>`. The commit is still stamped on every output, so an output
names both the release and the exact commit.

## Repeating the validation

A laboratory reruns the reports on its own platform (ILAC G19 3.10) from a checkout of the tag:

```sh
python -m venv v && v/bin/pip install --require-hashes -r requirements-test.lock && v/bin/pip install --no-deps -e .
v/bin/cdexp validation --run --output-dir my-reports
```
