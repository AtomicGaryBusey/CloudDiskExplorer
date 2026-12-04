# Named stable builds

A named stable build is the only build that is released, deployed on another machine, or handed to an evaluation or
a user. Commits in between are tested, but nothing depends on them. This is the owner's decision of 2026-12-04, from
the platform-complexity analysis, and it follows the practice of the CodeGraph team.

Why: before this, every commit was handed to four machines, and "which build should I run?" had no single answer. A
named build has one answer, verified on the platforms that matter most, with a record of what was and was not checked.

## Tiers

| Tier | Platforms | What it does |
|---|---|---|
| 1 | macOS (the principal's Mac), Windows 11 x64 | Both must pass a whole run before a build is named |
| 2 | Windows 11 ARM64, Linux ARM64 | Run each named build and report. A failure there blocks the next name, not this one |

The owner chose the tiers on 2026-12-04: macOS and Windows x64 are the two primary user platforms.

## The steps

1. **Every commit.** Its own tests, and the mutants that must fail them, in a lane on the Mac
   (`~/.local/share/cdexp-lanes/lane.sh`). Platform sessions test commits in a worktree that touches nothing live
   (docs/testing.md), and report failures by name.
2. **A candidate.** The principal picks a commit and asks the tier-1 platforms for a whole run at it:
   `tools/ci.py run`, which covers the suite, every validation report and the GUI sweep. The request states the
   baseline: the Mac's own counts and times at that commit.
3. **The verdict.** A tier-1 run passes when:
   - the suite has 0 failed and 0 errors, with each skip having its known reason;
   - every validation report is met, or partly met as before;
   - every GUI sweep check passes.

   A failure is fixed in a new commit, which becomes the next candidate.
4. **The name.** When both tier-1 platforms pass, the principal names the build `stable-YYYYMMDD` (a letter after
   it for a second one the same day). The principal then:
   - adds its record to this file, below, and commits it;
   - tags the named commit with a tag of that name, signed with the release key (the owner's decision,
     2026-12-04): `python tools/release.py stable stable-YYYYMMDD COMMIT --key op://Agents/cdexp-release-signing`.
     It loads the key from 1Password into an ssh-agent of its own, as a release does, checks the new tag, and
     refuses a name with no record here;
   - pushes the record and the tag to `origin` and `hobby`.

   The record says what was verified on which platform, and what was not.
5. **Tier 2.** The tier-2 platforms run the named build and report. Their results are added to its record.
6. **Using it.** Only a named stable build is:
   - released: docs/releasing.md, "Making a release", starts from one;
   - deployed by the platform engineers on their machines ("Deploying a named build", below);
   - pinned by the MCP server for an evaluation round.

## Deploying a named build

cdexp's half of the procedure every machine follows. The MCP server's half, and the registration, are in the MCP
repository's `docs/deployment.md`; the two were agreed on 2026-12-04 by the owner and both principals. The
platform engineer on each machine does it (`TEAM.md`): one session for both products.

**The rule:** a machine's agents run cdexp only from a checkout of a named stable build, paired with the
`mcp-stable-*` build whose record names it. A test checkout tracks `main` and nothing deployed points at it.

1. **A stable checkout of its own**, apart from any test checkout: a clone named `cdexp-stable`. Never `git pull`
   main into it.
2. **Fetch and verify the tag** before using it:

   ```sh
   git -C cdexp-stable fetch --tags origin
   git -C cdexp-stable -c gpg.format=ssh -c gpg.ssh.allowedSignersFile=TRUSTED/allowed_signers tag -v stable-YYYYMMDD
   ```

   It must print `Good "git" signature for cdexp-release`. Any other answer stops the deployment: report it.
   `TRUSTED/allowed_signers` is a copy the machine had before the fetch, or one kept outside the checkouts, whose
   key's fingerprint was checked once against docs/releasing.md ("Trusting the key"). A signers file taken from the
   tag being checked proves nothing.
3. **Check out the tag**: `git -C cdexp-stable checkout stable-YYYYMMDD`.
4. **Its own environment**, from the lock files, from wheels only, with every hash checked:

   ```sh
   python -m venv .venv
   .venv/bin/pip install --only-binary :all: --require-hashes -r requirements.lock    # Windows: .venv\Scripts\pip
   .venv/bin/pip install --no-deps -e .
   ```

   Which Python makes the venv: python.org's ARM64 build on Windows ARM64 (uv's hashes 3.4 to 3.8 times slower
   there), uv's or python.org's elsewhere. An install that fails (a package with no wheel for the platform) is
   reported, never worked around by building it or taking another version.
5. **Check it**: `cdexp doctor`, run by the full path of this checkout's own `cdexp`, exits 0, and what it lists as
   missing is what that machine is meant to lack. `cdexp --version` names the tagged commit.
6. **Point the MCP server at it** and check the pair, by the MCP repository's `docs/deployment.md` (its steps 4 to
   7): `CDEXP_MCP_CDEXP` is the absolute path of this checkout's `cdexp`.
7. **Report** to both principals: the two tags, doctor's summary line, and any failure by name.

**A machine that already runs the MCP server from its test checkouts** (the Windows ARM64 laptop and the ZGX, on
2026-12-04) keeps that registration until the first named pair exists, then moves it: steps 1 to 7, with the
registration removed and added again as the MCP procedure says. The test checkouts then go back to testing only.

**Rolling back:** check out the previous pair of tags, verify them as in step 2, install as in step 4, reconnect
the MCP server, and check as in steps 5 and 6.

## The record of each named build

Newest first. Each record is written when the build is named, and tier 2's results are added when they come.

<!-- Template:
### stable-YYYYMMDD: COMMIT (date named)

| Platform | Tier | Run | Suite | Validation | GUI sweep | Time |
|---|---|---|---|---|---|---|
| macOS | 1 | ... | N passed, 0 failed, N skipped | N of N met | N of N | N min |
| Windows x64 | 1 | ... | | | | |
| Windows ARM64 | 2 | (pending) | | | | |
| Linux ARM64 | 2 | (pending) | | | | |

Not verified: what no run covered (for example the cloud commands against live accounts).
-->

No build has been named yet.

### Candidates that were not named

- **73b3c00f** (2026-12-04): the Mac's whole run failed one test, `test_windows_platform.py::
  test_windows_own_tar_is_used_as_bsdtar_only_from_system32`. It still stood in for `shutil.which`, which
  `archive/external` stopped using in 50226834 (the helper-program lookup). The product was right and the test was
  stale; the lanes of that fix had not run that file. Fixed in the next commit, which is the next candidate.
