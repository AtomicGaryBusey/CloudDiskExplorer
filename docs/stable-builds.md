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
   `tools/ci.py run`, which covers the suite, every validation report, the GUI sweep, the docs site, every Python
   pyproject.toml allows (`pythons`) and the README's locked install (`install`). The request states the baseline:
   the Mac's own counts and times at that commit.
3. **The verdict.** A tier-1 run passes when:
   - the suite has 0 failed and 0 errors, with each skip having its known reason;
   - every validation report is met, or partly met as before;
   - every GUI sweep check passes;
   - on the Mac at least: `pythons` passes on every Python pyproject.toml allows (a fresh venv from the locks on
     each, the black-box tests and `test_cli`), and `install` passes (`requirements.lock` alone, then `--version`,
     `doctor` and an image read). These came after `stable-20261214`, which failed on Python 3.11, a version it
     claimed: no fleet machine runs 3.11 (the owner's choice, 2026-12-14). A machine with no interpreter for a
     version gets one with `uv python install X.Y`.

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
   - deployed by the platform engineers on their machines ("Deploying a named build", below), on their own judgment
     of when: no owner confirmation per stable or per machine (the owner's decision of 2026-12-19, given to every
     session). The evidence bar is unchanged: tier 1 passed, the tag verified with the release key;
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
4. **Its own environment**, from the lock files, from wheels only, with every hash checked. **On Windows, stop the
   deployed server's processes first** (the MCP server and the `cdexp gui` it starts), or disconnect its
   registration: Windows cannot replace a running `.exe`, so the install fails part-way (WinError 32 on
   `Scripts\cdexp.exe`) and leaves folders whose names begin `~` in `site-packages`, to be removed by hand (found
   on Windows x64, 2026-12-04):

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
   7): `CDEXP_MCP_CDEXP` is the absolute path of this checkout's `cdexp`. After a first registration a running session
   must be restarted (`claude --continue` keeps its conversation): `/mcp` reconnects only the servers the session
   knew when it started (found on Windows x64, 2026-12-04).
7. **Report** to both principals: the two tags, doctor's summary line, and any failure by name.

**Running sessions move to the new pair without `/mcp`.** Claude Code starts a registered stdio server again when a
tool of it is called and its process is gone. So the deployed pair reaches every live session with nothing typed by
the owner (the platform sessions, after more than eight deploys; written down at the owner's request, 2026-12-15):

1. **Stop the old processes** by the full path of their executables: every process running from the stable
   checkouts' environments (the MCP server's executable, its Python, and any `cdexp` there). On Windows, match the
   command line too: an environment's real interpreter runs as the base `python.exe`, outside the environment's folder
   (found on Windows x64, 2026-12-22). Check that none is left. This also ends the
   servers of other sessions using that path, so the deploying session says so in its report. They start again on
   their own at their next call.
2. **Install both builds completely** (step 4 here, and the MCP repository's install from its lock), with **no MCP
   call in between**: a call before the install is finished starts a half-updated server.
3. **Call any MCP tool** (`cdexp_server_info`). Claude Code starts the server on the new build, and the call answers
   the first time. Check its commit and `mcp_server.tag`, then export one file (step 6).
4. **If the connector shows "failed"**, reconnect it from the session (the Claude app's connector reconnect tool).
   `/mcp` by the owner is the last resort, only if this fails.

Caveats: stop the processes between calls, since a call in flight fails. A first registration still needs a new
session (step 6). Seen to work in the Claude app over stdio on Windows x64, Windows ARM64 and Linux ARM64; not tried
with the plain CLI or over Remote Control, and not yet on macOS (its first deploy, 2026-12-04, used `/mcp`).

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

### stable-20270102b: 1e7c91a4 (named 2027-01-02, tag object `99147190`)

The fifty-seventh named build. Named on my own judgment under the owner's standing word of 2026-12-19. What changed since `stable-20270102`:

- **New:** `ai-settings` gives the files of instructions that AI agents read (rules, skills, commands, subagents and memory), and flags text in them that a person does not see.
- **New:** `browser-history` names the AI service that an address is of.
- **New:** the target `ai-agents` of `collect` takes the files that steer an AI agent in a project too.
- **Fixed, can affect results:** subjects, names and texts of mail are read in every character set, and the sender's address comes from the header as it is stored. An address inside a sender's name is not taken for
  the sender's.
- **Fixed, can affect results:** `find`, `grep` and `free-search` find words of every script in capitals and with an accent in any form.
- **Fixed, can affect results:** `collect` finds its files in any capitals in an archive and on a Mac's volume.
- **Fixed, can affect results:** the note of `ai-settings` on commands that no row gives knows them by their place (`5bf59255`, `e42c7755`, `0758e4fd`), and OpenCode's answers are rows (`5bf59255`).

`4422bfb3` was to be this build. The engineering review found that a file of three bytes ended `ai-settings` there. `1e7c91a4` is that commit with the repair.

**Known in it.** Those marked * are fixed after it, on the development branch.

- \* The GUI and its API answer with an internal error where a path with a letter outside ASCII has no live file of exactly that spelling: a registry hive named in other capitals, or a deleted file.
  No wrong answer is given. The spelling that `ls` and `find` give works. `stable-20270102` and `stable-20270101c` have this too.
- \* **Can affect results:** a search without regard to case for "Straße" finds "STRASSE", but not the other way. The same is so for a sign that stands for two letters, such as "ﬁ".
- \* **Can affect results:** `ai-settings` flags hidden text in a file in UTF-16 that has none, where the file has a line of box drawing or of Chinese letters of one block.
- \* **Can affect results:** in a file with a false mark of UTF-16, `ai-settings` can miss the flag for an order to a terminal that has zero bytes after it. A note gives the number of such characters.
- The single byte 9B, which begins an order in some old terminals, has neither a flag nor a note in `ai-settings`. In UTF-8 it is no letter.
- \* **Can affect results:** the body of a mail in HTML whose own tag names UTF-32 is not readable.
- \* The name of a mail's attachment that goes on in the next line of its header has the line end in it.
- `persistence` on Windows does not read Office add-ins, browser extensions, Winsock providers, credential providers or extensions of Explorer.
- A compressed EROFS file of repeated blocks can have a note that its index is missing, where its bytes are right.
- **Can affect results:** of two file systems that are both valid in one partition, one can be opened with no word of the other.
- **Can affect results:** a FAT file with the volume label attribute is not listed.
- Two of the tests of carving from the GUI are skipped on Windows, as their stand-in for PhotoRec is a shell script. The window checks carve with the real PhotoRec: they passed on macOS and on Windows x64.
- Six random EROFS images were not compared with Linux, as the comparison ran out of time.
- **Can affect results:** no file or folder that iCloud itself emptied has been tested.
- The reason given for a refused file says "it has no block". On Btrfs, where the tree block that lists its blocks is damaged, it is only so that none is recorded.
- The GUI's details of a file that is refused do not say so until one opens it. `stat` says that its contents cannot be read.
- XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- In a view of an XFS volume, a block map update that the log had begun and that needs a new block of the file's list of extents is not finished, nor is an
  attribute update. The view says how many, and names the inodes.
- On FAT and exFAT a deleted file's name that was lost with the last sector of its folder is not told of. On a volume of more than 16,777,216 clusters nothing
  says whether names are missing at the end of a folder but that this was not compared.
- In a view of an ext4 volume with fast commits, folders whose names are inside their inode, and files without extents, are not brought up to date by them.
  There is then no view, and the reason is given.
- **Can affect results:** contents that `ext-deleted` recovers can be another file's where nothing on the volume shows it: the row then has a hash and
  only the standing words.
- **Can affect results:** a hash that `xfs-deleted` gives can be of other data than the file's where `note` says that the log does not hold the file's list of
  extents.
- On Windows cdexp's own configuration and cache folders are not handled at paths of 260 characters and more.

The automatic security review of each commit is a program's, not an independent review. What it and the engineering review found in these commits was corrected before this commit, except what is listed above.

Commit `1e7c91a461b368138ec267beacd657b9bc5aba04`. Every whole run was at this commit.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run` | 12,380 passed, 0 failed; the two test files that need `unrar` were run apart, and passed (32) | 15 reports, all met or partly met | 996 of 998, then 1,024 of 1,024 (see below) | four Pythons: 194 passed each; both installs | 76 min, and the second window check |
| Windows 11 x64, Azure VM (26200.10251) | 1 | `tools/ci.py run` | 12,394 passed, 174 skipped, 0 failed | 15 reports, all met or partly met | 1,024 of 1,024 | four Pythons: 192 passed each; both installs | 176 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 12,416 passed, 152 skipped, 0 failed | 15 reports, all met or partly met | 1,024 of 1,024 | four Pythons passed; both installs | 60 min |
| Windows 11 ARM64 (the RTX laptop) | 2 | `tools/ci.py run` | 12,399 passed, 161 skipped, 0 failed | 15 reports, all met or partly met | 1,024 of 1,024 | four Pythons: 193 passed each; both installs | 153 min |
| Linux x64, Azure VM (ended after the build was named) | 2 | `tools/ci.py run` | 12,413 passed, 155 skipped, 0 failed | 15 reports, all met or partly met | 1,024 of 1,024 | four Pythons: 194 each; both installs | 122 min |

On macOS the first window check failed at two steps: the system's nightly cleaner took two of its test disks away at 03:35, and the pictures show that they were gone. The whole window check was repeated, and passed.

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. WIM and `.esd` reading was not tried on a full-size
`install.wim` or `install.esd`.

The MCP server's build for it is `11a0e8b4` (`mcp-stable-20270102b`), whose suite passed against it on macOS (13,724 passed), Linux ARM64 (13,714 passed), Windows 11 x64 (13,683 passed) and Windows 11 ARM64 (13,713 passed, ended after the build was named), 0 failed on each. On Linux x64 one test of it failed (13,712 passed, 103 skipped, also ended after the build was named). That test
compares the export folder before and after PhotoRec. The hashes that it recorded show one line more in the second of two logs, which the first log had before. So it very probably looked while the
server was between its two writes: that order is inferred, as the writes have no times. Such an overlap, made by hand on macOS, gives the same failure. The same file passed 8 of 8 times alone on Linux x64, and the suite was not run again. The test is changed after `11a0e8b4`. Two
earlier halves, `25b37084` and `d09447f1`, were withdrawn: they could read old text in one byte or two as UTF-16. Text in big-endian UTF-16 without a mark is often not recognised by `11a0e8b4`, as by the build before.

### stable-20270102: 33d03d04 (named 2027-01-01, tag object `274f0b81`)

The fifty-sixth named build. Named on my own judgment under the owner's standing word of 2026-12-19. What changed since `stable-20270101c`:

- **New:** `ai-agents` lists the AI agents and AI apps that a volume has or had, for each account: their folders, sessions and settings, and the programs in Windows' own lists with their versions.
- **New:** `ai-settings` lists what the settings of AI agents start, allow and trust: hooks, servers of tools, permissions and addresses. Values of variables are not shown.
- **New:** `collect` has the targets `ai-agents`, and `ai-agents-keys` for the files with sign-ins and keys. Neither is taken unasked, and the first names the files that it leaves to the second.
- **Fixed, can affect results:** `persistence` reads a driver's own start for its hardware (`StartOverride`), and gives no time for a WMI subscription. On a running Windows 11 x64, its 400 drivers and 249
  services have the start that Windows itself gives (run at `fa127ef7`, where this code is the same).
- **Fixed, can affect results:** `launched` no longer gives a program that only a jump list shows as "ran, and not installed".
- **Fixed:** names in a folder that ext4 encrypts are given as Linux shows them without the key, also where the index uses the oldest hash.
- `browser-history` gives the profile of Microsoft's Copilot app its name.
- A volume with no system says so in `persistence`. `collect` finds its files faster with many patterns.

**Known in it.** Those marked * are fixed after it, on the development branch.

- \* **Can affect results:** the note of `ai-settings` on commands that no row gives can miss three rare forms: a command of one letter that a row gives elsewhere in the file, a command that is a part of its
  own at a place that is not known, and one under `headers`. No app is known to read such a command.
- \* `ai-settings` names OpenCode's answers under `permission.bash` as a command that is not known.
- `persistence` on Windows does not read Office add-ins, browser extensions, Winsock providers, credential providers or extensions of Explorer.
- A compressed EROFS file of repeated blocks can have a note that its index is missing, where its bytes are right.
- **Can affect results:** of two file systems that are both valid in one partition, one can be opened with no word of the other.
- **Can affect results:** a FAT file with the volume label attribute is not listed.
- Two of the tests of carving from the GUI are skipped on Windows, as their stand-in for PhotoRec is a shell script. The window checks carve with the real PhotoRec: they passed on macOS and on Windows x64.
- Six random EROFS images were not compared with Linux, as the comparison ran out of time.
- **Can affect results:** no file or folder that iCloud itself emptied has been tested.
- The reason given for a refused file says "it has no block". On Btrfs, where the tree block that lists its blocks is damaged, it is only so that none is recorded.
- The GUI's details of a file that is refused do not say so until one opens it. `stat` says that its contents cannot be read.
- XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- In a view of an XFS volume, a block map update that the log had begun and that needs a new block of the file's list of extents is not finished, nor is an
  attribute update. The view says how many, and names the inodes.
- On FAT and exFAT a deleted file's name that was lost with the last sector of its folder is not told of. On a volume of more than 16,777,216 clusters nothing
  says whether names are missing at the end of a folder but that this was not compared.
- In a view of an ext4 volume with fast commits, folders whose names are inside their inode, and files without extents, are not brought up to date by them.
  There is then no view, and the reason is given.
- **Can affect results:** contents that `ext-deleted` recovers can be another file's where nothing on the volume shows it: the row then has a hash and
  only the standing words.
- **Can affect results:** a hash that `xfs-deleted` gives can be of other data than the file's where `note` says that the log does not hold the file's list of
  extents.
- On Windows cdexp's own configuration and cache folders are not handled at paths of 260 characters and more.

The automatic security review of each commit is a program's, not an independent review. What it and the engineering review found in these commits was corrected before this commit, except what is listed above.

Commit `33d03d04f45bf8b2b070a9783036c9ddec6a847a`. Every whole run was at this commit.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run` | 11,833 passed, 0 failed; the two test files that need `unrar` were run apart, and passed (32) | 15 reports, all met or partly met | 1,024 of 1,024 | four Pythons: 194 passed each; both installs | 66 min |
| Windows 11 x64, Azure VM (26200.10251, Python 3.13.14) | 1 | `tools/ci.py run` | 11,847 passed, 174 skipped, 0 failed | 15 reports, all met or partly met | 1,024 of 1,024 | four Pythons: 192 passed each; both installs | 167 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 11,869 passed, 152 skipped, 0 failed | 15 reports, all met or partly met | 1,024 of 1,024 | four Pythons: 194 each; both installs | 60 min |
| Windows 11 ARM64 (the RTX laptop) | 2 | `tools/ci.py run` | 11,852 passed, 161 skipped, 0 failed | 15 reports, all met or partly met | 1,024 of 1,024 | four Pythons: 193 passed each; both installs | 140 min |
| Linux x64, Azure VM (ended after the build was named) | 2 | `tools/ci.py run` | 11,866 passed, 155 skipped, 0 failed | 15 reports, all met or partly met | 1,024 of 1,024 | four Pythons: 194 each; both installs | 110 min |

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. WIM and `.esd` reading was not tried on a full-size
`install.wim` or `install.esd`.

The MCP server's build for it is `267705be` (`mcp-stable-20270102`), whose suite passed against it on macOS (13,599 passed), Linux ARM64 (13,589 passed), Windows 11 ARM64 (13,587 passed), Windows 11 x64 (13,558 passed) and Linux x64 (13,588 passed, ended after the build was named), 0 failed on each.

### stable-20270101c: 4cd64861 (named 2027-01-01, tag object `6a285b8f`)

The fifty-fifth named build. Named on my own judgment under the owner's standing word of 2026-12-19. What changed since `stable-20270101b`:

- **New, can affect results:** `persistence` reads what starts by itself on Windows: Run keys, services and drivers, the Startup folders, WMI event subscriptions, COM classes of accounts, the commands that
  open programs, and the scripts of Group Policy, for the machine and for each account.
- **Fixed, can affect results:** files that ext4 and F2FS encrypt (fscrypt, Android) and files that Windows encrypts (EFS) are said to be encrypted, where they are exported, hashed or viewed.
- **Fixed, can affect results:** rows that are left out under `--after` and `--before` as their time cannot be read are counted, in `evtx`, `browser-history`, `text-logs` and `journal`.
- **Fixed, can affect results:** `evtx` says that a record follows on from the last ones only where it begins at their end. `crypto-inventory` gives SSH keys to the account whose folder they are in.
- **Fixed, can affect results:** NTFS files that were deleted together with their folder keep their path.
- **Fixed, can affect results:** every command that looks at the root says when a system is in a folder, and nine commands for Windows say what they do not read of another installation.
- `system` and `launched` list Microsoft Store packages, and mark the programs that Windows leaves out of its own list. `lnk` reads a Desktop that OneDrive keeps. `browser-history` reads Chromium profiles
  of any maker, and those of phones. `search-index` and `mail` read the search index that an account has in its own profile. SYSTEM's own registry hive is read.
- The `windows` collection target takes each kind of account, Windows XP and an older installation, and says what was not there.

**Known in it.** Those marked * are fixed after it, on the development branch.

- \* **Can affect results:** `persistence` does not read `StartOverride`, a driver's own start for its hardware. On a real Windows 11 it listed 49 drivers as starting at boot that do not. A driver
  that starts only by such an override is not in the default list.
- \* **Can affect results:** `key_written` of a WMI subscription in `persistence` is not when it was written. Do not use it.
- \* **Can affect results:** `ran_not_installed` of `launched` has programs that only a jump list shows, also where they are installed: they were not compared.
- \* Names in a folder that ext4 encrypts, whose index uses the oldest hash, are not given as Linux shows them without the key.
- `persistence` on Windows does not read Office add-ins, browser extensions, Winsock providers, credential providers or extensions of Explorer.
- A compressed EROFS file of repeated blocks can have a note that its index is missing, where its bytes are right.
- **Can affect results:** of two file systems that are both valid in one partition, one can be opened with no word of the other.
- **Can affect results:** a FAT file with the volume label attribute is not listed.
- Two of the tests of carving from the GUI are skipped on Windows, as their stand-in for PhotoRec is a shell script. The window checks carve with the real PhotoRec: they passed on macOS and on Windows x64.
- Six random EROFS images were not compared with Linux, as the comparison ran out of time.
- **Can affect results:** no file or folder that iCloud itself emptied has been tested.
- The reason given for a refused file says "it has no block". On Btrfs, where the tree block that lists its blocks is damaged, it is only so that none is recorded.
- The GUI's details of a file that is refused do not say so until one opens it. `stat` says that its contents cannot be read.
- XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- In a view of an XFS volume, a block map update that the log had begun and that needs a new block of the file's list of extents is not finished, nor is an
  attribute update. The view says how many, and names the inodes.
- On FAT and exFAT a deleted file's name that was lost with the last sector of its folder is not told of. On a volume of more than 16,777,216 clusters nothing
  says whether names are missing at the end of a folder but that this was not compared.
- In a view of an ext4 volume with fast commits, folders whose names are inside their inode, and files without extents, are not brought up to date by them.
  There is then no view, and the reason is given.
- **Can affect results:** contents that `ext-deleted` recovers can be another file's where nothing on the volume shows it: the row then has a hash and
  only the standing words.
- **Can affect results:** a hash that `xfs-deleted` gives can be of other data than the file's where `note` says that the log does not hold the file's list of
  extents.
- On Windows cdexp's own configuration and cache folders are not handled at paths of 260 characters and more.

The automatic security review of each commit is a program's, not an independent review. What it and the engineering review found in these commits was corrected before this commit, except what is listed above.

Commit `4cd648610b5b14c1784b28fbb254c40677b5ae6f`. Every whole run was at this commit.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run` | 11,400 passed, 0 failed; the two test files that need `unrar` were run apart, and passed (32) | 15 reports, all met or partly met | 1,020 of 1,020 | four Pythons: 194 passed each; both installs | 72 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run` | 11,414 passed, 174 skipped, 0 failed | 15 reports, all met | 1,020 of 1,020 | four Pythons: 192 each; both installs | 161 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 11,436 passed, 152 skipped, 0 failed | | | | 68 min |
| Windows 11 ARM64 (the Surface laptop) | 2 | `tools/ci.py run` | 11,419 passed, 161 skipped, 0 failed | | 1,020 of 1,020 | four Pythons: 193 each | 148 min |
| Linux x64, Azure VM (ended after the build was named) | 2 | `tools/ci.py run` | 11,433 passed, 155 skipped, 0 failed | 15 reports, all met or partly met | 1,020 of 1,020 | four Pythons: 194 each; both installs | 102 min |

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. WIM and `.esd` reading was not tried on a full-size
`install.wim` or `install.esd`.

The MCP server's build for it is `d65a6548` (`mcp-stable-20270101c`), whose suite passed against it on macOS (13,375 passed), Windows x64 (13,337 passed), Windows ARM64 and Linux ARM64 (13,366 passed on each), and Linux x64 (13,365 passed).

### stable-20270101b: 8e817651 (named 2027-01-01, tag object `cd8068f2`)

The fifty-fourth named build, and the commit of release 0.1.2. Named on my own judgment under the owner's standing word of 2026-12-19. What changed since `stable-20270101`:

- **Fixed, can affect results:** on Windows, `persistence` says what it does not read, and that a system in a folder (a collection's zip) is not looked at. `tasks` compares the tasks of `Windows.old` with
  that system's own files. `ps-history` and `crypto-inventory` read the files of every account.
- **Fixed, can affect results:** `system` and `launched` list the programs that are installed for one account only, and say which accounts' lists were not read.
- **Fixed, can affect results:** forwarded events that give their time as text have that time. Older records in the free space of an event log, and records of the change journal after zeros inside a page,
  are told of.
- **Fixed, can affect results:** the end of a compressed EROFS file that is kept beside the file's index is given in the right order.
- Blocks of a shadow copy's lists that overlap are refused.

**Known in it.** Those marked * are fixed after it, on the development branch.

- \* **Can affect results:** a file that is encrypted on ext4 (fscrypt, Android) is exported and hashed as it lies on the disk, with no word of it.
- \* **Can affect results:** records of an event log whose time cannot be read are left out under `--after` and `--before`, and not counted. So are rows of `browser-history`, `text-logs` and `journal`.
- \* **Can affect results:** `evtx` can say that an older record follows on from the last ones by its number alone, where other bytes lie between them.
- \* **Can affect results:** `crypto-inventory` can give the SSH keys of an account a second row, with the wrong user, where `/etc/passwd` has that folder in other letters.
- \* `browser-history` does not know the folders of browsers on Android, nor `tcc` those of iOS, and both say "none found" there. `biome` passes by what other devices of the account sent.
- A compressed EROFS file of repeated blocks can have a note that its index is missing, where its bytes are right.
- **Can affect results:** NTFS files that were deleted together with their folder are under `/$Orphan`, without the path that they had.
- **Can affect results:** of two file systems that are both valid in one partition, one can be opened with no word of the other.
- **Can affect results:** a FAT file with the volume label attribute is not listed.
- Two of the tests of carving from the GUI are skipped on Windows, as their stand-in for PhotoRec is a shell script. The window checks carve with the real PhotoRec: they passed on macOS and on Windows x64.
- Six random EROFS images were not compared with Linux, as the comparison ran out of time.
- **Can affect results:** no file or folder that iCloud itself emptied has been tested.
- The reason given for a refused file says "it has no block". On Btrfs, where the tree block that lists its blocks is damaged, it is only so that none is recorded.
- The GUI's details of a file that is refused do not say so until one opens it. `stat` says that its contents cannot be read.
- XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- In a view of an XFS volume, a block map update that the log had begun and that needs a new block of the file's list of extents is not finished, nor is an
  attribute update. The view says how many, and names the inodes.
- On FAT and exFAT a deleted file's name that was lost with the last sector of its folder is not told of. On a volume of more than 16,777,216 clusters nothing
  says whether names are missing at the end of a folder but that this was not compared.
- In a view of an ext4 volume with fast commits, folders whose names are inside their inode, and files without extents, are not brought up to date by them.
  There is then no view, and the reason is given.
- **Can affect results:** contents that `ext-deleted` recovers can be another file's where nothing on the volume shows it: the row then has a hash and
  only the standing words.
- **Can affect results:** a hash that `xfs-deleted` gives can be of other data than the file's where `note` says that the log does not hold the file's list of
  extents.
- On Windows cdexp's own configuration and cache folders are not handled at paths of 260 characters and more.

The automatic security review of each commit is a program's, not an independent review. What it and the engineering review found in these commits was corrected before this commit, except what is listed above.

Commit `8e81765123acb91b5f7b2064bd84496daa3180ec`. Every whole run was at this commit.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run` | 11,081 passed, 0 failed; the two test files that need `unrar` were run apart, and passed (32) | 15 reports, all met or partly met | 1,018 of 1,018 | four Pythons: 194 passed each; both installs | 65 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run` | 11,095 passed, 174 skipped, 0 failed | 15 reports, all met | 1,018 of 1,018 | four Pythons: 192 each; both installs | 157 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 11,117 passed, 0 failed | 15 reports, all met or partly met | 1,018 of 1,018 | four Pythons: 194 each; both installs | 66 min |
| Windows 11 ARM64 (the Surface laptop; ended after the build was named) | 2 | `tools/ci.py run` | 11,100 passed, 161 skipped, 0 failed | 15 reports, all met or partly met | 1,018 of 1,018 | four Pythons: 193 each; both installs | 147 min |
| Linux x64, Azure VM (ended after the build was named) | 2 | `tools/ci.py run` | 11,114 passed, 155 skipped, 0 failed | 15 reports, all met or partly met | 1,018 of 1,018 | four Pythons: 194 each; both installs | 105 min |

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. WIM and `.esd` reading was not tried on a full-size
`install.wim` or `install.esd`.

The MCP server's build for it is `6bff932e` (`mcp-stable-20270101b`), whose suite passed against it on macOS (13,199 passed), Windows x64 (13,161 passed), Linux ARM64 and Windows ARM64 (13,190 passed on each), and Linux x64 (13,189 passed).

### stable-20270101: a45bdc3a (named 2027-01-01, tag object `134934a8`)

The fifty-third named build, named on my own judgment under the owner's standing word of 2026-12-19. What changed since `stable-20261231b`:

- **Fixed, can affect results:** a shortcut (`.lnk`, and in jump lists) with a text of more than 260 characters could show another command or target than the one that Windows runs. Both are shown now, and
  which one runs. Releases up to 0.1.1 have this fault: **read such shortcuts again.**
- **Fixed, can affect results:** registry log entries that are older than the hive no longer put older contents back. Newer entries after a gap in the logs are told of, and `reg --apply-unordered-logs` shows them;
  `reg --without-logs` shows the hive alone.
- **Fixed, can affect results:** a compressed EROFS file is read whatever its record says of its number of blocks.
- **Fixed, can affect results:** an ext4 volume with `bigalloc` that lost its superblock is opened by a copy of it.
- **Security:** the host and path of a disk that is held in memory only are written to no file, and no manifest or report has the signature of a link. Releases up to 0.1.1 could write them.
- New: `linuxaudit` lists the events of the Linux audit log; it never gives text that was typed at a terminal. `cache` lists the cache's folders of local images and deletes those of no more use.
- The GUI keeps its marks of known-bad files after a restart, and has those that `cdexp hashset` found. Its viewer lets one choose a text's encoding, and UTF-16 with no byte order mark is told as text.
- `containers` follows the `imports` of containerd's settings. A connection to the GUI server carries more than one request.

**Known in it.** Those marked * are fixed after it, on the development branch.

- \* **Can affect results:** on Windows, `persistence` says "none found" of what it does not read, also for a system in a folder, as in a collection's zip. `tasks` compares the tasks of `Windows.old` with
  today's files. `ps-history` and `crypto-inventory` pass by the files of some accounts.
- \* **Can affect results:** `system` and `launched` do not list programs that are installed for one account only.
- \* **Can affect results:** forwarded events that give their time as text have no time, so `--after` and `--before` miss them. Some older records in the free space of an event log are passed by with no word of it,
  as are records of the change journal after zeros inside a page.
- \* **Can affect results:** the end of a compressed EROFS file that is kept beside the file's index can be given in the wrong order.
- \* Blocks of a shadow copy's lists that overlap are not refused.
- **Can affect results:** a file that is encrypted on ext4 (fscrypt, Android) is exported and hashed as it lies on the disk, with no word of it.
- **Can affect results:** NTFS files that were deleted together with their folder are under `/$Orphan`, without the path that they had.
- **Can affect results:** of two file systems that are both valid in one partition, one can be opened with no word of the other.
- **Can affect results:** a FAT file with the volume label attribute is not listed.
- **Can affect results:** records of an event log whose time cannot be read are left out under `--after` and `--before`, and not counted.
- `browser-history` does not know the folders of browsers on Android, nor `tcc` those of iOS, and both say "none found" there.
- Two of the tests of carving from the GUI are skipped on Windows, as their stand-in for PhotoRec is a shell script. The window checks carve with the real PhotoRec: they passed on macOS and on Windows x64.
- Six random EROFS images were not compared with Linux, as the comparison ran out of time.
- **Can affect results:** no file or folder that iCloud itself emptied has been tested.
- The reason given for a refused file says "it has no block". On Btrfs, where the tree block that lists its blocks is damaged, it is only so that none is recorded.
- The GUI's details of a file that is refused do not say so until one opens it. `stat` says that its contents cannot be read.
- XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- In a view of an XFS volume, a block map update that the log had begun and that needs a new block of the file's list of extents is not finished, nor is an
  attribute update. The view says how many, and names the inodes.
- On FAT and exFAT a deleted file's name that was lost with the last sector of its folder is not told of. On a volume of more than 16,777,216 clusters nothing
  says whether names are missing at the end of a folder but that this was not compared.
- In a view of an ext4 volume with fast commits, folders whose names are inside their inode, and files without extents, are not brought up to date by them.
  There is then no view, and the reason is given.
- **Can affect results:** contents that `ext-deleted` recovers can be another file's where nothing on the volume shows it: the row then has a hash and
  only the standing words.
- **Can affect results:** a hash that `xfs-deleted` gives can be of other data than the file's where `note` says that the log does not hold the file's list of
  extents.
- On Windows cdexp's own configuration and cache folders are not handled at paths of 260 characters and more.

The automatic security review of each commit is a program's, not an independent review. What it and the engineering review found in these commits was corrected before this commit, except what is listed above.

Commit `a45bdc3a47f5e829203ef87f53178240f25424ce`. Every whole run was at this commit.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run` | 11,020 passed, 0 failed; the two test files that need `unrar` were run apart, and passed (32) | 15 reports, all met or partly met | 1,016 of 1,016 | four Pythons: 194 passed each; both installs | 79 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run` | 11,035 passed, 173 skipped, 0 failed | 15 reports, all met | 1,016 of 1,016 | four Pythons: 192 each; both installs | 150 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 11,056 passed, 152 skipped, 0 failed | 15 reports, all met or partly met | 1,016 of 1,016 | four Pythons: 194 each; both installs | 67 min |
| Linux x64, Azure VM | 2 | `tools/ci.py run` | 11,053 passed, 155 skipped, 0 failed | 15 reports, all met or partly met | 1,016 of 1,016 | four Pythons; both installs | about 2 h |
| Windows 11 ARM64 (the Surface laptop; ended after the build was named) | 2 | `tools/ci.py run` | 11,039 passed, 161 skipped, 0 failed | 15 reports, all met or partly met | 1,016 of 1,016 | four Pythons: 193 each; both installs | 153 min |

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. WIM and `.esd` reading was not tried on a full-size
`install.wim` or `install.esd`.

The MCP server's build for it is `f8430028` (`mcp-stable-20270101`), whose suite passed against it on macOS (13,101 passed), Windows x64 (13,063 passed), Linux ARM64 and Windows ARM64 (13,092 passed on each).
On Windows ARM64 the suite held at most 1,384 of the local ports to cdexp's server in the state that follows a closed connection. Before the server kept
connections open, it was 3,580.

### stable-20261231b: 0e294f17 (named 2026-12-31, tag object `72c85239`)

The fifty-second named build, named on my own judgment under the owner's standing word of 2026-12-19. What changed since `stable-20261231`:

- **Fixed, can affect results:** of a message in an mbox, a `.dbx` or a mail folder of Thunderbird, `mail` gave only the first text part, and did not say that there were more. Every text part is given now, with
  the text that goes on after an attachment and, under a line that says so, text outside the message's parts. Words that only the HTML form of a text has are named. Releases up to 0.1.1 have this fault: **read such a mailbox again.**
- **Fixed, can affect results:** no header made to be strange, no name of a character set and no wrong encoding costs a message, its text or a file in it.
- **Fixed, can affect results:** the newest changes of a registry that Windows was using, which are only in its logs, are shown, with a note that gives both times. A hive that has all that its logs hold
  is no longer said to lack changes.
- **Fixed, can affect results:** EROFS files whose data other files have too are read. They could be refused. A compressed file whose whole index is zeros is said to give bytes that are not its own.
- **Fixed, can affect results:** a resource fork in a `._NAME` file that only has the words of macOS's empty one in it is shown.
- Binary data that begins with a byte order mark is seldom called text.
- New: `mail` reads Maildir folders, `.eml` and `.emlx` files and Eudora's mailboxes. The readers of `.emlx` and Eudora were checked on made-up files only, as none of the research images has a real one.
- New in the GUI: pictures can be carved with PhotoRec, and looked at from the results. The Change journal dialog has every filter that the server takes.
- The command and API pages are written again in simple words.

**Known in it.** Those marked * are fixed after it, on the development branch.

- \* **Can affect results:** registry log entries that are older than the hive, but follow its sequence number, are applied, and put older contents back.
- \* **Can affect results:** a compressed EROFS file whose own record gives too low a number of blocks can be refused, on a volume that is not marked as sharing data.
- \* The GUI forgets at a restart which files matched a known-bad set, and then shows or downloads them without the question. It does not know of those that `cdexp hashset` found.
- \* An ext4 volume with the `bigalloc` option that lost its superblock is not recognised, though there is a copy.
- \* Text in UTF-16 with no byte order mark is not called text, and the GUI's viewer shows it as bytes.
- \* `containers` does not follow the `imports` of containerd's settings.
- \* The GUI server closes each connection after one answer, so a client that asks often uses many of Windows' local ports.
- \* **Can affect results:** a shortcut (`.lnk`, and in jump lists) whose description, relative path or working folder is longer than 260 characters can show another command than the
  one that Windows runs. The note says that the text is too long, not what runs. Found after the build was named.
- \* **Can affect results:** where the logs of a registry hive have a gap and newer entries after it, those newest changes are left out with an ordinary note. Found after the build was named.
- Two of the tests of carving from the GUI are skipped on Windows, as their stand-in for PhotoRec is a shell script. The window checks carve with the real PhotoRec: they passed on macOS and on Windows x64.
- Six random EROFS images were not compared with Linux, as the comparison ran out of time.
- **Can affect results:** no file or folder that iCloud itself emptied has been tested.
- The reason given for a refused file says "it has no block". On Btrfs, where the tree block that lists its blocks is damaged, it is only so that none is recorded.
- The GUI's details of a file that is refused do not say so until one opens it. `stat` says that its contents cannot be read.
- XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- In a view of an XFS volume, a block map update that the log had begun and that needs a new block of the file's list of extents is not finished, nor is an
  attribute update. The view says how many, and names the inodes.
- On FAT and exFAT a deleted file's name that was lost with the last sector of its folder is not told of. On a volume of more than 16,777,216 clusters nothing
  says whether names are missing at the end of a folder but that this was not compared.
- In a view of an ext4 volume with fast commits, folders whose names are inside their inode, and files without extents, are not brought up to date by them.
  There is then no view, and the reason is given.
- **Can affect results:** contents that `ext-deleted` recovers can be another file's where nothing on the volume shows it: the row then has a hash and
  only the standing words.
- **Can affect results:** a hash that `xfs-deleted` gives can be of other data than the file's where `note` says that the log does not hold the file's list of
  extents.
- On Windows cdexp's own configuration and cache folders are not handled at paths of 260 characters and more.

The automatic security review of each commit is a program's, not an independent review. What it and the engineering review found in these commits was corrected before this commit.

Commit `0e294f17703e6b8b1fd735a171f62fc295353b3f`. Every whole run was at this commit.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 10,675 passed, 0 failed; the two test files that need `unrar` were run apart, and passed (32) | 15 reports, all met or partly met | 998 of 998 | four Pythons: 192 passed each; both installs | 69 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run` | 10,690 passed, 173 skipped, 0 failed | 15 reports, all met | 998 of 998 | four Pythons: 190 each; both installs | 150 min |
| Windows 11 ARM64 (the Surface laptop) | 2 | `tools/ci.py run` | 10,694 passed, 161 skipped, 0 failed | 15 reports, all met or partly met | 998 of 998 | four Pythons: 191 each; both installs | 142 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 10,710 passed, 153 skipped, 0 failed | 15 reports, all met or partly met | 998 of 998 | four Pythons; both installs | 64 min |
| Linux x64, Azure VM (ended after the build was named) | 2 | `tools/ci.py run` | 10,708 passed, 155 skipped, 0 failed | 15 reports, all met or partly met | 998 of 998 | four Pythons: 192 each; both installs | 110 min |

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. WIM and `.esd` reading was not tried on a full-size
`install.wim` or `install.esd`.

The MCP server's build for it is `6a7b4846` (`mcp-stable-20261231b`), whose suite passed against it on macOS (13,016 passed), Linux ARM64 and Linux x64 (13,006 passed on each), Windows x64 (12,978 passed) and Windows ARM64 (13,007 passed).

### stable-20261231: 5c343d33 (named 2026-12-31, tag object `8dce95bd`)

The fifty-first named build, named on my own judgment under the owner's standing word of 2026-12-19. What changed since `stable-20261230e` (release 0.1.1):

- **Fixed, can affect results:** what macOS keeps in `._NAME` files (AppleDouble) is read into the attributes of the file that they belong to, and a file whose contents
  are in iCloud only is refused, with the reason. It was read as zeros.
- **Fixed, can affect results:** the hidden, system and read-only attributes of a FAT entry, and a Mac file's flags, owner and group, are in the index.
- **Fixed, can affect results:** in a SQLite database, one table made to be strange hid every other one. Release 0.1.1 has this fault. Databases with pages of 64 KiB are read,
  and one made to be read without end is not.
- **Fixed, can affect results:** `mail` reads mbox files that have no Thunderbird index. They were left out, with no word of it. Release 0.1.1 has this fault too. Maildir folders are named, but not read.
- **Fixed, can affect results:** on HFS+ and APFS, three differences from what macOS itself gives.
- **Fixed, can affect what a report says:** an export calls a copy known-bad by its own hash, not by its path, and says how much of the volume was compared.
  `hashset` counts the files that were not hashed, by the reason.
- A character that shows as nothing or as a blank is escaped in names, though Unicode calls it printable. A Mac program without an extension and a registry hive are no longer called misnamed.
- New: `containers` lists the containers, images and volumes of Docker, Podman and containerd. The macOS set of `collect` takes more browsers and the `.DS_Store` files.
- `system` has a note that Windows 11 keeps the name Windows 10 in its registry.
- A long command or GUI job holds off the computer's idle sleep.

**Known in it.** Those marked * are fixed after it, or are being fixed, on the development branch.

- \* **Can affect results:** of a message in an mbox, a `.dbx` or a mail folder of Thunderbird, `mail` gives only the first text part, and does not say that there are more. Text that goes on after an
  attachment is not shown. `mime_parts` names every part. Text outside a message's parts is not shown either. Release 0.1.1 and the builds before it have this fault.
- \* `mail` does not read Maildir folders, `.eml` and `.emlx` files or Eudora's mailboxes. An mbox of Eudora's that is named is read wrongly.
- \* A registry hive that has all that its logs hold can be said to lack its newest changes.
- \* Some compressed EROFS files are refused that Linux reads: those whose data other files have too. A file whose whole index is zeros is given as the volume's first blocks, with no word.
- \* A binary file that begins with a byte order mark is called text one time in three, by random bytes.
- **Can affect results:** no file or folder that iCloud itself emptied has been tested.
- The reason given for a refused file says "it has no block". On Btrfs, where the tree block that lists its blocks is damaged, it is only so that none is recorded.
- The GUI's details of a file that is refused do not say so until one opens it. `stat` says that its contents cannot be read.
- Some EROFS files that Linux reads are refused, with the reason: two of 52 MB as "more than LZ4 can give", and a few whose ends are in the packed inode. Six random images were not
  compared, as the comparison ran out of time.
- XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- In a view of an XFS volume, a block map update that the log had begun and that needs a new block of the file's list of extents is not finished, nor is an
  attribute update. The view says how many, and names the inodes.
- On FAT and exFAT a deleted file's name that was lost with the last sector of its folder is not told of. On a volume of more than 16,777,216 clusters nothing
  says whether names are missing at the end of a folder but that this was not compared.
- In a view of an ext4 volume with fast commits, folders whose names are inside their inode, and files without extents, are not brought up to date by them.
  There is then no view, and the reason is given.
- **Can affect results:** contents that `ext-deleted` recovers can be another file's where nothing on the volume shows it: the row then has a hash and
  only the standing words.
- **Can affect results:** a hash that `xfs-deleted` gives can be of other data than the file's where `note` says that the log does not hold the file's list of
  extents.
- On Windows cdexp's own configuration and cache folders are not handled at paths of 260 characters and more.

The automatic security review of each commit is a program's, not an independent review. What it and the engineering review found in these commits was corrected before this commit.

Commit `5c343d33823f64850832df7f839eecd8ee234857`. Every whole run was at this commit.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 10,525 passed, 0 failed; the two test files that need `unrar` were run apart, and passed (32) | 15 reports, all met or partly met | 982 of 982 | four Pythons: 192 passed each; both installs | 63 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run` | 10,541 passed, 172 skipped, 0 failed | 15 reports, all met or partly met | 982 of 982 | four Pythons: 190 each; both installs | 156 min |
| Windows 11 ARM64 (the Surface laptop) | 2 | `tools/ci.py run` | 10,544 passed, 161 skipped, 0 failed | 15 reports, all met or partly met | 982 of 982 | four Pythons: 191 each; both installs | 149 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | **not passed**: 10,559 passed, 1 failed | 15 reports, all met or partly met | 982 of 982 | four Pythons: 192 each; both installs | 60 min |

The one failure on Linux ARM64 is a race in the test itself: it counted the GUI server's threads before those of the requests just answered had ended. The test is corrected in `b924ab35`, and
that file then passed ten times of ten there. The whole run was not repeated.

Not verified: no whole run on Linux x64. No command was run against a live AWS, Azure or Google Cloud account for this build. WIM and `.esd` reading was not tried on a full-size
`install.wim` or `install.esd`. On Windows ARM64 one RAR test that needs 40 GiB of free disk was skipped in the whole run, and passed apart.

The MCP server's build for it is `c2288390` (`mcp-stable-20261231`), whose suite passed against it on macOS (12,914 passed), Windows x64 (12,876 passed), Windows ARM64 (12,905 passed) and Linux ARM64 (12,904 passed). Neither half ran on Linux x64.

The question of `stable-20261230e` about six connections that the MCP server did not get in time is still open. On the Windows ARM64 laptop no connection was
late this time. The risk that its tests use nearly all of Windows' local ports is as before (14,952 of about 15,124): TODO.md has the item.

### stable-20261230e: c7bcbe9c (named 2026-12-30, tag object `b994a6fb`)

The fiftieth named build, named on my own judgment under the owner's standing word of 2026-12-19, and the commit from which release 0.1.1 is to be made
when the owner says so, in the place of `stable-20261230d`. The owner chose that the release waits until the first four faults below are corrected. What changed since that build:

- **Fixed, can affect results:** on EROFS too, a file that overlayfs marks as metadata only (as in a composefs image that is read alone) is refused, and the reason is given.
  It was read, exported and hashed as zeros of its size.
- **Fixed, can affect results:** on ext, XFS, Btrfs, F2FS and EROFS, a file of which no block is recorded and whose attributes cannot all be read is refused:
  the mark can be among the lost ones. It was read as zeros, and only `stat` showed the damage. On Btrfs, a small file whose contents were lost with their tree block is refused by the same rule.
- **Fixed, can affect results:** a folder on APFS that macOS marks as not on this disk, or not whole (a folder of iCloud that it has not fetched), is said to be so by the index,
  `ls`, `tree`, `stat` and the GUI. It looked empty, or whole. Tried on images with the mark set in them, not on a folder that iCloud itself emptied.
- **Fixed, can affect results:** in EROFS images made with `mkfs.erofs -E fragments` or `all-fragments`, the end of a file could be wrong bytes, with no word. Release 0.1.0
  has this fault. After the correction, no file is wrong in the 1,864 made-up images that EROFS's own tool reads rightly, and 193 random images agree with Linux 6.8.
- **Fixed, can affect results:** an EROFS file whose map header contradicts itself is refused, as Linux refuses it. It was given as bytes, mostly zeros. Release 0.1.0 has this fault too.
- **Fixed, can affect what a report says:** of an `.evtx` log that was once cleared, or of a Windows installed from a prepared image, records that were read and given were said to
  be lost. No row was wrong or missing. It was in the builds from `stable-20261223c` to `stable-20261230d`, not in release 0.1.0. After the correction, four logs of a real Windows 11
  (23,431 rows) give the same rows as before and no such line, and in damaged copies the records that are truly lost are named rightly.
- The product's new icon is in the browser's tab, the GUI's title bar and the installers. How Windows shows it after an installation has not been looked at.
- `find --with` no longer reports an XFS attribute that was left half set by a crash and that it was not asked for.

**Known in it.** Those marked * are fixed after it, on the development branch.

- **Can affect results:** no file or folder that iCloud itself emptied has been tested.
- The reason given for a refused file says "it has no block". On Btrfs, where the tree block that lists its blocks is damaged, it is only so that none is recorded.
- The GUI's details of a file that is refused do not say so until one opens it. `stat` says that its contents cannot be read.
- The product name of a Windows 11 is given as the registry has it, "Windows 10 ...", with no note.
- \* What macOS keeps in `._NAME` files is not read into the attributes of the file that they belong to.
- \* The attributes of a FAT entry (hidden, system, read-only) are not shown.
- Some EROFS files that Linux reads are refused, with the reason: two of 52 MB as "more than LZ4 can give", and a few whose ends are in the packed inode. Six random images were not
  compared, as the comparison ran out of time.
- XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- In a view of an XFS volume, a block map update that the log had begun and that needs a new block of the file's list of extents is not finished, nor is an
  attribute update. The view says how many, and names the inodes.
- On FAT and exFAT a deleted file's name that was lost with the last sector of its folder is not told of. On a volume of more than 16,777,216 clusters nothing
  says whether names are missing at the end of a folder but that this was not compared.
- In a view of an ext4 volume with fast commits, folders whose names are inside their inode, and files without extents, are not brought up to date by them.
  There is then no view, and the reason is given.
- **Can affect results:** contents that `ext-deleted` recovers can be another file's where nothing on the volume shows it: the row then has a hash and
  only the standing words.
- **Can affect results:** a hash that `xfs-deleted` gives can be of other data than the file's where `note` says that the log does not hold the file's list of
  extents.
- \* A Mac program without an extension, and a registry hive such as `SYSTEM`, are reported as files whose extension does not fit, and a binary file that begins `FF FE` or `FE FF` is called text.
- \* Characters that show as nothing or as a blank, but count as printable (U+3164 for one), are not escaped in names: two names can look the same.
- On Windows cdexp's own configuration and cache folders are not handled at paths of 260 characters and more.

The automatic security review of each commit is a program's, not an independent review. It found nothing in these commits.

Commit `c7bcbe9ca786d943415e6ea51a92df0e8aadcdd2`. Every whole run was at this commit.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 10,259 passed, 186 skipped, 0 failed; the two test files that need `unrar` were run apart, and passed (32) | 15 reports, all met or partly met | 978 of 978 | four Pythons: 192 passed each; both installs | 62 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run` | 10,288 passed, 0 failed | 15 reports, all met or partly met | 978 of 978 | four Pythons: 190 each; both installs | 156 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 10,304 passed, 0 failed | 15 reports, all met or partly met | 978 of 978 | four Pythons: 192 each; both installs | 60 min |
| Linux x64, Azure VM (Ubuntu 24.04) | 2 | `tools/ci.py run --jobs 3` | 10,302 passed, 0 failed | 15 reports, all met or partly met | 978 of 978 | four Pythons: 192 each; both installs | 101 min |
| Windows 11 ARM64 (the Surface laptop) | 2 | `tools/ci.py run` | 10,292 passed, 0 failed | 15 reports, all met or partly met | 978 of 978 | four Pythons: 191 each; both installs | 146 min |

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. WIM and `.esd` reading was not tried on a full-size
`install.wim` or `install.esd`.

The MCP server's build for it is `a97ff36e` (`mcp-stable-20261230e`), whose suite passed against it on macOS (12,862 passed) and Windows x64 (12,824 passed).
It also passed on Linux ARM64 and Linux x64 (12,852 passed on each) and Windows ARM64 (12,853 passed).

One question is open. In one run of an earlier MCP build (`169efe3e`) with this commit on the Windows ARM64 laptop, the MCP server got no connection to `cdexp gui` within
10 seconds in six tests. The cause is not known. It did not come back in a whole run and in ten runs of a part of the suite, five of them with every processor core busy.
Since `a97ff36e` the MCP server tries a second time, and writes each such event to its log. One lead was tested and is not the cause: the MCP server opens a
new connection for each request, and in the last whole run on that laptop nearly all of Windows' free local ports were in use for a short time (14,975 of about 15,100). With all
of them in use, a connection fails at once with another error, and does not wait. That is a risk of its own: until ports are free again, about two minutes, no program on
the computer can open a connection. TODO.md has the item.

### stable-20261230d: d245bfc0 (named 2026-12-30, tag object `c2320627`)

The forty-ninth named build, named on my own judgment under the owner's standing word of 2026-12-19, and at that time the commit from which release 0.1.1 was to be made,
in the place of `stable-20261230c`. The release was held before anything of it was published: see `stable-20261230e`. What changed since that build:

- **Fixed, can affect results:** a file on APFS whose contents are only in iCloud, with no block on the disk, is refused, and the reason is given. It was read, exported and
  hashed as zeros of its size. Tried on images made for it, with the mark on the disk.
- **Fixed, can affect results:** a file in a container's upper layer that overlayfs marks as metadata only is refused on ext, XFS, Btrfs and F2FS. It was read,
  exported and hashed as zeros (tests/test_overlayfs.py, on images that Linux 6.8 wrote). `find --with metacopy` lists such files.
- **Fixed, can affect results:** on HFS+, the resource fork of a file that has the header of a compressed file and is not marked as compressed is listed, and can
  be read. The file itself is empty, as macOS shows it.
- **Fixed, can affect results:** an HFS+ date of 0 is no date (it was 1904), and a symbolic link on APFS has the length of its target as its size.
- The documents are corrected: where the full SAS URLs are kept, what `case verify` cannot find, and that the GUI shows a file's contents with View.

**Known in it.** Those marked * are fixed after it, on the development branch.

- \* **Can affect results:** on EROFS, a file that overlayfs marks as metadata only (as in a composefs image that is read alone) is read, exported and hashed as zeros of its size.
  Linux gives the same zeros where such an image is mounted alone.
- \* **Can affect results:** on ext, XFS, Btrfs and F2FS such a file whose attributes are damaged is read as zeros too, and only `stat` shows the damage.
- **Can affect results:** a folder on APFS whose contents are only in iCloud is listed as empty, or in part. No file that iCloud itself emptied has been tested.
- \* What macOS keeps in `._NAME` files is not read into the attributes of the file that they belong to.
- \* The attributes of a FAT entry (hidden, system, read-only) are not shown.
- XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- In a view of an XFS volume, a block map update that the log had begun and that needs a new block of the file's list of extents is not finished, nor is an
  attribute update. The view says how many, and names the inodes.
- On FAT and exFAT a deleted file's name that was lost with the last sector of its folder is not told of. On a volume of more than 16,777,216 clusters nothing
  says whether names are missing at the end of a folder but that this was not compared.
- In a view of an ext4 volume with fast commits, folders whose names are inside their inode, and files without extents, are not brought up to date by them.
  There is then no view, and the reason is given.
- **Can affect results:** contents that `ext-deleted` recovers can be another file's where nothing on the volume shows it: the row then has a hash and
  only the standing words.
- **Can affect results:** a hash that `xfs-deleted` gives can be of other data than the file's where `note` says that the log does not hold the file's list of
  extents.
- \* A Mac program without an extension, and a registry hive such as `SYSTEM`, are reported as files whose extension does not fit, and a binary file that begins `FF FE` or `FE FF` is called text.
- \* Characters that show as nothing or as a blank, but count as printable (U+3164 for one), are not escaped in names: two names can look the same.
- On Windows cdexp's own configuration and cache folders are not handled at paths of 260 characters and more.

The automatic security review of each commit is a program's, not an independent review. It found nothing in these commits.

Commit `d245bfc0da32e7059d47cfc81c679e3c8e268773`. The whole runs of all systems but macOS were at `f63f9ac7`, which differs from it in `CHANGELOG.md`, `tests/macos/compare.py` and
`tests/test_macos_compare.py` only; the test files that this touches were run again at `d245bfc0`. On macOS the whole run at `f63f9ac7` had four failures:
macOS had written its own `.fseventsd` into the volumes that the test compares, and the test took it for a difference.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 10,219 passed, 0 failed; the two test files that need `unrar` were run apart, and passed (32) | 15 reports, all met or partly met | 978 of 978 | four Pythons: 192 passed each; both installs | 65 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run` | 10,247 passed, 156 skipped, 0 failed | 15 reports, all met or partly met | 978 of 978 | four Pythons: 190 passed each; both installs | 147 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 10,264 passed, 139 skipped, 0 failed | 15 reports, all met or partly met | 978 of 978 | four Pythons: 192 each; both installs | 59 min |
| Linux x64, Azure VM (Ubuntu 24.04) | 2 | `tools/ci.py run --jobs 3` | 10,262 passed, 141 skipped, 0 failed | 15 reports, all met or partly met | 978 of 978 | four Pythons: 192 each; both installs | 107 min |
| Windows 11 ARM64 (the Surface laptop) | 2 | `tools/ci.py run` | 10,251 passed, 144 skipped, 0 failed | 15 reports, all met or partly met | 978 of 978 | four Pythons: 191 each; both installs | 142 min |

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. WIM and `.esd` reading was not tried on a full-size
`install.wim` or `install.esd`.

The MCP server's build for it is `bd0a26c5` (`mcp-stable-20261230d`), whose suite passed against it on macOS (12,782 passed) and Windows x64 (12,744 passed).
It also passed on Linux ARM64 and Linux x64 (12,772 passed on each) and Windows ARM64 (12,773 passed).

### stable-20261230c: 23f72dce (named 2026-12-30, tag object `e1b1ad34`)

The forty-eighth named build, named on my own judgment under the owner's standing word of 2026-12-19, and at that time the commit from which release 0.1.1 was to be made
when the owner says so. 11 commits after `stable-20261230b`. What cdexp reads and says is the same as in that build; what changed:

- The version is 0.1.1, and CHANGELOG.md has the section of the release.
- **Packages:** they hold the licence texts of yara-x and uv, and the files in them have the line ends of the commit, so that a package made on Windows is the
  same with every setting of git. The Windows package was installed and tried on a real Windows.
- The documents: the index names every page, and what was out of date is corrected.

**Known in it.** Those marked * are fixed after it, on the development branch.

- \* **Can affect results:** on a Mac disk, a file whose contents are only in iCloud, with no block on the disk, is read, exported and hashed as zeros of its size, with no
  word of it. Seen with a file made for it, not with one that macOS wrote.
- \* **Can affect results:** on HFS+, a file that has the header of a compressed file and is not marked as compressed is shown as empty, as macOS shows it, but its
  resource fork, which can hold the contents, is not listed.
- \* **Can affect results:** on ext, XFS, Btrfs and F2FS, a file in a container's upper layer that overlayfs marks as metadata only (its option `metacopy`) is read, exported
  and hashed as zeros of its size. Its contents are in a lower layer.
- \* HFS+ dates of 0, which mean that there is none, are shown as 1904, and the size of a symbolic link on APFS as 0.
- \* The attributes of a FAT entry (hidden, system, read-only) are not shown.
- XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- In a view of an XFS volume, a block map update that the log had begun and that needs a new block of the file's list of extents is not finished, nor is an
  attribute update. The view says how many, and names the inodes.
- On FAT and exFAT a deleted file's name that was lost with the last sector of its folder is not told of. On a volume of more than 16,777,216 clusters nothing
  says whether names are missing at the end of a folder but that this was not compared.
- In a view of an ext4 volume with fast commits, folders whose names are inside their inode, and files without extents, are not brought up to date by them.
  There is then no view, and the reason is given.
- **Can affect results:** contents that `ext-deleted` recovers can be another file's where nothing on the volume shows it: the row then has a hash and
  only the standing words.
- **Can affect results:** a hash that `xfs-deleted` gives can be of other data than the file's where `note` says that the log does not hold the file's list of
  extents.
- \* A Mac program without an extension, and a registry hive such as `SYSTEM`, are reported as files whose extension does not fit, and a binary file that begins `FF FE` or `FE FF` is called text.
- Characters that show as nothing or as a blank, but count as printable (U+3164 for one), are not escaped in names: two names can look the same.
- On Windows cdexp's own configuration and cache folders are not handled at paths of 260 characters and more.
- Its own documents have statements that are not right: that the GUI never shows a file's contents, which it does with View, and that `case verify` finds each removed line,
  which it does not at the end of a record. The current documents are corrected.

The automatic security review of each commit is a program's, not an independent review. What it found in these commits was fixed before this build.

Commit `23f72dce97beb67fba2bfdd0a56f72450eb51b3b`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 10,154 passed, 0 failed, 0 errors, 0 ResourceWarnings; the two test files that need `unrar` were run apart, and passed (32) | 15 reports, all met or partly met | 978 of 978 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 60 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run` | 10,189 passed, 150 skipped, 0 failed | 15 reports, all met or partly met | 978 of 978 | four Pythons: 190 passed each; both installs | 155 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 10,204 passed, 135 skipped, 0 failed | 15 reports, all met or partly met | 978 of 978 | four Pythons: 192 each; both installs | 59 min |
| Linux x64, Azure VM (Ubuntu 24.04) | 2 | `tools/ci.py run --jobs 3` | 10,202 passed, 137 skipped, 0 failed | 15 reports, all met or partly met | 978 of 978 | four Pythons: 192 each; both installs | 93 min |
| Windows ARM64 (Surface laptop) | 2 | `tools/ci.py run` | 10,193 passed, 138 skipped, 0 failed | 15 reports, all met or partly met | 978 of 978 | four Pythons: 191 each, 1 skipped; both installs | 150 min |

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. WIM and `.esd` reading was not tried on a full-size
`install.wim` or `install.esd`. The installer of the Windows x64 package was not yet run to its end.

The MCP server's build for it is `45304d0e` (`mcp-stable-20261230c`), whose suite passed against it on macOS (12,677 passed, 89 skipped, 0 failed),
Windows x64 (12,640 passed, 126 skipped, 0 failed), and Windows ARM64, Linux ARM64 and Linux x64 (12,669 passed, 97 skipped, 0 failed on each).

### stable-20261230b: efc75048 (named 2026-12-30, tag object `643780ee`)

The forty-seventh named build, named on my own judgment under the owner's standing word of 2026-12-19. 16 commits after `stable-20261230`, records of
builds and tests among them. CHANGELOG.md has every change; what matters most:

- **Fixed, can affect results:** on XFS what an entry is comes from its inode, not from the folder that names it. On a volume that was cut off some folders
  were listed as files, without what is in them, and links without a target (tests/test_xfs_types.py; 37 entries on 10 of 75 volumes of random work,
  all right now). Look again at XFS volumes that were not unmounted.
- **Fixed, can affect results:** `xfs-deleted` gives no hash and no file type of free blocks that a file deleted later names too, nor of blocks that
  it had no room to compare: `blocks_state` begins `not known to be the file's blocks` (tests/test_linux_kernel.py). Results of `xfs-deleted` from
  earlier builds should be made again.
- **Fixed, can affect results:** `reiserfs-deleted` gives no hash where there were too many blocks to compare a file with the others.
- **Fixed, can affect results:** in `LABEL@replayed` of an XFS volume, block map updates that the log had begun are finished, as Linux does. Files whose
  blocks were being shared or moved had their earlier contents there, and the note said that updates were left out (tests/test_xfs_unfinished_maps.py).
- **New:** the page of an open disk in the GUI warns where its source changed since it was opened (tests/test_frontend_source.py).

**Known in it.** Those marked * are fixed after it, on the development branch.

- XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- In a view of an XFS volume, a block map update that the log had begun and that needs a new block of the file's list of extents is not finished, nor is an
  attribute update. The view says how many, and names the inodes.
- On FAT and exFAT a deleted file's name that was lost with the last sector of its folder is not told of. On a volume of more than 16,777,216 clusters nothing
  says whether names are missing at the end of a folder but that this was not compared.
- In a view of an ext4 volume with fast commits, folders whose names are inside their inode, and files without extents, are not brought up to date by them.
  There is then no view, and the reason is given.
- **Can affect results:** contents that `ext-deleted` recovers can be another file's where nothing on the volume shows it: the row then has a hash and
  only the standing words.
- **Can affect results:** a hash that `xfs-deleted` gives can be of other data than the file's where `note` says that the log does not hold the file's list of
  extents.
- A Mac program without an extension, and a registry hive such as `SYSTEM`, are reported as files whose extension does not fit, and a binary file that begins `FF FE` or `FE FF` is called text.
- Characters that show as nothing or as a blank, but count as printable (U+3164 for one), are not escaped in names: two names can look the same.
- On Windows cdexp's own configuration and cache folders are not handled at paths of 260 characters and more.

The automatic security review of each commit is a program's, not an independent review. What it found in these commits was fixed before this build.

Commit `efc750488b646e61a5e1d3bf88f80ac1d992476d`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 10,147 passed, 0 failed, 0 errors, 0 ResourceWarnings; the two test files that need `unrar` were run apart, and passed (32) | 15 reports, all met or partly met | 978 of 978 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 60 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run` | 10,182 passed, 150 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 978 of 978 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed each; locked and unpinned installs passed | 133 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 10,199 passed, 0 failed, 0 ResourceWarnings | 15 reports, all met or partly met | 978 of 978 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 192 each; both installs | 59 min |
| Windows ARM64 (Surface laptop) | 2 | not run yet |  |  |  |  |  |

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. WIM and `.esd` reading was not tried on a full-size
`install.wim` or `install.esd`.

The MCP server's build for it is `16c1b39b` (`mcp-stable-20261230b`), whose suite passed against it on macOS (12,587 passed, 88 skipped, 0 failed),
Windows x64 (12,550 passed, 125 skipped, 0 failed), Windows ARM64 (12,579 passed, 96 skipped, 0 failed) and Linux ARM64 (12,579 passed, 96 skipped, 0 failed). Known in it, and fixed after it: where the
start of a volume cannot be read just after a search, a read or the start of a recovery job, the call gives an error in place of its result.

### stable-20261230: f9bb54f9 (named 2026-12-29, tag object `6caf6461`)

The forty-sixth named build, named on my own judgment under the owner's standing word of 2026-12-19. 12 commits after `stable-20261229c`, records of
builds and tests among them. CHANGELOG.md has every change; what matters most:

- **Fixed, can affect results:** `ext-deleted` gave some deleted files as recoverable, with a hash, though another file had had their blocks since.
  It compares the block bitmaps in the journal now, says `overwritten`, and gives no hash (tests/test_ext_given_again.py).
- **Fixed, can affect results:** `ext-deleted` gives no hash of blocks that two deleted files name where nothing tells which one had them last:
  `recovery` begins `not known to be the file's blocks` (tests/test_ext_journal.py). Results of `ext-deleted` from earlier builds should be made again.
- **New:** the GUI's API says of an open disk whether its source was seen to change, for clients that list or read without a job (feature
  `disk-source-changed`, tests/test_changed_image.py).

**Known in it.** Those marked * are fixed after it, on the development branch.

- XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- What the log of an XFS volume had begun and not finished is not in its view, and the view says how much that is.
- On FAT and exFAT a deleted file's name that was lost with the last sector of its folder is not told of. On a volume of more than 16,777,216 clusters nothing
  says whether names are missing at the end of a folder but that this was not compared.
- In a view of an ext4 volume with fast commits, folders whose names are inside their inode, and files without extents, are not brought up to date by them.
  There is then no view, and the reason is given.
- **Can affect results:** contents that `ext-deleted` recovers can be another file's where nothing on the volume shows it: the row then has a hash and
  only the standing words.
- **Can affect results:** \* `xfs-deleted` gives a hash and a file type of free blocks that a file deleted later names too, and they can be of that
  file. Look for rows whose `extents` overlap, and do not rely on the hash there. Where `note` says that the log does not hold the file's list
  of extents, a hash can be of other data also with no such overlap. Earlier builds have it.
- \* `reiserfs-deleted` gives a hash where there were too many blocks to compare a file with the others; a note of the result says that it was so.
- \* The GUI's own pages do not show that a local image changed since it was opened, but for a job's result. The API says it (`source_changed`).

The automatic security review of each commit is a program's, not an independent review. What it found in these commits was fixed before this build.

Commit `f9bb54f94f7375bc268e088ead40f5ccc28bebbe`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 10,112 passed, 0 failed, 0 errors, 0 ResourceWarnings; the two test files that need `unrar` were run apart, and passed (32) | 15 reports, all met or partly met | 968 of 968 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 67 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run` | 10,148 passed, 149 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 968 of 968 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed each; locked and unpinned installs passed | 148 min |
| Linux ARM64 (the ZGX, Python 3.14.6) | 2 | `tools/ci.py run` | 10,165 passed, 132 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 968 of 968 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 192 passed each; both installs passed | 60 min |
| Windows ARM64 (Surface laptop) | 2 | `tools/ci.py run` | 10,152 passed, 137 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 968 of 968 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 191 passed each; both installs passed | 166 min |

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. WIM and `.esd` reading was not tried on a full-size
`install.wim` or `install.esd`.

The MCP server's build for it is `f851672a` (`mcp-stable-20261230`), whose suite passed against it on macOS (12,573 passed, 88 skipped, 0 failed),
Windows x64 (12,536 passed, 125 skipped, 0 failed), Windows ARM64 (12,565 passed, 96 skipped, 0 failed) and Linux ARM64 (12,565 passed,
96 skipped, 0 failed).

### stable-20261229c: ea84e00d (named 2026-12-29, tag object `27a6fac0`)

The forty-fifth named build, named on my own judgment under the owner's standing word of 2026-12-19. 13 commits after `stable-20261229b`, records of
builds and tests among them. It is named the same day for its first repair. CHANGELOG.md has every change; what matters most:

- **Fixed, can affect results:** in the GUI and its API, and so in the MCP server, a job on a local image file whose size or time changed while it was
  open could search an empty index: no rows, "no file has the name, folder and state asked for", and no word of the change. It uses the index in use
  (tests/test_source_reads.py). Every stable build since 2026-10-12 has the code of this fault. Jobs without rows on such an image should be made again.
- **New:** every output's provenance, each job and an open case's record say how the reads of the source went (`source_reads`), and a warning is given
  where a local image changed while it was read (tests/test_source_reads.py; features `source-reads`, `result-source-changed`).
- **Fixed, can affect results:** on ext2, ext3 and ext4 what an entry is comes from its inode, as in Linux, and not from the folder that names it
  (tests/test_ext_types.py). These volumes are indexed again.
- **New:** `LABEL@replayed` of XFS version 4 volumes, and of ext4 volumes with fast commits (tests/test_replayed_xfs.py, tests/test_extfast.py).
- **Fixed:** no view is made of an XFS volume whose log Linux refuses, because its copy of an inode does not go together (tests/test_replayed_xfs.py).

**Known in it.** Those marked * are fixed after it, on the development branch.

- XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- What the log of an XFS volume had begun and not finished is not in its view, and the view says how much that is.
- **Can affect results:** \* contents that `ext-deleted` recovers can be another file's, with a hash and only the standing words. The journal's block
  bitmaps show some of these, and this build does not compare them. Others nothing on the volume shows.
- **Can affect results:** \* `ext-deleted` gives a hash, and says `recoverable`, for free blocks that two deleted files name where nothing tells which one had
  them last. `recovery` has the words "named by another deleted inode too": do not rely on the hash there. Found after this build was named; earlier builds have it.
- **Can affect results:** \* `xfs-deleted` gives a hash and a file type of free blocks that a file deleted later names too, and they can be of that
  file. Look for rows whose `extents` overlap, and do not rely on the hash there. Where `note` says that the log does not hold the file's list
  of extents, a hash can be of other data also with no such overlap. Found after this build was named; earlier builds have it.
- On FAT and exFAT a deleted file's name that was lost with the last sector of its folder is not told of. On a volume of more than 16,777,216 clusters nothing
  says whether names are missing at the end of a folder but that this was not compared.
- In a view of an ext4 volume with fast commits, folders whose names are inside their inode, and files without extents, are not brought up to date by them.
  There is then no view, and the reason is given.
- \* A listing, or a file read in the GUI, does not say that a local image changed since it was opened. A job, its results and the command line do.

The automatic security review of each commit is a program's, not an independent review. What it found in these commits was fixed before this build.

Commit `ea84e00d5080a9812a9285ab8e84f5f35dcbf606`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 10,101 passed, 0 failed, 0 errors, 0 ResourceWarnings; the two test files that need `unrar` were run apart, and passed (32) | 15 reports, all met or partly met | 968 of 968 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 67 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run` | 10,137 passed, 149 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 968 of 968 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed each; locked and unpinned installs passed | 149 min |
| Linux ARM64 (the ZGX) | 2 | not run |  |  |  |  |  |
| Windows ARM64 (Surface laptop) | 2 | `tools/ci.py run` | 10,141 passed, 137 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 968 of 968 | 3.11, 3.12, 3.13, 3.14: 191 passed each; both installs passed | 144 min |

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. WIM and `.esd` reading was not tried on a full-size
`install.wim` or `install.esd`.

The MCP server's build for it is `07539cd2` (`mcp-stable-20261229c`), whose suite passed against it on macOS (12,537 passed, 88 skipped, 0 failed),
Windows x64 (12,500 passed, 125 skipped, 0 failed) and Windows ARM64 (12,529 passed, 96 skipped, 0 failed).

### stable-20261229b: a4fe3732 (named 2026-12-29, tag object `bdf448d4`)

The forty-fourth named build, named on my own judgment under the owner's standing word of 2026-12-19. 28 commits after `stable-20261229`, records of
builds and tests among them. It is a second one of the same day for its repairs: the build before it gives wrong or missing contents on damaged JFFS2,
F2FS, FAT, exFAT, XFS and ext volumes. CHANGELOG.md has every change; what matters most:

- **Fixed, can affect results:** on JFFS2 a file with a lost or damaged node says so, with the bytes, in its note, the manifest and a download; one with no
  node left is refused (tests/test_jffs2_lost_nodes.py, tests/test_flashfs.py).
- **Fixed, can affect results:** on F2FS a lost inode, feature bits lost from the first superblock, and names lost with a sector of their folder are said
  (tests/test_damaged_folders.py, tests/test_superblock_copies.py).
- **Fixed, can affect results:** on FAT a long name whose 8.3 entry was lost is no empty file of 1980. On FAT and exFAT the index says where the end of a
  folder can be lost (tests/test_fat_damage.py).
- **Fixed, can affect results:** on XFS one lost sector at the start of an allocation group no longer keeps that group's files from being read. An XFS, ext2,
  ext3 or ext4 volume whose superblock is lost opens by a copy, and lost ext group descriptors are read from theirs, all with a note.
- **Fixed, can affect results:** `diff` gives no file as `modified` for its place in the list alone, on Btrfs, UDF, ISO 9660, SquashFS, cramfs, EROFS and in
  archives.
- **New:** `LABEL@replayed` of a Btrfs volume: its log tree replayed in memory, compared with Linux 6.8 on 200 random volumes.

JFFS2, F2FS, FAT and exFAT volumes are indexed again. Results of earlier builds from damaged volumes of these kinds should be made again.

**Known in it.** Those marked * are fixed after it, on the development branch.

- XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- \* For XFS version 4 there is no view with the log replayed. For ext4 with fast commits the view is without them, and says so; where nothing else is
  pending there is none.
- \* On XFS version 5, a view with the log replayed is made of a volume that Linux refuses to mount, where the log's copy of an inode does not go together.
- What the log of an XFS volume had begun and not finished is not in its view, and the view says how much that is.
- **Can affect results:** \* on ext2, ext3 and ext4 what an entry is comes from the folder that names it. Where its inode is of another kind (a volume not
  unmounted, an inode used again), a symbolic link is listed without its target, or a folder without its files. Earlier builds have the fault too.
- **Can affect results:** contents that `ext-deleted` recovers can be another file's. The rows have only the standing words that free blocks may have been
  overwritten, as the journal does not show it.
- On FAT and exFAT a deleted file's name that was lost with the last sector of its folder is not told of. On a volume of more than 16,777,216 clusters nothing
  says whether names are missing at the end of a folder but that this was not compared.
- \* Nothing says that a local image file changed while it was read, as the disk of a running virtual machine does.
- **Can affect results:** \* in the GUI and its API, a job on a local image file that changed (its size or time) after it was opened can search an empty
  index: no rows, and "no file has the name, folder and state asked for". The command line is not affected. Found after this build was named. The
  stable builds before it have the same code.

The automatic security review of each commit is a program's, not an independent review. What it found in these commits was fixed before this build.

Commit `a4fe3732319ca49c0d3c46b1301d02fb25a88949`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 9,953 passed, 0 failed, 0 errors, 0 ResourceWarnings; the two test files that need `unrar` were run apart, and passed (32) | 15 reports, all met or partly met | 968 of 968 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 69 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run` | 9,989 passed, 0 failed, 0 errors, 0 ResourceWarnings, 149 skipped, the same as at `900dd255` | 15 reports, all met or partly met | 968 of 968 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed, 0 failed each; locked and unpinned installs passed | 147 min |
| Linux ARM64 (the ZGX) | 2 | not run |  |  |  |  |  |
| Windows ARM64 (Surface laptop) | 2 | `tools/ci.py run` | 9,993 passed, 137 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 968 of 968 | 3.11, 3.12, 3.13, 3.14: 191 passed each; both installs passed | 143 min |

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. WIM and `.esd` reading was not tried on a full-size
`install.wim` or `install.esd`.

The MCP server's build for it is `d05eafe2` (`mcp-stable-20261229b`), whose suite passed against it on macOS (12,508 passed, 88 skipped, 0 failed),
Windows x64 (12,471 passed, 125 skipped, 0 failed) and Windows ARM64 (12,500 passed, 96 skipped, 0 failed).

### stable-20261229: 900dd255 (named 2026-12-29, tag object `aaa937f6`)

The forty-third named build, named on my own judgment under the owner's standing word of 2026-12-19. 13 commits after `stable-20261228d`, records of
builds and tests among them. It is named out of the daily rhythm for its first change. CHANGELOG.md has every change; what matters most:

- **Fixed, can affect results:** on HFS+, where one part of the volume's attributes file is damaged, every file with an extended attribute was listed,
  copied and hashed as an empty one. Their sizes and contents come from the catalog now, with a note. A compressed file needs the lost attribute: it is
  refused (tests/test_hfs_lost_attributes.py). HFS+ and APFS volumes are indexed again. Results of earlier builds that show empty files on HFS+, where
  the index's problems name unreadable extended attributes, should be made again.
- **Fixed, can affect results:** on ext2, ext3 and ext4 a file whose inode reads as zeros was listed as something of no type, and `cat`, the GUI's
  download and the MCP server gave it as empty. It is listed by its name and type with a note, has no owner, and its contents are refused
  (tests/test_damaged_folders.py, tests/test_lost_beside_whole.py, which was added after this build and passes on it).
- **Fixed, can affect results:** `check-times` calls no time forged where the change journal that could explain it was not read whole, and its `logfile`
  check none where that journal is not there or does not reach back far enough. `burns` says when its journal was not read whole
  (tests/test_journals_listed_never_read.py).
- **Fixed:** `cp` and the GUI's export name a path asked for that has no contents to copy, such as a symlink or a device, and count those below a folder
  (tests/test_left_out.py; feature `export-left-out`).

**Known in it.** Those marked * are fixed after it, on the development branch.

- XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- For a Btrfs volume with a log tree there is no view with the log replayed: what it holds is counted and named, not listed.
- For XFS version 4, and for ext4 with fast commits, there is no view with the journal replayed.
- **Can affect results:** \* on JFFS2 a file with a lost or damaged node can be given with other bytes, its own older ones or zeros, and no word of it. The
  build before this one has the fault too.
- **Can affect results:** \* on F2FS a file or folder whose inode was overwritten with zeros is listed with 0 bytes and an unknown type, and no word of it.
  Where the first superblock lost the sector of its feature bits, compressed files are given as they are stored, and no word of it. Names
  lost with a sector of their folder are missing, and no word of it. Every stable build before this one has these faults.
- **Can affect results:** \* on FAT a long name whose 8.3 entry was overwritten with zeros is listed as a file of 0 bytes, changed on 1980-01-01, and no
  word of it. Earlier builds have the fault too.
- **Can affect results:** on FAT and exFAT, where a sector of zeros lies where a folder could also end, the names after it are missing from the listing,
  and only `check-volume` says that they can be.

The automatic security review of each commit is a program's, not an independent review. What it found in these commits was fixed before this build.

Commit `900dd2552846b1080c85458bfeda5ad48330272c`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 9,847 passed, 0 failed, 0 errors, 0 ResourceWarnings; the two test files that need `unrar` were run apart, and passed | 15 reports, all met or partly met | 968 of 968 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 65 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run` | 9,883 passed, 0 failed, 0 errors, 0 ResourceWarnings, 149 skipped, the same as at `adaf8bb3` | 15 reports, all met or partly met | 968 of 968 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed, 0 failed each; locked and unpinned installs passed | 149 min |
| Linux ARM64 (the ZGX) | 2 | not run |  |  |  |  |  |
| Windows ARM64 (Surface laptop) | 2 | `tools/ci.py run` | 9,887 passed, 137 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 968 of 968 | 3.11, 3.12, 3.13, 3.14: 191 passed each; both installs passed | 139 min |

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. WIM and `.esd` reading was not tried on a full-size
`install.wim` or `install.esd`.

The MCP server's build for it is `014d7729` (`mcp-stable-20261229`), whose suite passed against it on macOS (12,463 passed, 88 skipped, 0 failed),
Windows x64 (12,426 passed, 125 skipped, 0 failed) and Windows ARM64 (12,455 passed, 96 skipped, 0 failed).

### stable-20261228d: adaf8bb3 (named 2026-12-28, tag object `784b5b56`)

The forty-second named build, named on my own judgment under the owner's standing word of 2026-12-19. 24 commits after `stable-20261228c`, records of
builds and tests among them. CHANGELOG.md has every change; what matters most:

- **Fixed, can affect results:** an ext3, ext4 or XFS journal that lies partly on sectors the image's acquisition could not read was taken to end there.
  cdexp could then say that the files read as Linux would show them, though changes were waiting in the journal. It says now that this is not
  known (tests/test_journal_never_read.py). Index such an image again.
- **Fixed, can affect results:** `recycle-bin` gave a firm yes or no in `folder_was_empty` from a change journal or $LogFile that lies partly on such
  sectors. It says "cannot be told" now (tests/test_binfolders.py). The commands that list or judge a journal name the bytes that were lost.
- **Fixed, can affect results:** a Linux MD array whose members are LVM logical volumes is listed and read (tests/test_mdraid.py), and `mail` lists the text of a
  message deleted from an Outlook Express folder whose index record is overwritten too (tests/test_dbx.py).
- **Fixed:** a crafted Btrfs volume that names thousands of copies of one place no longer makes the read of a damaged sector take very long
  (tests/test_btrfscheck.py).
- **New:** an index says when the list of files itself was made from sectors that nobody read (tests/test_listing_never_read.py; feature `index-never-read`).
- **New:** `check-volume` on Btrfs, as Linux's `btrfs scrub` does it; on ReFS it says how many bytes have a checksum. A Btrfs file without checksums is said to
  have none.
- **New:** a Btrfs volume that was not unmounted cleanly is said to have a log tree that was not replayed, with the names that are missing from the list.
- **New:** `evtx` says beside a Security log what Windows was set to audit.

**Known in it.** Those marked * are fixed after it, on the development branch.

- XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- **Can affect results:** `check-times` can say that a time was changed outside NTFS where the change journal's record of an ordinary change is on sectors
  the image's acquisition could not read*. Its notes say that the journal was not read whole, but with `--history` and `--also` not of the other copies'*.
- **Can affect results:** the `logfile` check of `check-times` says that an MFT record was written outside NTFS where the volume has no change journal too, or
  one that does not reach back to the file's creation, though it can be a change through Windows' API that NTFS did not log*.
- **Can affect results:** `burns` can say that no staging file of a burn was found where part of the change journal is on such sectors*.
- **Can affect results:** on ext2, ext3 and ext4 a file whose inode reads as zeros, as after a bad sector, is listed as something of no type and 0 bytes
  with nothing said*. `cat` and the GUI's download give it as empty, and `cp` and the GUI's export leave it out with no word. (Corrected
  2026-12-28: this said that it is copied as an empty file. The Codex security review found that it is not.) JFFS2 has such cases too, where a node is lost.
- **Can affect results:** on HFS+, where one node of the volume's attributes file is damaged, every file with an extended attribute is listed, copied and
  hashed as an empty file*. The index's problems say that the attributes could not be read, but not that the size is wrong. Every named build before this one has the fault too.
- For a Btrfs volume with a log tree there is no view with the log replayed: what it holds is counted and named, not listed.
- For XFS version 4, and for ext4 with fast commits, there is no view with the journal replayed.

The automatic security review of each commit is a program's, not an independent review. What it found in these commits was fixed before this build.

Commit `adaf8bb3bfc30c6486d3a86ea3ab5c5762bd4199`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 9,806 passed, 0 failed, 0 errors, 0 ResourceWarnings; the two test files that need `unrar` were run apart, and passed | 15 reports, all met or partly met | 968 of 968 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 65 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run` | 9,842 passed, 0 failed, 0 errors, 0 ResourceWarnings, 149 skipped, the same as at `a60e0f94` | 15 reports, all met or partly met | 968 of 968 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed, 2 skipped each; locked and unpinned installs passed | 146 min |
| Linux ARM64 (the ZGX) | 2 | not run |  |  |  |  |  |
| Windows ARM64 (Surface laptop) | 2 | `tools/ci.py run` | 9,846 passed, 137 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 968 of 968 | 3.11, 3.12, 3.13, 3.14: 191 passed each; both installs passed | 139 min |

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. WIM and `.esd` reading was not tried on a full-size
`install.wim` or `install.esd`.

The MCP server's build for it is `2ece25fa` (`mcp-stable-20261228d`), whose suite passed against it on macOS (12,405 passed, 88 skipped, 0 failed) and
Windows x64 (12,368 passed, 125 skipped, 0 failed; on Windows ARM64, 12,397 passed, 96 skipped, 0 failed).

Deployed on Windows ARM64 (2026-12-29): `cdexp doctor` 21 ok, 2 missing, 0 warnings.

### stable-20261228c: a60e0f94 (named 2026-12-28, tag object `e1661737`)

The forty-first named build, named on my own judgment under the owner's standing word of 2026-12-19. 37 commits after `stable-20261228b`, records of
builds and tests among them. CHANGELOG.md has every change; what matters most:

- **Fixed, can affect results:** on HFS+, hard links made by Linux or by macOS before 10.5, and every other name of a folder (as Time Machine makes them),
  were listed as empty files. They are resolved now, and one whose file is not found says so (tests/test_hfslinks.py: identity, a target that is not
  there, a file that is truly empty).
- **Fixed, can affect results:** on a UDF volume written by Linux, the end of a file that grew inside its last block was given as zeros. No more than that
  block is read (tests/test_udftail.py). UDF times are exact.
- **Fixed, can affect results:** a split set inside another image (`X.001`, `X.zip` with `X.z01`, RAR volumes, cabinets, `X.swm`) is read as one; it was
  opened as its first part only.
- **Fixed:** of an ISO image's Rock Ridge entries all recorded times are given, and the POSIX mode and owner (tests/test_optical.py, tests/test_isowalk.py).
- **Fixed:** an entry whose POSIX mode has more than 16 bits no longer stops the list of its folder or its own `stat` (tests/test_optical.py).
- **Fixed:** on Windows, the description of a split image, and errors about a part of an E01 or AD1 set, gave the whole path on the examiner's computer.
- **New:** Windows images compressed with LZMS (`.esd`), split sets (`.swm`), and the owner, group and access list of each file in a Windows image.
- **New:** the GUI API's `find` gives every match, in pages of one build of the index (feature `find-pages`).
- **Changed:** `grep`, `yara`, `exif` and `doc-meta` read a solid `.esd` or 7z in the order its files lie in, and give their rows so, with a note.

**Known in it.** Those marked * are fixed after it, on the development branch.

- **Can affect results:** a Linux MD array whose members are LVM logical volumes is not listed, and `md:` says that the disk has no member*. The volumes
  are described as members of an array.
- **Can affect results:** `mail` passes over the text of a message deleted from an Outlook Express folder (`.dbx`) where its index record is overwritten
  too, or its first block is, with nothing said*.
- XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- A Btrfs file made with no checksums (`nodatacow`) is not checked, and nothing says so*.
- Found after this build was named, and changed since: **can affect results:** a Btrfs volume that was not unmounted cleanly can have a log tree with
  the files synced last. They are not listed, and nothing says so. A crafted Btrfs volume that names thousands of copies of one place can make
  the read of a damaged sector take very long.
- For XFS version 4, and for ext4 with fast commits, there is no view with the journal replayed.
- **Can affect results:** a journal that lies partly on sectors the image's acquisition could not read is taken to end there: an ext3, ext4 or XFS
  volume can then be said to read as Linux would show it though changes are waiting, and `recycle-bin` can say firmly whether a recycled folder
  was empty*.

The automatic security review of each commit is a program's, not an independent review. What it found in the HFS+, WIM and `.esd` readers was fixed before
this build.

Commit `a60e0f94c86e253fbb6579339f941a59cc617c1b`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 9,682 passed, 0 failed, 0 errors, 0 ResourceWarnings; the two test files that need `unrar` were run apart, and passed | 15 reports, all met or partly met | 962 of 962 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 67 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run` | 9,718 passed, 149 skipped, 0 failed, 0 errors, 0 ResourceWarnings; `tests/test_rar7_unpack.py`, which needs `unrar`, among them | 15 reports, all met or partly met | 962 of 962 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed each; locked and unpinned installs passed | 141 min |
| Linux ARM64 (the ZGX) | 2 | not run |  |  |  |  |  |
| Windows ARM64 (Surface laptop) | 2 | `tools/ci.py run` | 9,722 passed, 137 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 962 of 962 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 191 passed each; both installs passed | 151 min |

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. WIM and `.esd` reading was not tried on a full-size
`install.wim` or `install.esd`.

The MCP server's build for it is `7735bcac` (`mcp-stable-20261228c`, tag object `8609b761`), whose suite passed against it on macOS (12,260 passed, 88 skipped, 0 failed) and
Windows x64 (12,223 passed, 125 skipped, 0 failed).

Deployed on Windows ARM64 (2026-12-28): the MCP suite there passed (12,252 passed, 96 skipped, 0 failed), `cdexp doctor` 21 ok, 2 missing,
0 warnings, 3 not on this platform. The server reports a60e0f94, an index was rebuilt, and an export's SHA-256 was as expected.

### stable-20261228b: ec4fbf1e (named 2026-12-28, tag object `5df16e0b`)

The fortieth named build, named on my own judgment under the owner's standing word of 2026-12-19. 21 commits after `stable-20261228`, records of builds
among them. CHANGELOG.md has every change; what matters most:

- **Fixed, can affect results:** the last part of some NTFS-compressed files was given still compressed, with nothing said, in every build before this one.
  `find --with compressed-end` lists the files this was true of: hashes, exports and searches of them have to be made again.
- **Fixed, can affect results:** `find --with` is refused for what cdexp does not look for on that file system. It listed nothing, as if no file had it.
- **Fixed, can affect results:** `check-times` says in a note, not in its coverage only, that the `$LogFile` or the change journal was damaged or not read.
  `log_damage` gives the log's damage as numbers there, in `logfile` and in `recycle-bin`.
- **Fixed:** an HFS+ or NTFS volume opened by the copy of its header or boot sector is no longer said to miss terabytes (Codex's finding of 2026-12-28).
- **Fixed:** in the GUI's API, an extended attribute whose name is not UTF-8 can be downloaded.
- **New:** the extended attributes of files on Btrfs, F2FS and EROFS too, EROFS's long name prefixes among them; `find --with ea`, `user-ea` and `acl`,
  and `persistence`'s programs with file capabilities, on ext, XFS, Btrfs, F2FS and EROFS.
- **New:** `accounts` lists the sudo rules that name no listed account; `journal --lifecycles` marks a file written over and deleted by its next record;
  `fat-orphans` gives this volume's own data start beside the earlier ones.

**Known in it.** Those marked * are fixed after it, on the development branch.

- **Can affect results:** a Linux MD array whose members are LVM logical volumes is not listed, and `md:` says that the disk has no member*. The volumes
  are described as members of an array.
- **Can affect results:** `mail` passes over the text of a message deleted from an Outlook Express folder (`.dbx`) where its index record is overwritten
  too, or its first block is, with nothing said*.
- The GUI API's `find` gives the first 5,000 matches at most*. On Windows, a split image's description and errors about a part of an E01 or AD1 set give
  the whole path on the examiner's computer*.
- **Can affect results:** on HFS+, a hard link made by Linux or by macOS before 10.5, and every other name of a folder (as Time Machine makes them), is
  listed as an empty file, with nothing said. The contents are listed in the volume's private folders*.
- **Can affect results:** on a UDF volume written by Linux, the end of a file that grew inside its last block is given as zeros, with nothing said*.
- UDF times with microseconds are up to 128 ns off*. Of an ISO image's Rock Ridge times only the modification time is given*.
- A crafted entry on Btrfs or ZFS, or in some archives, whose POSIX mode has more than 16 bits stops `stat` of it and the GUI's list of its folder*.
- WIM: those compressed with LZMS (.esd) are refused by name*, the other parts of a split set are not read*, and owners and access lists are not shown*.
- **Can affect results:** a split set inside another image (`X.001`, `X.zip` with `X.z01`, RAR volumes, cabinets, `X.swm`) is opened as its first part
  only, and of a raw `X.001` nothing says so*.
- XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- A Btrfs file made with no checksums (`nodatacow`) is not checked, and nothing says so.
- For XFS version 4, and for ext4 with fast commits, there is no view with the journal replayed.

The automatic security review of each commit is a program's, not an independent review. It gave no verdict on one of them (2655baaf), for lack of a
network: its author read that change again, and so did the MCP server's session. What it found in two others was fixed before this build.

Commit `ec4fbf1ec3214e8d8a7fcbfa905894d79ad76a08`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 9,564 passed, 0 failed, 0 errors, 0 ResourceWarnings; the two test files that need `unrar` were run apart, and passed | 15 reports, all met or partly met | 962 of 962 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 59 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run` | 9,600 passed, 149 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 962 of 962 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed each; locked and unpinned installs passed | 139 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 9,618 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 962 of 962 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 192 passed each; locked and unpinned installs passed | 60 min |
| Windows ARM64 (Surface laptop) | 2 | `tools/ci.py run` | 9,604 passed, 137 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 962 of 962 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 191 passed each; both installs passed | 135 min |

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. WIM reading was not tried on a full-size `install.wim`.

The MCP server's build for it is `cc05f0f8` (`mcp-stable-20261228b`, tag object `af8894c1`), whose suite passed against it on macOS (12,191 passed, 88 skipped, 0 failed),
Windows x64 (12,156 passed, 123 skipped, 0 failed), Linux ARM64 (12,184 passed, 95 skipped, 0 failed) and Windows ARM64 (12,185 passed, 94 skipped, 0 failed).

### stable-20261228: 1433f7ab (named 2026-12-27 in the evening, 2026-12-28 in UTC; tag object `bab57496`)

The thirty-ninth named build, named on my own judgment under the owner's standing word of 2026-12-19. 46 commits after `stable-20261227b`, records of
builds among them. CHANGELOG.md has every change; what matters most:

- **Fixed, can affect results:** a damaged `$LogFile` no longer loses the whole log for `logfile` and `check-times`. What could not be read, or was wiped,
  is said, and a verdict that depends on it is held back only where the damage can reach it.
- **Fixed, can affect results:** an image that lacks its end is said to be cut short: a split image, a DMG, and a file system with no partition table.
- **Fixed, can affect results:** a VMDK whose grain table is damaged is read from its second copy. Before, the damaged part read as zeros, unsaid.
- **Fixed, can affect results:** on FAT and exFAT, `check-volume` no longer calls the files after a sector of zeros in a folder lost.
- **Fixed, can affect results:** the index of a disk made of several files, one of them at a URL, is no longer reused after a later file changed. Such disks
  are indexed again.
- **Fixed:** an index that is finished while the earlier one is being read is kept, and takes its place later.
- **Fixed, security:** no part of a URL of a disk opened for the session, when the disk is made of several, is in an error or a job's message.
- **New:** Windows images (WIM) are read; qcow2 images at an internal snapshot, with extended L2 entries, or with their data in another file; `check-image`
  checks a DMG against its own CRC-32s; `check-volume` checks XFS quota records.
- **New:** the extended attributes of files on ext and XFS in `stat`, Properties, `cat --ea` and the API; `persistence` lists programs with file capabilities.

**Known in it.** Those marked * are fixed after it, on the development branch.

- **Can affect results:** on HFS+, a hard link made by Linux or by macOS before 10.5, and every other name of a folder (as Time Machine makes them), is
  listed as an empty file, with nothing said. The contents are listed in the volume's private folders*.
- **Can affect results:** on a UDF volume written by Linux, the end of a file that grew inside its last block is given as zeros, with nothing said*.
- UDF times with microseconds are up to 128 ns off*. Of an ISO image's Rock Ridge times only the modification time is given*.
- A crafted entry on Btrfs or ZFS, or in some archives, whose POSIX mode has more than 16 bits stops `stat` of it and the GUI's list of its folder*.
- **Can affect results:** the last part of some NTFS-compressed files is given still compressed, with nothing said, so their contents and hashes are wrong: files
  whose last 64 KiB part takes as many bytes on the disk as the file has left in it (one of exactly 4,096 bytes is the usual one). Every earlier build has
  this too ([finding](findings/dissect-ntfs-compressed-end.md))*.
- **Can affect results:** `find --with` lists nothing, and does not say that cdexp does not look there, for a filter of another file system: `--with ea`
  on ext and XFS, whose files can have extended attributes (`stat` lists one file's)*.
- In the GUI's API, an extended attribute of an ext or XFS file whose name is not UTF-8 cannot be downloaded; `cat --ea` on macOS and Linux gives it*.
- An HFS+ or NTFS volume that was opened by the copy of its header or boot sector can be said to miss terabytes (`missing_bytes`): the size is the
  damaged one's. Its files are read by the copy, and are right (Codex's finding of 2026-12-28)*.
- WIM: those compressed with LZMS (.esd) are refused by name, the other parts of a split set are not read, and owners and access lists are not shown.
- The extended attributes of Btrfs, F2FS and EROFS files are not shown*, and XFS quota records in a metadata folder are not looked for.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- A Btrfs file made with no checksums (`nodatacow`) is not checked, and nothing says so.
- For XFS version 4, and for ext4 with fast commits, there is no view with the journal replayed.

Commit `1433f7abb2fd7e9d557b5fefbb75ed95763cad6e`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 9,493 passed, 0 failed, 0 errors, 0 ResourceWarnings; the two tests that need `unrar` were run apart, and passed | 15 reports, all met or partly met | 960 of 960 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 59 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run` | 9,529 passed, 149 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 960 of 960 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed each; locked and unpinned installs passed | 139 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 9,547 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 960 of 960 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 192 passed each; locked and unpinned installs passed | 62 min |
| Windows ARM64 (Surface laptop) | 2 | `tools/ci.py run` | 9,533 passed, 137 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 960 of 960 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 191 passed each; both installs passed | 134 min |

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. WIM reading was not tried on a full-size `install.wim`.
The readers of damaged logs and images were tried on images damaged on purpose, not on a real failing disk.

The MCP server's build for it is `2dd594d7` (`mcp-stable-20261228`, tag object `75f6e3c5`), whose suite passed against it on macOS (12,114 passed, 88 skipped, 0 failed) and Windows
x64 (12,079 passed, 123 skipped, 0 failed), on Linux ARM64 (12,107 passed, 95 skipped) and on Windows ARM64 (12,108 passed, 94 skipped, 0 failed).

### stable-20261227b: d0c167d3 (named 2026-12-27, tag object `5fc2d160`)

The thirty-eighth named build, named on my own judgment under the owner's standing word of 2026-12-19. 26 commits after `stable-20261227`. CHANGELOG.md
has every change; what matters most:

- **Fixed:** one damaged number in a UFS volume's superblock kept every volume of the disk from being listed, whole ones too. A fault in one volume's reader
  is now said of that volume, and the others are listed.
- **Fixed, can affect results:** an HFS+, UFS or QNX6 superblock with its signature and impossible numbers gives way to its copy, and says so. A false UFS
  superblock at 64 KiB no longer hides the volume.
- **Fixed, can affect results:** on an F2FS volume, names in a folder's block that belongs to another folder are said to be so.
- **Fixed, can affect results:** on a damaged ReiserFS volume, files that no folder names any more are listed at the root as `(object D-N)`, and contents that
  the tree has lost are said. One unreadable sector no longer stops the volume from being opened.
- **Fixed, can affect results:** on a QNX volume, a file whose long name or inode number is damaged is listed, with a note.
- **Fixed (Windows):** a case folder on a share that gives no locks is said at once, not after 60 seconds.
- **New:** an index job gives why each folder it names was not read (feature `unreadable-why`).

UFS, F2FS, QNX and ReiserFS volumes are indexed again.

**Known in it.** Those marked * are fixed after it, on the development branch.

- **Can affect results:** a split image (`X.001`, `X.002`, ...) whose last parts are missing passes for a whole, shorter disk. Only the volume that goes on
  past them says that it runs past the end of the disk*.
- **Can affect results:** an image that was cut short is not said to be where it is one file system with no partition table, or a DMG (which then
  looks like an empty disk, or like the compressed data of its first part)*.
- A UFS volume's copy of the superblock is looked for in the first MiB only.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- A Btrfs file made with no checksums (`nodatacow`) is not checked, and nothing says so.
- For XFS version 4, and for ext4 with fast commits, there is no view with the journal replayed.

Commit `d0c167d34319d9de1215a4a34ef000c5535b3c49`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 9,165 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 942 of 942 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 57 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run`, 5 parts | 9,201 passed, 147 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 942 of 942 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed each; locked and unpinned installs passed | 138 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 9,219 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, as in 20261227 | 942 of 942 | 3.11, 3.12, 3.13, 3.14: 192 passed each; locked and unpinned installs passed | 59 min |
| Windows ARM64 (Surface laptop) | 2 | `tools/ci.py run` | 9,205 passed, 135 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, as in 20261227 | 942 of 942 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 191 passed each; both installs passed | 126 min |

Memory of the run on Linux ARM64: 14.2 GB at the most, 7.6 GB of it file cache, while a test that takes 4 GB ran beside others.

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build. The readers of damaged volumes were tried on test images
damaged on purpose, not on a real failing disk.

The MCP server's build for it is `91486079` (`mcp-stable-20261227b`, tag object `f11d580b`), whose suite passed against it on macOS (11,934 passed, 88 skipped, 0 failed) and Windows x64 (11,899 passed,
123 skipped, 0 failed). On Linux ARM64: 11,927 passed, 95 skipped, 0 failed. On Windows ARM64: 11,928
passed, 94 skipped, 0 failed.

### stable-20261227: 00a50b40 (named 2026-12-27, tag object `623780e9`)

The thirty-seventh named build, named on my own judgment under the owner's standing word of 2026-12-19. 24 commits after `stable-20261226d`. CHANGELOG.md
has every change; what matters most:

- **Fixed, can affect results:** on a damaged HFS+, UFS, QNX, F2FS or EROFS volume, names could be missing from a folder with no word. What could not be
  read is now said on the folder.
- **Fixed, can affect results:** on a JFFS2 volume, one node with a false size hid the nodes after it. They are read, and what only a node inside another
  one gives is told apart. A volume whose first node is damaged is recognised.
- **Fixed, can affect results:** `journal` said "this volume has no change journal" for a damaged one too. It says so now only where the folder was read and
  lists none (feature `journal-absence-known`). Where the folder `$Extend` is damaged, the journal is read by its own file record.
- **New:** an HFS+, UFS, QNX6 or F2FS volume whose superblock is damaged is opened by the second copy, and an APFS container by the superblock of a
  checkpoint. Each says so.
- **Fixed:** a UDF disc is no longer refused for one damaged sector that it keeps a second copy of.

**Known in it.** Those marked * are fixed after it, on the development branch.

- One damaged number in a UFS volume's superblock can keep every volume of the disk from being listed: the command ends with an error ("division by zero")*.
- A UFS volume's copy of the superblock is looked for in the first MiB only. An HFS+, UFS or QNX6 superblock whose signature is whole and whose numbers are
  not has no copy looked for*.
- **Can affect results:** a false UFS superblock at 64 KiB, which is looked at first, can hide a volume whose own superblock, at 8 KiB, is whole: it is then listed as empty*.
- **Can affect results:** on an F2FS volume, a damaged address can have a folder listed with another folder's names, with no word*.
- **Can affect results:** on a ReiserFS volume with a damaged tree, files that no folder names any more are not listed, and nothing counts them. A
  file whose contents the tree has lost has its right size and reads as zeros, with no word. One unreadable sector in the tree stops the volume from
  being opened*.
- **Can affect results:** on a QNX6 volume, a file whose long name is damaged, or whose entry names an inode past the table, is left out of its folder.
  The volume's notes say so, but do not name the file. On QNX4, a link to a place that holds no inode is left out with no word*.
- Windows: a case folder on a drive or share that gives no locks makes each command that writes to the record wait 60 seconds before its error*.
- The index of an NTFS volume with a damaged `$Extend` folder says that the change journal was not read, though `journal` reads it*.
- `journal` still says that there is none where somebody edited the folder `$Extend` so that it reads as whole, and the journal's own record too.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- A Btrfs file made with no checksums (`nodatacow`) is not checked, and nothing says so.
- For XFS version 4, and for ext4 with fast commits, there is no view with the journal replayed.

Commit `00a50b4059d857205369339386fc0703bce0c34d`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 9,063 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 942 of 942 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 57 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run`, 5 parts | 9,099 passed, 147 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 942 of 942 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed each; locked and unpinned installs passed | 139 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 9,117 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, as in 20261226d | 942 of 942 | 3.11, 3.12, 3.13, 3.14: 192 passed each; locked and unpinned installs passed | 59 min |
| Windows ARM64 | 2 | `tools/ci.py run` | 9,103 passed, 135 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, as before | 942 of 942 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 191 passed each; locked and unpinned installs passed | 129 min |

Memory of the run on Windows ARM64, one part at a time, sampled every 15 seconds: at most 6.2 GB committed, by the build of the documentation; at most
4.4 GB by the suite. A peak between two samples can be higher: keep 8 GB free there.

The MCP server's suite against it: 11,871 passed, 95 skipped, 0 failed on Linux ARM64,
and 11,872 passed, 94 skipped, 0 failed on Windows ARM64.

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build; the reader for Google Cloud is as in
`stable-20261226d`. The readers of damaged volumes were tried on test images damaged on purpose, not on a real failing disk.

The MCP server's build for it is `611af50a` (`mcp-stable-20261227`, tag object `f41a43cb`), whose suite passed against it on macOS (11,878 passed, 88 skipped, 0 failed) and
Windows x64 (11,843 passed, 123 skipped, 0 failed).

### stable-20261226d: 1a1f6942 (named 2026-12-26, tag object `ca35476b`)

The thirty-sixth named build, named on my own judgment under the owner's standing word of 2026-12-19. 22 commits after `stable-20261226c`. CHANGELOG.md
has every change; what matters most:

- **Security, can affect results:** one damaged or changed byte in an ISO 9660 image could have the disc refused, or some of its files left out with no
  word. cdexp now also reads the folders itself, passes over only what is damaged, and says what it found and what is lost.
- **Fixed, can affect results:** two files of one name in a folder of an ISO disc were listed as one, of both contents; and of two files that start at one
  place, the second got the size of the first.
- **Fixed, can affect results:** an ISO image made by macOS's `hdiutil` without UDF was listed by its short names, without accents. Volume `0` is now the
  Joliet tree there, and `0:rockridge` the other one; `0:joliet` no longer exists on such an image.
- **Fixed, can affect results:** a raw CD image whose first sectors are damaged is recognized.
- **New:** where a disk's start is damaged, a Windows dynamic disk and a ZFS pool are read by the copies at its end, and that is said.
- **New:** `udf-history` says when a file or folder got another name.
- **Changed:** `fat-orphans` looks at the first 256 MiB written outside the partitions where there are more than 2 GiB, and says how much it did not look at.

**Known in it.** Those marked * are fixed after it, on the development branch. The first five are older than this build: take every earlier
stable build as affected too (each was not tried).

- **Can affect results:** a false UFS superblock at 64 KiB, which is looked at first, has a volume whose own, at 8 KiB, is whole listed as empty*.
- One damaged number in a UFS volume's superblock can keep every volume of the disk from being listed: the command ends with an error ("division by zero")*.
- **Can affect results:** on an HFS+, UFS, QNX, F2FS or EROFS volume, names can be missing from a folder a part of which was overwritten, with no word*.
- **Can affect results:** on a JFFS2 volume, one node's header with a false size has the nodes after it passed by, and their files left out*. One whose
  first node is damaged is not recognised*.
- **Can affect results:** `journal` can say "this volume has no change journal" of an NTFS volume that has one, where its folder's records are damaged*.
- A UDF disc can be refused for one damaged sector, though it keeps a second copy of what is in it*.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- A Btrfs file made with no checksums (`nodatacow`) is not checked, and nothing says so.
- For XFS version 4, and for ext4 with fast commits, there is no view with the journal replayed.

Commit `1a1f6942ce183f5f84bf04855cbfe48d6729f011`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 8,972 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 942 of 942 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 62 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run`, 5 parts | 9,008 passed, 147 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 942 of 942 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed each; locked and unpinned installs passed | 134 min |
| Linux ARM64 (ZGX) | 2 | `tools/ci.py run --jobs 3` | 9,026 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 942 of 942 | 3.11, 3.12, 3.13, 3.14: 192 passed each; locked and unpinned installs passed | 58 min |
| Windows 11 ARM64 (RTX Spark laptop) | 2 | `tools/ci.py run` | 9,012 passed, 135 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, as before | 942 of 942 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 191 passed each; both installs passed | 168 min |

Not verified: no command was run against a live AWS, Azure or Google Cloud account for this build; the reader for Google Cloud is as in
`stable-20261226c`.

The MCP server's build for it is `ebbf119e` (`mcp-stable-20261226d`, tag object `63b26739`), whose suite passed against it on macOS (11,823 passed, 88 skipped, 0 failed),
Windows x64 (11,788 passed, 123 skipped, 0 failed), Linux ARM64 (11,816 passed, 95 skipped, 0 failed) and Windows ARM64 (11,817 passed, 94 skipped, 0 failed).

### stable-20261226c: ad1a27c1 (named 2026-12-26, tag object `38bebfc9`)

The thirty-fifth named build, named on my own judgment under the owner's standing word of 2026-12-19. 21 commits after `stable-20261226b`. CHANGELOG.md
has every change; what matters most:

- **Security:** `gcp open` attaches the evidence only once the reader VM has started from its own disk and published its certificate. Before, a reader could
  start the evidence's own system (see `stable-20261226b`, Known in it). Google does not restart the VM, and its key is in its memory only.
- **Security:** a running reader gets another disk only after it has shown again that it is the one made here. **Readers started by earlier versions are
  refused: `cdexp gcp close` them and `cdexp gcp open` again.** Run on Google Cloud at `5ee9e0a0`, the last change to the reader: 30 of 30 checks.
- **New:** `diff --hash-changed` compares the contents of only the files whose entries differ already, inside disk images too.
- **New:** `fat-orphans` tries the boot sectors of earlier FAT file systems on the directories that do not fit the volume.
- **New:** `clock-changes` says what each row rests on, names the logged change that explains one, and gives a verdict for each stretch on a wrong clock.
- **New:** `srum --clock-corrected` gives the corrected time beside each one written on a wrong clock.

**Known in it.** Those marked * are fixed after it, on the development branch.

- `fat-orphans` does not look for an earlier boot sector where more than 2 GiB are written outside the partitions, and says so*.
- Somebody who may restart VMs in the project can restart a reader in the seconds between its last check and the attaching of a disk. The disk is then
  attached, read-only, to a VM that is refused a moment later; `gcp open` says so.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- A Btrfs file made with no checksums (`nodatacow`) is not checked, and nothing says so.
- For XFS version 4, and for ext4 with fast commits, there is no view with the journal replayed.

Commit `ad1a27c1370cb056763f973c134119b80e2ae1fa`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2`, the second run | 8,921 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 942 of 942 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 57 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run`, 5 jobs | 8,957 passed, 147 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 942 of 942 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed each; locked and unpinned installs passed | 131 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 8,975 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, as in 20261226b | 942 of 942 | 3.11, 3.12, 3.13, 3.14: 192 passed each; locked and unpinned installs passed | 57 min |
| Windows ARM64 | 2 | `tools/ci.py run` | 8,961 passed, 135 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, as before | 942 of 942 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 191 passed each; locked and unpinned installs passed | not reported |

The first whole run on macOS had 1 failure in 8,921 tests, and the build was run whole again unchanged. The failure was the tests' own: their web server let 5
connections wait, macOS reset one on a busy machine, and a test that counts requests saw one more, as the block was asked for again. Each reset was seen
when it was run again with the errors recorded; with 128 connections (`37b35958`, tests only, after this build) 30 of 30 runs passed, ten at once.

Not verified: on Google Cloud, a reader under an organization policy, a Spot reader, a customer-managed key, and two computers in one project. No command was run
against a live AWS or Azure account for this build. The refusals to delete what somebody else made were tested with a stand-in only.

The MCP server's build for it is `fe9eb3c2` (`mcp-stable-20261226c`, tag object `3eca5b53`), whose suite passed against it on macOS (11,730 passed, 88 skipped,
0 failed), Windows x64 (11,695 passed, 123 skipped, 0 failed), Linux ARM64 (11,723 passed, 95 skipped, 0 failed) and Windows ARM64 (11,724 passed,
94 skipped, 0 failed).

### stable-20261226b: 3c6d4728 (named 2026-12-26, tag object `890120ab`)

The thirty-fourth named build, named on my own judgment under the owner's standing word of 2026-12-19. 28 commits after `stable-20261226`. CHANGELOG.md
has every change; what matters most:

- **Fixed, can affect results:** the manifest of a carve started in the GUI or through the MCP server names only the carved disk's own source. It could
  name another case's disk (see `stable-20261226`, Known in it).
- **New:** `diff --fetch-limit` (in the GUI too) stops a hashed comparison before it asks remote sources for more than a given amount. Each try is counted
  before it is sent, also those that Amazon's library makes by itself. The estimate says whether what is fetched is kept.
- **Security:** four limits on crafted or unlucky input are whole: the room asked for before an encrypted RAR member is unpacked, the runs of deleted
  files that an NTFS index looks at, the folder of an `mft-search` that stands still as it starts, and the note on a RAID member's partition table.
- **Fixed:** the wait for a Google Cloud reader's certificate ends within its 5 minutes.
- **Fixed, can affect results:** every analysis that finds its files by the index says why it gives no row: nothing found, files not read, or files left out.
  Damaged files and logs cut at a limit are named. `unified-log` counts the events that a time window leaves out for want of a time.

**Known in it.** Those marked * are fixed after it, on the development branch.

- The download limit counts the bytes of disk blocks asked for, not headers, lists of blocks or what a server sends beyond them.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- The indexes of images inside are not held by `expect_builds`.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- A Btrfs file made with no checksums (`nodatacow`) is not checked, and nothing says so.
- For XFS version 4, and for ext4 with fast commits, there is no view with the journal replayed.

Commit `3c6d47289fac94dabe1cda061723a7902a38c4b3`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 8,906 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 938 of 938 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 70 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run`, 5 jobs | 8,942 passed, 147 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 938 of 938 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed each; locked and unpinned installs passed | 129 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 8,960 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, as in 20261226 | 938 of 938 | 3.11, 3.12, 3.13, 3.14: 192 passed each; locked and unpinned installs passed | 56 min |
| Windows ARM64 | 2 | `tools/ci.py run` | 8,946 passed, 135 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, as in 20261226 | 938 of 938 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 191 passed, 1 skipped each; locked and unpinned installs passed | 2 h 37 min |

Two earlier candidates, `0df6a778` and `dd1f791b`, were not named: the whole run on macOS found a fault in each (the GUI kept one comparison's download
limit for the next; the carve's manifest).

Not verified: no cloud command was run against a live account for this build. The download limit was tested with Amazon's library against a server on the
same computer, and the Google Cloud changes with a stand-in only.

The MCP server's build for it is `0dbc2241` (`mcp-stable-20261226b`, tag object `9ccefd6a`), whose suite passed against it on macOS (11,612 passed, 88 skipped,
0 failed) and Windows x64 (11,577 passed, 123 skipped, 0 failed).

**Known in it (found 2026-12-26, after it was named; earlier builds have it too).** `gcp open` starts the reader VM with the evidence attached.
Where the evidence was made from the public image that the reader starts from (Google's Debian 12), its partitions have the same IDs, and Linux can
start the evidence's system in place of the reader's. In a local virtual machine it did, both times. On Google such a reader published no
certificate in 5 minutes, so `gcp open` stopped, read nothing, and deleted what it had made. The evidence is attached read-only and was not
changed. But a system made to do so could run on the reader, with that reader's token, in the project's network. **Until the next build, open no
snapshot in Google Cloud whose system you do not trust.** AWS and Azure are read without a VM and are not affected.

### stable-20261226: b6c07863 (named 2026-12-26, tag object `b1ea2573`)

The thirty-third named build, named on my own judgment under the owner's standing word of 2026-12-19: the first with the fixes for the security
review of 2026-12-25. 105 commits after `stable-20261225b`. CHANGELOG.md has every change; what matters most:

- **Before you update:** close open Google Cloud readers (`cdexp gcp close`). This build refuses readers that an earlier one started, and does not
  delete what it has no record of having made; it gives the `gcloud` command instead. `gcp open` needs one more permission,
  `compute.instances.getGuestAttributes`.
- **Security:** Google Cloud: only resources shown by Google's own number to be made here are read from or deleted. A reader speaks TLS, answers only the
  computer that made it, and gives a connection 20 seconds to prove itself. It makes its private key itself, and Google's API brings its certificate.
- **Security:** remote disks: an answer is read no further than what was asked for, a redirect leads no nearer than the server that gives it, and a claimed
  size costs nothing by itself.
- **Security:** a regular expression given to the GUI's API is checked, and matched in a process of its own with a time limit. A `diff` can be held to the
  index builds that were looked at, and then reads no file past its size there.
- **Security:** crafted FAT, exFAT, NTFS, XFS, E01 and RAR data cost bounded memory, reads and disk space. An encrypted RAR archive is no longer copied
  whole in the clear for an outside tool.
- **Security:** `case report` certifies only the manifest and copies that it hashed, through the held folder.
- **Fixed, can affect results:** `ext-deleted` on ext2 compares blocks named through lists of blocks too; XFS says of a file or folder that its
  inode or block fails its checksum; thirteen analyses say when a folder that could not be read may hold what they look for.
- **Fixed, can affect results:** a recovered file that is cut short says how many of its bytes there are. An event log's damaged chunk and a `-wal` with a
  damaged header are read.
- **Fixed:** with the cache on ext4 or NTFS, a remote disk could not be read past 16 TiB. On Windows, one page of zeros far into a remote disk, or an export
  that ends in zeros, took gigabytes of real disk space. `stable-20261225b` has both faults.
- An XFS volume's index is built again once.

**Known in it.** Those marked * are fixed after it, on the development branch.

- The manifest of a carve started in the GUI or through the MCP server names, in `notes`, every source with no strong version marker that the program has
  opened since it started, not only the carved disk's*. It gives a source's host and the last part of its path, never its query, so a manifest handed on can
  name another case's disk. To check one: look in `notes` for `source https://` with a host that is not the carved disk's. The files, hashes and offsets in
  it are right. So in every build since `stable-20261215b`.
- A program on a reader VM, or somebody who may delete and make VMs in the project, can still put another certificate in the reader's place.
- One hanging call to Google can make the wait for a reader's certificate last half an hour, not 5 minutes*.
- Three limits on crafted or unlucky input have gaps*: the room asked for before an encrypted RAR member is unpacked leaves out its headers; an NTFS
  volume's index looks at more runs of deleted files than its limit; and an `mft-search` that stands still for a minute as it starts can lose its folder.
- The indexes of images inside are not held by `expect_builds`. What a hashed `diff` fetches can be more than its files' sizes,
  and more than its estimate where the cache's disk is full, of which the estimate says nothing*.
  Nothing holds a run to an estimate*, so the MCP server's build asks before each hashed `diff` with a side that may be remote.
- After an error in reading a RAID member's superblock a second time, the note on its partition table can call the table the array's when it is not*.
- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- A Btrfs file made with no checksums (`nodatacow`) is not checked, and nothing says so.
- For XFS version 4, and for ext4 with fast commits, there is no view with the journal replayed.

Commit `b6c07863d58e93bec173047ff59d50f6d4511811`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 8,837 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 938 of 938 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 74 min |
| Windows 11 x64, Azure VM (25H2, a standard user) | 1 | `tools/ci.py run`, 5 jobs | 8,873 passed, 147 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 938 of 938 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed each; locked and unpinned installs passed | 130 min |
| Linux ARM64 (the ZGX, Python 3.14.6) | 2 | `tools/ci.py run --jobs 3` | 8,891 passed, 129 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 938 of 938 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 192 passed each; locked and unpinned installs passed | 58 min |
| Windows 11 ARM64 (the RTX laptop, Python 3.13.17) | 2 | `tools/ci.py run` | 8,877 passed, 135 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 938 of 938 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 191 passed, 1 skipped each; locked and unpinned installs passed | 143 min |

The reader's start script and its service ran in a Debian 12 virtual machine on the Mac (systemd 252), with a stand-in for Google's metadata server: it
served its own client only, before and after a restart. On Linux ARM64 the reader's server, one version earlier, ran by its own command line with the system's Python 3.12 and with 3.11: only the right certificate and token read
anything, also under 20 silent connections a second. On Windows x64 a page of zeros at 1 GiB took 0.06 MiB, and an export of 525 MB with 500 MiB of zeros
1.19 MiB, its SHA-256 the source's. Made-up disks of 32 and 64 TiB were read past 16 TiB on Linux and Windows.

Not verified: no cloud command was run against a live account for this build. All of the Google Cloud changes were tested with a stand-in only, never on a
real reader VM.

The MCP server's build for it is `ac7cbdbc` (`mcp-stable-20261226`, tag object `23f58fbe`), whose suite passed against it on macOS (11,553 passed,
88 skipped, 0 failed) and Windows x64 (11,518 passed, 123 skipped, 0 failed).

Deployed on macOS and Windows x64 (2026-12-26): both tags verified, `cdexp doctor` 23 ok, 2 missing, 0 warnings, and the server reports both
builds, clean. On Windows x64 an export check's SHA-256 was as expected. Deployed on Linux ARM64 too (2026-12-26): the MCP suite there passed
(11,546 passed, 95 skipped, 0 failed), `cdexp doctor` 25 ok, 0 missing, and an export check verified 2 of 2.
Deployed on Windows ARM64 (2026-12-26): the MCP suite there passed (11,547 passed, 94 skipped, 0 failed), `cdexp doctor` 21 ok, 2 missing,
0 warnings, and an export's SHA-256 was as expected. Not run there: the one-time XFS index rebuild on a real volume, and a real Google Cloud reader.

### stable-20261225b: e9a1adac (named 2026-12-25, tag object `493e6dcf`)

The thirty-second named build, named on my own judgment under the owner's standing word of 2026-12-19: what Btrfs' own checksums say of its
tree blocks and of the files' contents. 30 commits after `stable-20261225`. CHANGELOG.md has every change; what matters most:

- **Fixed, can affect results:** each sector of a Btrfs file is checked against the volume's checksums as it is read, and read from another
  copy where the first is wrong and that one is sound. Where none is, the bytes are given and the file's notes say so.
- **Fixed, can affect results:** Btrfs' tree blocks (folders, names, times, the places of files) are checked too, and read from their other copy
  where the first is damaged. Folders read through a block that is damaged in every copy are listed as unreadable in part.
- **Fixed, can affect results:** `ext-deleted` gives no hash of a deleted file whose blocks another deleted file had later, or that are in use
  now, but for a file deleted while open of whose blocks no live file has any.
- **Fixed, can affect results:** a file on sectors that a floppy image recorded with a data error says so.
- **Added:** `check-volume` on XFS version 5 checks the checksum of every block of the volume's own structures.
- **Added:** the GUI's viewer and the API's `download` and `view` say when a file was read past damage (`X-Cdexp-Damage-Passed`).
- **Fixed:** folders read in part are not counted with those that could not be read, and what they hold is not called missing.
- **Fixed:** on an ext volume that was cut off, a folder that a move left under two names is said so and not called a loop, and a link whose
  block was never written is said to have no target.
- A Btrfs volume's index is built again once.

**Known in it.** Those marked * are fixed after it, on the development branch.

- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them: 90 of 4,342 on made volumes.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- **Can affect results:** on ext2 as older Linux wrote it, `ext-deleted` compares a deleted file's blocks only with those that other deleted inodes
  name themselves, not with those they name through indirect blocks, and does not check that a file's own indirect blocks are still its own*.
- A Btrfs file made with no checksums (`nodatacow`) is not checked, and nothing says so. With xxhash64, reading is about 10 MB/s.
- Of a Btrfs file over 16 MiB, the header tells only of damage in what was read before the headers were sent. The entry, read again after the
  download, has the rest.
- The note on one damaged Btrfs sector says "1 of the sectors ... are damaged"*.
- A cancel can still wait while a disk is being opened, or while another read holds the same source.
- For XFS version 4, and for ext4 with fast commits, there is no view with the journal replayed.

Commit `e9a1adac836657f92f5dfb03399f0c8fff4324b6`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 8,414 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 936 of 936 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 68 min |
| Windows 11 x64, Azure VM (25H2, build 26200.10251, a standard user) | 1 | `tools/ci.py run`, 5 jobs | 8,459 passed, 136 skipped, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 936 of 936 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed each; locked and unpinned installs passed | 127 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 8,468 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 935 of 936 | 3.11 to 3.14: 192 passed each; locked and unpinned installs passed | 67 min |

The sweep's failed check on Linux (`mac-snapshots`: "snapshot 1 shows the files of its moment") looked at a folder still being listed, after a
fixed wait of 1.5 s. The step alone passed there five times of five, and the check fails in the same way on macOS with the listing made slow. It
waits for the listing since 1f691c1c.

On Linux ARM64 the Btrfs checks were also tried on volumes that `mkfs.btrfs` 6.6.3 made with two copies and each of its four kinds of checksum:
a changed first copy, a changed second copy and both changed were each read and said as they should be.

Not verified: the cloud commands were not run against live accounts for this build. The six cases of `mft-search` on a volume that `mkntfs`
formatted again were skipped on macOS and Windows, which have no `mkntfs`.

The MCP server's build for it is `e2b04265` (`mcp-stable-20261225b`, tag object `debfc204`), whose suite passed against it on macOS (10,721 passed,
75 skipped, 0 failed) and Windows x64 (10,699 passed, 97 skipped, 0 failed).

Deployed on macOS and Windows x64 (2026-12-25): both tags verified, `cdexp doctor` 23 ok, 2 missing, 0 warnings, and the server reports both
builds, clean. On Windows x64 an export check's SHA-256 was as expected.

Windows ARM64 (2026-12-25, Python 3.13.17): the whole `tools/ci.py run` of `e9a1adac` passed: 8,462 passed, 125 skipped, 0 failed; validation as
before; sweep 936 of 936; Pythons 3.11 to 3.14, 191 passed each; both installs. The MCP server's suite with it: 10,728 passed, 68 skipped,
0 failed. Then deployed there: both tags verified, `cdexp doctor` 21 ok, 2 missing, 0 warnings, 3 not on this platform, both builds clean, and
the export check as expected.

Linux ARM64 (2026-12-25): the MCP server's suite passed (10,713 passed, 83 skipped, 0 failed), and the pair was deployed there: `cdexp doctor`
25 ok, 0 missing, and both export checks verified. On new Btrfs volumes with two copies, the deployed server gave the right hash and said
that the second copy was read where the first was changed, and told of the damage where both were.

### stable-20261225: de977f96 (named 2026-12-25, tag object `17321780`)

The thirty-first named build, named on my own judgment under the owner's standing word of 2026-12-19: the file records of a lost or formatted
NTFS volume, and a deleted file's blocks that say they are another's. 45 commits after `stable-20261224d`. CHANGELOG.md has every change; what
matters most:

- **Added:** `mft-search` finds NTFS file records anywhere on a volume, for one whose `$MFT` is lost or that was formatted since, with names, sizes
  and paths where the records found give them. A path that may be of another file table says so. It is in the GUI too, also for a volume that does not open.
- **Fixed, can affect results:** `xfs-log` and `xfs-deleted` give no hash of blocks whose own headers say that they are another inode's now. The words
  for the others say that they may have been overwritten, and that the file may have been changed after the copy.
- **Fixed, can affect results:** a short query in the URL of a disk that is open in the GUI is not taken out of the server's answers any more. Before,
  numbers that had the same digits were cut.
- **Fixed, can affect results:** a file on sectors that a floppy image (ImageDisk, Teledisk, MSA) lacks says so, and gets no hash.
- **Changed:** `cat`, `cp` and the GUI name the damaged MFT record of a file that cannot be read for it.
- **Fixed:** a cancel is heard at once while a disk's source does not answer. The job says after the first failed try what is wrong.
- **Fixed:** the pages of remote files kept in memory have one limit for all files together, and an image that a file was looked at on is let go.
- **Added:** `diff --format csv` and `-o`.

**Known in it.** Those marked * are fixed after it, on the development branch.

- **Can affect results:** most deleted files' contents in `xfs-log` that are not the file's last ones have only the standing words, as nothing on the
  disk tells of them: 90 of 4,342 on made volumes.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, nor one read through APFS nodes kept in memory.
- **Can affect results:** sectors that a floppy image recorded with a data error are given as they are, with no word at the file*.
- **Can affect results:** where deleted ext inodes still have their block lists (ext2 as older Linux wrote it), `ext-deleted` gives a hash also
  for blocks that another deleted file had later, or that are in use now*.
- **Can affect results:** the API gives the bytes of a file of a damaged MFT record with no word beside them (the entry has it)*, and folders
  read in part are counted with those not read*.
- A cancel can still wait while a disk is being opened, or while another read holds the same source.
- On an ext volume that was cut off, a folder that a move left under two names is called a loop*, and a link whose block was never written
  gets NULs as its target*.
- For XFS version 4, and for ext4 with fast commits, there is no view with the journal replayed.

Commit `de977f96b2e5fdb56aac973c635d96cb4877a9df`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 8,302 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 926 of 926 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 55 min |
| Windows 11 x64, Azure VM (25H2, build 26200.10251, a standard user) | 1 | `tools/ci.py run`, 5 jobs | 8,347 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 926 of 926 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed each; locked and unpinned installs passed | 139 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 8,356 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 926 of 926 | 3.11 to 3.14: 192 passed each; locked and unpinned installs passed | 56 min |
| Windows 11 ARM64 (Python 3.13.17) | 2 | `tools/ci.py run` | 8,350 passed, 125 skipped, 0 failed | 15 reports, all met or partly met | 926 of 926 | 3.11 to 3.14: 191 passed each; locked and unpinned installs passed | 125 min |

Not verified: the cloud commands were not run against live accounts for this build. The six cases of `mft-search` on a volume that
`mkntfs` formatted again were skipped on macOS and Windows, which have no `mkntfs`; all six passed on Linux ARM64 (ntfs-3g 2022.10.3).

The MCP server's build for it is `9f15b3e4` (`mcp-stable-20261225`, tag object `39456727`), whose suite passed against it on macOS (10,591 passed, 75 skipped,
0 failed) and Windows x64 (10,569 passed, 97 skipped, 0 failed).

Deployed on macOS and Windows x64 (2026-12-25): both tags verified, `cdexp doctor` 23 ok, 2 missing, 0 warnings, and the server reports both builds, clean.
Deployed the same day with its pair on Linux ARM64 (the ZGX: `doctor` 25 ok; the MCP suite there 10,583 passed, 83 skipped, 0 failed): both
tags verified, and an export check's two files verified. And on Windows 11 ARM64 (`doctor` 21 ok, 2 missing, 0 warnings, 3 not on this
platform; the MCP suite there 10,598 passed, 68 skipped, 0 failed): both tags verified, and an export verified. All four machines have it.

### stable-20261224d: 46a4f212 (named 2026-12-24, tag object `911b47f4`)

The thirtieth named build, named on my own judgment under the owner's standing word of 2026-12-19: a file on sectors that nobody read says
so. 68 commits after `stable-20261224c`. CHANGELOG.md has every change; what matters most:

- **Added, can affect results:** a file on sectors that the image's acquisition could not read says so, with how many bytes and where, in
  exports, `stat`, `cat`, the GUI and downloads. `hashset` and bookmarks give it no hash. For E01, Ex01, AFF and AFF4 images, which record it.
- **Fixed, can affect results:** `clock-changes` lists the sessions in the order the logs wrote them. Before, where a clock was wrong, a
  session could have another's end.
- **Added, can affect results:** a deleted NTFS file says when another deleted file names its clusters, as its contents may be that one's.
- **Fixed, can hide evidence:** an index build whose source goes away keeps the earlier index, and names the folders it could not read.
- **Fixed, can affect results:** an index is not used again when any file of its disk has changed. Before, a changed file of some disks of
  many files (over 64 segments, AFF4 sets, CUE sheets, Parallels bundles) went unseen.
- **Fixed:** `check-volume` on FAT and exFAT goes on past a FAT, folder or bitmap that cannot be read, and says what is not known.
- **Fixed:** `stat`, `hashset`, a bookmark's hash and the GUI's details say that a file was read through the second FAT.

The index of an NTFS volume that has deleted files is built again at its first use.

**Known in it.** Those marked * are fixed after it, on the development branch.

- A remote disk image split into many parts keeps up to 256 MiB in memory for each part: 2.7 GB for a scan of one in 8 parts*.
- **Can affect results:** not every file on sectors nobody read says so: not one inside a solid 7z or cab archive, one whose own record or
  place is on such a sector, one read through APFS nodes kept in memory, nor one on a floppy's missing sectors (this last
  is fixed after it).
- An image that a file was looked at on can stay open until Python's garbage collection, where nothing closes it*.
- **Can affect results:** `xfs-log` can give contents, and a hash, that are not the file's last ones. On made volumes 114 of 4,355 were so: 98 were
  another file's, written while the blocks were free (the row says only that this may be), and 16 an earlier state of the file*.
- **Can affect results:** while a disk whose URL has a query of a few characters (`disk.tar?2`) is open in the GUI, that text is taken out of
  all the server's answers, numbers too, as if it were a secret*. SAS and presigned links are long, and are not touched. Earlier builds have it too.
- A cancelled job whose source does not answer can take minutes to end*.
- For XFS version 4, and for ext4 with fast commits, there is no view with the journal replayed.

Commit `46a4f212ffc26aa027122df72ce8e4ba86e1573f`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 8,189 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 914 of 914 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 70 min |
| Windows 11 x64, Azure VM (a standard user) | 1 | `tools/ci.py run` | 8,234 passed, 0 failed, 0 errors, 129 skipped, 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261224c`'s | 914 of 914 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed each; both installs passed | 122 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run` | 8,237 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 914 of 914 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 192 passed each; locked and unpinned installs passed | 55 min |
| Windows 11 ARM64 (Python 3.13.17) | 2 | `tools/ci.py run`, exit 1: see below | 8,237 passed, 0 failed, 118 skipped | 15 reports, all met or partly met, the same as `stable-20261224c`'s | 914 of 914 | 3.13, 3.14: 191 passed each; 3.11, 3.12: 191 passed each, in a repeat of this step; both installs passed | 110 min |

The run on Windows ARM64 ended as not passed: pypi.org could not be resolved when Python 3.11 and 3.12 were to be set up. That step was run again
at the same commit, and both passed.

Of the skips on both tier-1 platforms, 12 are new: a test of an index that is not used again after a file of its disk changed, on 12 kinds of disk whose
test image has no file system. That their version changes with each of their files is tested for all of them.

Not verified: the cloud commands were not run against live accounts for this build.

The MCP server's build for it is `e8ade9f9` (`mcp-stable-20261224d`, tag object `f0749224`), whose suite passed against it on macOS (10,476 passed, 75 skipped, 0 failed), Windows x64
(10,450 passed, 101 skipped, 0 failed), Linux ARM64 (10,468 passed, 83 skipped, 0 failed) and Windows ARM64 (10,479 passed, 72 skipped, 0 failed).

Deployed on macOS (2026-12-24): both tags verified, `cdexp doctor` exit 0 (23 ok, 2 missing), and the server reports both builds, clean.

Deployed the same day with its pair on Windows x64 (the ASUS laptop: `doctor` 23 ok, 2 missing): both tags verified, the server reports both
builds, clean, and an export check's file had the same hash as with `stable-20261224c`.

Deployed the same day with its pair on Linux ARM64 (the ZGX) and on Windows ARM64 (`doctor` 21 ok, 2 missing; tags verified first).

### stable-20261224c: c7f5d05e (named 2026-12-24, tag object `5eacef18`)

The twenty-ninth named build, named on my own judgment under the owner's standing word of 2026-12-19: what a disk's source did not give is
said, and never taken for "there is none". 53 commits after `stable-20261224b`. CHANGELOG.md has every change; what matters most:

- **Fixed, can hide evidence:** when the disk's source does not answer (a network fault, a bad sector), every analysis, `cp`, `collect` and
  the exports say what they did not read, and the command ends with status 3. Before, some of it was reported as absent, unknown or removed.
- **Fixed:** `pcap`, and `persistence` on macOS volumes, no longer end with a `KeyError` with `--format csv`.
- **Fixed, can hide evidence:** a crafted task key in the registry can no longer hide other scheduled tasks or take their place.
- **Fixed, can affect results:** `mail` no longer lists a deleted Outlook Express message that never was.
- **Fixed:** a crafted VHDX log can no longer keep cdexp busy for hours.
- **Changed:** a file read through a FAT volume's second FAT says so, in `cat`, an export and a download.
- **Changed:** on Windows ARM64 the hashes of disks, files and exports are Windows' own where those are faster.

**Known in it.** Those marked * are fixed after it, on the development branch.

- `check-volume` on FAT and exFAT ends at the first FAT, folder or bitmap that cannot be read*.
- `stat`, `hashset`, a bookmark's hash and the GUI's details do not say that a file was read through the second FAT*.
- An index build whose source goes away replaces a whole earlier index by a shorter one*.
- **Can affect results:** `clock-changes` lists the sessions by their boots' times, so where a clock was wrong a session can have another's
  end. `--check-time` goes by the log's order, and is right where the two differ*.
- **Can affect results:** nothing says that a file lies on sectors the image's acquisition could not read, and it is hashed like any other*.
- **Can affect results:** a deleted NTFS file does not say that another deleted file names its clusters*.
- A cancelled job whose source does not answer can take minutes to end.
- For XFS version 4, and for ext4 with fast commits, there is no view with the journal replayed.

Commit `c7f5d05ec665f2c255e6ff49adcbd43472cb4f47`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 7,918 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 896 of 896 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | about 1 hour |
| Windows 11 x64, Azure VM (a standard user, no 7-Zip) | 1 | `tools/ci.py run --jobs 5` | 7,961 passed, 0 failed, 0 errors, 117 skipped (one more: a file over 4 GiB, only when asked for), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261224b`'s | 896 of 896 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed each; both installs passed | 110 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run`, at `84c9ce86`, two commits earlier | 7,964 passed, 0 failed. At this commit, the three files that the two commits touch: 128 passed, 0 failed, 2 skipped | passed | passed | passed | |
| Windows 11 ARM64 (uv's Python 3.13.18) | 2 | `tools/ci.py run` | 7,964 passed, 0 failed, 0 errors, 106 skipped, 0 ResourceWarnings | 15 reports, the same as at `84c9ce86` | 896 of 896 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 191 passed each; both installs passed | 131 min |

Not verified: the whole run on Linux ARM64 was two commits earlier, as the table says. The cloud commands were not run against live accounts
for this build.

The MCP server's build for it is `c0a401af` (`mcp-stable-20261224c`, tag object `51b9837d`), whose suite passed against it on macOS (10,345 passed, 75 skipped, 0 failed), Windows x64
(10,323 passed, 97 skipped, 0 failed), Linux ARM64 (10,337 passed, 83 skipped, 0 failed) and Windows ARM64 (10,352 passed, 68 skipped, 0 failed).

Deployed on macOS (2026-12-24): both tags verified, `cdexp doctor` exit 0 (23 ok, 2 missing), and the server reports both builds, clean.

Deployed the same day with its pair on Linux ARM64 (the ZGX: `doctor` 25 ok): both tags verified, and an export check's two files verified.
`pcap` and `persistence` give as many rows in CSV as in JSON there.

Deployed the same day with its pair on Windows x64 (the ASUS laptop: `doctor` 23 ok, 2 missing): both tags verified, the server reports both
builds, clean, and an export check's file had its known SHA-256.

Deployed the same day with its pair on Windows ARM64 (the RTX laptop: `doctor` 21 ok, 2 missing): both tags verified, the server reports both
builds, clean, and an export check's file had its known SHA-256.

### stable-20261224b: 2108a855 (named 2026-12-24, tag object `c9a112df`)

The twenty-eighth named build, named on my own judgment under the owner's standing word of 2026-12-19: LVM, Linux RAID and LUKS volumes
are read as Linux reads them. 118 commits after `stable-20261224`. CHANGELOG.md has every change; what matters most:

- **Fixed, can affect results:** LVM snapshots, striped and thin volumes, and Linux RAID arrays with a missing or out-of-date member gave wrong
  bytes with no warning in every build before. **If you reported files from such a volume, read them again.** What is stale, missing or in
  doubt is now in the volume's description.
- **Added:** for XFS version 5, `LABEL@replayed` is the volume as Linux would show it after its journal's replay, computed in memory.
- **Fixed, can hide evidence:** a LUKS2 volume whose first header is damaged or written over is known, and opened by its second.
- **Fixed, can hide evidence:** a file system that shares its disk with two ZIP files is listed.
- **Fixed, can affect results:** `ls` no longer gives a deleted name on ext and XFS the size, target or times of the inode's later file.
- **Fixed:** `cp -r` and `collect` no longer end before the first file when the source does not give one place of what they fetch ahead.

dissect.volume 3.18 and dissect.fve 4.6 are the lowest allowed: with older ones `md:`, `vg:` and LUKS refuse, and `cdexp doctor` exits 1.

**Known in it.** Those marked * are fixed after it, on `main` or the development branch.

- A crafted VHDX log can keep cdexp busy for hours*.
- `mail` can list a deleted Outlook Express message that never was, with a number and nothing else*.
- For XFS version 4, and for ext4 with fast commits, there is no view with the journal replayed.
- Refused with the reason: an LVM RAID volume stopped halfway through a reshape. An integrity journal is not replayed, and it is said.
- `ext-deleted`: 1 to 2% of recovered contents on random test volumes were another file's, where the journal never showed the reuse.

Commit `2108a855889ec50ed2c38533603b88cd169c58d0`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 7,756 passed, 0 failed, 0 errors, 125 skipped, 0 ResourceWarnings | 15 reports, all met or partly met | 896 of 896 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 69 min |
| Windows 11 x64, Azure VM (a standard user, no 7-Zip) | 1 | `tools/ci.py run --jobs 5` | 7,765 passed, 0 failed, 0 errors, 116 skipped (7 more than `stable-20261224`'s run, the new tests' own choice), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261224`'s | 896 of 896 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed each; both installs passed | 101 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run --jobs 3` | 7,804 passed, 0 failed, 0 errors, 77 skipped (the same 7 more), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261224`'s | 896 of 896 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 192 passed each; both installs passed | 45 min |
| Windows 11 ARM64 | 2 | `tools/ci.py run` | 7,768 passed, 0 failed, 105 skipped (the same 7 more) | 15 reports, all met or partly met, the same as `stable-20261224`'s | 448 of 448 at each of the two sizes. The second size's run then ended with an error while it made its contact sheets, so `ci.py` said "not passed": a fault of the sweep's own when two begin at once in a new folder on Windows, corrected after this build. Run again alone, at this tag: 448 of 448 and the sheets | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 191 passed each; both installs passed | 114 min, with other work on the machine |

Not verified: 12 cases that compare cdexp with FAT and NTFS volumes made by Linux's `mkfs` have not run on Windows. The cloud
commands were not run against live accounts for this build.

The MCP server's build for it is `7018831c` (`mcp-stable-20261224b`, tag object `8bf8aa82`), whose suite passed against it on macOS
(10,196 passed, 75 skipped, 0 failed) and Windows x64 (10,176 passed, 95 skipped, 0 failed).

Deployed on macOS (2026-12-24 10:06 PST): both tags verified, `cdexp doctor` exit 0, and the server reports both builds, clean.

Deployed the same day with its pair on Windows x64 (the ASUS laptop: `doctor` 23 ok, 2 missing): both tags verified, the server reports both
builds, clean, and an export check's file had its known SHA-256.

Deployed the same day with its pair on Linux ARM64 (the ZGX: `doctor` 25 ok; the MCP suite 10,188 passed, 83 skipped, 0 failed). There, an
XFS test volume's `0@replayed` listed the files that its journal holds, and a RAID1's out-of-date disk was named and not read.

Deployed the same day with its pair on Windows ARM64 (the Surface: `doctor` 20 ok, 2 missing, 3 not on this platform; the MCP suite
10,205 passed, 66 skipped, 0 failed): both tags verified, the server reports both builds, clean, and an export check's file had its
known SHA-256. All four machines run this pair.

To go back, on every machine: `stable-20261224` with `mcp-stable-20261224`.

### stable-20261224: 4c15fc47 (named 2026-12-24, tag object `793ef5f9`)

The twenty-seventh named build, named on my own judgment under the owner's standing word of 2026-12-19: it mends most of what was
known to be wrong in `stable-20261223c`. 269 commits after it. CHANGELOG.md has every change; what matters most:

- **Fixed, can hide evidence:** an XFS or ext4 volume that was not shut down cleanly now says that its journal was not replayed, with
  figures. **Added:** for ext3 and ext4, `LABEL@replayed` is the volume as Linux would show it after its replay, computed in memory.
- **Fixed, can affect results:** `sqlite` against SQLite itself: rows left out, rows of a transaction that was rolled back given as
  live, and records of SQLite's own list of tables given as a user's rows.
- **Fixed, can hide evidence:** registry text in Russian, Chinese and other scripts, and lists of strings that ended at an empty one.
  **Run again the reports that read the registry.**
- **Fixed, can affect results:** what is concluded while a disk's source does not answer. `owner` keeps no table built then.
- **Fixed, can hide evidence:** volumes with a damaged boot sector, file table or folder, and what an earlier use left in a disk's first bytes.
- **Fixed, can affect results:** the draft report a person signs says when a copy is not the whole file.

ext, XFS, F2FS, ReiserFS, EROFS, JFFS2, FAT, exFAT and ReFS volumes are indexed again when next opened.

**Known in it.** Those marked * are fixed after it, on `main` or the development branch.

- LVM snapshots, striped and thin volumes, and Linux RAID arrays with a missing or out-of-date member, can be read wrong with
  no warning, as in every build before. Check such a volume with another tool.
- For XFS*, and for ext4 with fast commits, there is no view with the journal replayed. Keep the image as it is, mount a second copy
  in Linux, which replays the journal, and examine both.
- `xfs-log` says that a transaction without its commit would be replayed on the next mount. Linux does not replay it*.
- `ls` on ext and XFS can show a deleted name with the size, link target or times of a later file that had the same inode number (on test
  volumes 6 of 133 names on XFS, 10 of 100 on ext2)*. `ext-deleted` can give a later file's data as a long symlink's target*.
- An unpartitioned disk with a ZIP over its start and another ZIP in its last 64 KiB is listed as one archive, and its file system is
  not named*. A LUKS2 volume whose first header is written over is listed as empty*.
- `ext-deleted`: 1 to 2% of recovered contents on random test volumes were another file's, where the journal never showed the reuse.

Commit `4c15fc47086978e1d5bd8a77b2b94e74d2257baa`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 7,377 passed, 0 failed, 0 errors, 118 skipped, 0 ResourceWarnings | 15 reports, all met or partly met | 894 of 894 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 75 min |
| Windows 11 x64, Azure VM (a standard user, no 7-Zip) | 1 | `tools/ci.py run --jobs 5` | 7,386 passed, 0 failed, 0 errors, 109 skipped (96 in `stable-20261223c`'s run; the new ones need `mkfs` tools or a Unix shell), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261223c`'s | 894 of 894 | 3.11.18, 3.12.10, 3.13.14 and 3.14.6: 190 passed each; both installs passed | 105 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run --jobs 3` | 7,425 passed, 0 failed, 0 errors, 70 skipped (16 more than `stable-20261223c`'s run, all for Windows only), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261223c`'s | 894 of 894 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 192 passed each; both installs passed | 44 min |
| Windows 11 ARM64 | 2 | `tools/ci.py run` | 7,387 passed, **2 failed**, 98 skipped (13 more than `stable-20261223c`'s run). Both failures are the tests' own: from `ci.py`'s long folder a path came to more than Windows' 260 characters; both pass at this tag from a short one, and are corrected after it | 15 reports, all met or partly met, the same as `stable-20261223c`'s | 894 of 894 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 191 passed, 1 skipped each; both installs passed | 168 min, on a machine busy with other work |

Not verified: 12 cases that compare cdexp with FAT and NTFS volumes made by Linux's `mkfs` have not run on Windows. The cloud
commands were not run against live accounts for this build.

The MCP server's build for it is `aad2d21f` (`mcp-stable-20261224`, tag object `3513c331`), whose suite passed against it on macOS
(10,157 passed, 78 skipped, 0 failed), Windows x64 (10,139 passed, 96 skipped, 0 failed) and Linux ARM64 (10,151 passed, 84
skipped, 0 failed). Its session compared the rows of 25
commands with `stable-20261223c`'s on a Windows 10 and a Linux case: 18 are the same, and the other 7 differ by changes named in
CHANGELOG.md.

**Deployed** on macOS ARM64 (the MacBook) with its pair by the MCP session (2026-12-24): both tags verified, `doctor` exit 0 (23 ok, 2
missing, 0 warnings), and the server names both commits. To go back, on every machine: `stable-20261223c` with
`mcp-stable-20261223b`.

**Deployed** the same day with its pair on Windows x64 (the ASUS laptop: `doctor` 23 ok, 2 missing): both tags verified, the server
names both commits, and a test export matched its hash.

**Deployed** the same day with its pair on Linux ARM64 (the ZGX: `doctor` 25 ok), where a test volume's `0@replayed` listed the files that
only its journal has, and the image's SHA-256 was the same before and after.

**Deployed** the same day with its pair on Windows 11 ARM64 (`doctor` 20 ok, 2 missing, 0 warnings): both tags verified, the server
names both commits, and a test export matched its hash.

### stable-20261223c: a5077c8c (named 2026-12-23, tag object `1591b684`)

The twenty-sixth named build, named on my own judgment under the owner's standing word of 2026-12-19: earlier builds leave
files out where a disk is damaged in one place, and move some event times. 405 commits after `stable-20261223b`, most of them the work
of several agents at once on 2026-12-23. CHANGELOG.md has every change; what matters most:

- **Fixed, can affect results:** a time that an event keeps in its own data as a SYSTEMTIME was moved by the examining
  computer's time zone, in every build since 2026-10-22. **Look again at such a time in a report** (CHANGELOG.md names
  the events). The time an event was logged was not affected.
- **Fixed, can hide evidence:** a disk image, partition table, file system tree or folder damaged in one place no longer
  hides what the rest holds (qcow2, VHDX, DMG and the others; GPT, MBR and LVM; NTFS bar its boot sector; UDF, JFFS2, ReiserFS,
  EROFS, Btrfs). What could not be read is said.
- **Fixed, can hide evidence:** files left out on sound volumes: a FAT folder in use whose cluster a deleted entry names too,
  ext folder entries, and ext4 volumes with bigalloc. FAT, exFAT, HFS+, APFS, ISO, ext, XFS, Btrfs, NTFS and ReFS were
  compared with the systems that write them.
- **Fixed, can affect results:** times before 1970 and past 2038 on ext, XFS and Btrfs; small ext4 files kept in their
  inode, cut at 60 bytes; `clock-changes`' estimates; MFT records that were reused; deleted FAT folders.
- **Fixed, can hide evidence:** archives damaged or cut short give what they still hold, and an export says that a file is not whole.
- **Added:** `systemd-journal`, `check-image`'s sample and resuming, `--clock-corrected` for ten more analyses, and a GUI
  that works in narrow windows and at 400% zoom.

Volumes of most file systems are indexed again when next opened.

**Known in it.** Those marked * are fixed after it, on the development branch.

- LVM snapshots, striped and thin volumes, and Linux RAID arrays with a missing or out-of-date member, can be read wrong with
  no warning, as in every build before. Check such a volume with another tool.
- **An XFS or ext4 volume that was not shut down cleanly can lack files, on XFS most of them** (on 65 of 100 test volumes at least
  9 in 10 entries), and the listing does not say so*. Newer changes are in its journal alone. To check: on ext3 and ext4 `volinfo`
  has the note "the journal needs recovery" (do not go by `clean_unmount`); on XFS, `xfs-log` has rows whose state says "in the
  active log: replayed on the next mount". No such row is not proof. What to do: keep the image as it is, mount a second copy
  in Linux, which replays the journal, and examine both.
- When a cloud disk's source stops answering, some analyses end as if there were nothing to find, or leave files out: `journal`, `dedup`,
  `check-times --history`, `check-volume` on UDF, `grep`, `hashset`. `owner` keeps a table with files missing, and later runs
  use it*. **Run again whatever ran while reads failed**, and delete the `.extents.sqlite` file beside the index.
- `sqlite` gives rows in use that are alike in all but their rowid once (63 of 1,788 tables in three images)*.
- `sqlite` can give records of SQLite's own list of tables as rows of a table with five columns, also as rows in use, with no word of
  it (found after it was named)*. A row there that begins with `table` or `index` may be no row of the user's.
- Registry text whose first character is past U+00FF (Russian, Chinese) comes out garbled and cut, and a list of strings
  ends at its first empty one, which can hide pending file deletions*.
- `hashset` can call the hash of a deleted file that reads as zeros "most likely the file's"*.
- On Windows, a bad sector of a disk that is read directly ends the read with an error, not read around*.
- `reiserfs-deleted` can list a deleted name in a wrong folder*.
- `mail` can list a message that is not there from a damaged Outlook Express file, with no word that it is doubtful.

Commit `a5077c8c3298c9805ae58f057447cc9da2c3dc1b`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --jobs 2` | 6,348 passed, 0 failed, 0 errors, 89 skipped (48 in `stable-20261223b`'s run; the 41 new ones need Linux's or Windows' own tools), 0 ResourceWarnings | 15 reports, all met or partly met | 866 of 866 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 47 min |
| Windows 11 x64, Azure VM (25H2, a standard user, no 7-Zip) | 1 | `tools/ci.py run --jobs 5` | 6,341 passed, 0 failed, 0 errors, 96 skipped (58 in `stable-20261223b`'s run; the 38 new ones need a tool or a setting that this Windows lacks), 0 ResourceWarnings | 15 reports, all met or partly met | 866 of 866 | 3.11.18, 3.12.10, 3.13.14 and 3.14.6: 190 passed each; both installs passed | 93 min |
| Linux ARM64 (the ZGX, Python 3.14.6) | 2 | `tools/ci.py run --jobs 3` | 6,383 passed, 0 failed | 15 reports, all met or partly met | 866 of 866 | 3.11 to 3.14: 192 passed each; both installs passed | 42 min |
| Windows 11 ARM64 (the RTX Spark laptop, Python 3.13.17, with Postgres) | 2 | whole, at the tag | 6,344 passed, 0 failed, 85 skipped | 15 reports, all met or partly met | 866 of 866 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 191 passed each; both installs passed | |

**The candidates before it.** `7b51b379` had two failures: on Windows ARM64 (Python 3.13.17), a tar whose size field is
no number listed an inner archive's files as the outer one's, as newer Python versions read it otherwise (fixed in `1f67d8d8`); and on
macOS, a test with a limit of 10 seconds took 12 while the computer was busy (5 alone, three times). On both Windows machines a test failed at a path
of its own longer than Windows takes: `a5077c8c` is `1f67d8d8` with that test skipped where it has nothing to run. The archive tests passed at `1f67d8d8`
on macOS with Python 3.13.9 and 3.13.17 (634 passed each).

The MCP server's session compared it with an earlier development build on a Windows 10 case: 18 commands, the same number of rows in
all, and every difference in them is a change named in CHANGELOG.md. Event logs of a Windows 7 and a Windows 10 computer were compared
with the reader before it: no record is lost.

The MCP server's build for it is `69edfc6f` (`mcp-stable-20261223b`), whose suite passed against it on macOS (10,077 passed, 75
skipped, 0 failed), Windows x64 (10,046 passed, 106 skipped), Linux ARM64 (10,071 passed, 81 skipped) and Windows ARM64 (10,049
passed, 103 skipped), with no failure on any.

**Deployed** on macOS ARM64 (the MacBook) with its pair by the MCP session (2026-12-23): both tags verified, `pip check` clean,
`doctor` exit 0 (23 ok, 2 missing, 0 warnings), and the server names both commits. To go back, on every machine:
`stable-20261223b` with `mcp-stable-20261223`.

**Deployed** the same day with its pair on Windows x64 (the ASUS laptop: `doctor` 23 ok, 2 missing), Linux ARM64 (the ZGX: 25 ok)
and Windows ARM64 (the RTX Spark laptop: 20 ok, 2 missing). On each, both tags were verified, the server names both commits, and
a test export matched its hashes.

### stable-20261223b: e5db1399 (named 2026-12-23, tag object `a2431845`)

The twenty-fifth named build, the second of its day, named on my own judgment under the owner's standing word of
2026-12-19: every build since 2026-10-23 can list `sqlite` rows under the wrong table. 42 commits after
`stable-20261223`:

- **Fixed, can affect results:** `sqlite` gave a row in use to the first table whose columns it fitted, so rows of two
  tables with the same columns (messages sent and received, say) all came back under one name. **Check the `table` of
  any row relied on from an earlier build where the database has such tables.** It also left out rows in use that were
  written before a column was added to their table, or whose value has a type the column does not declare.
  `google-drive` and `packages` use the same reader.
- **Fixed, can affect results:** `--clock-corrected` on `evtx`, `prefetch` and `browser-history` ended with an error at a
  time outside the years 1 to 9999, and a row whose second time had a note lacked the warning on its first. An
  analysis given a PATH that is a symbolic link passed it by with no word.
- **Fixed:** `browser-history`'s `host` of a browser's own page was a drive letter.
- **Added:** `sqlite` reads `WITHOUT ROWID` tables and SQLite's own, and says which tables it did not read; how many
  clusters of a deleted file are in use again, beside its copy, download and hashes (NTFS, FAT, exFAT); `url_kind` in
  `browser-history`; `time_estimated`; `--clock-corrected` for `reg`, `lnk` and `journal`; `generation` in `ext-deleted`.
- **Changed:** `persistence` lists the web scripts of all web roots newest change first; `cdexp-manifest.csv` has two
  more columns, last.

Commit `e5db1399fc9504243400faa27b9869cfebde31b5`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook) | 1 | `tools/ci.py run --jobs 2` | 5,151 passed, 0 failed, 0 errors, 48 skipped, 0 ResourceWarnings | 15 reports, all met or partly met | 674 of 674 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 40 min |
| Windows 11 x64, Azure VM (25H2, a standard user, no 7-Zip) | 1 | `tools/ci.py run --jobs 5` | 5,141 passed, 0 failed, 0 errors, 58 skipped (the same as `stable-20261223`'s run, by file and reason), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261223`'s | 674 of 674 | 3.11.18, 3.12.10, 3.13.14 and 3.14.6: 190 passed each; both installs passed | 79 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run --jobs 5` | 5,148 passed, 0 failed, 0 errors, 51 skipped (the same as `stable-20261223`'s run, by reason), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261223`'s | 674 of 674 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 192 passed each; both installs passed | 32 min |
| Windows 11 ARM64 (the RTX Spark laptop) | 2 | `tools/ci.py run`, with Postgres | 5,144 passed, 0 failed, 0 errors, 47 skipped (the same as `stable-20261223`'s run, by reason), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261223`'s | 674 of 674 | 3.11.18, 3.12.16, 3.13.18 and 3.14.10, 191 passed each; both installs passed | 92 min |

The MCP server's session also compared it with `stable-20261222d` on six past cases: the listings of every volume and
the hashes of 9,556 files (up to 1 MiB) are identical, and every other difference it found is a change named above or in
`stable-20261223`. Calls with options other than a path were compared only in part.

The MCP server's build for it is `c002e505`, whose suite passed against it on macOS (8,357 passed, 39 skipped, 0 failed)
and the Azure VM's Windows x64 (8,309 passed, 87 skipped, 0 failed): named `mcp-stable-20261223` (tag object `9614c91f`).
Mind the letters: the MCP server's build with no letter goes with this b.

Known in it, fixed on `main` after it:

- `sqlite` finds few deleted rows of a table that has had columns added, where they were written before that: their
  absence does not show that there were none (`ae06d88a` to `e780f436`).
- `journal --exclude FOLDER` still lists the delete records of files that Windows 10 and later deleted from that folder
  (`5049fb09`). To leave them out by hand, keep every row whose `path_before_delete` is empty, then of the others drop
  those that name the folder: a filter that drops empty cells would drop nearly all rows.

Known in it and in every earlier build, found after its runs:

- **A ZIP near the end of an image with no partition table hides its file system:** when the last 64 KiB hold the end of
  a ZIP, DOCX, XLSX or JAR, live or deleted, `info` lists only a zip archive. **If a USB stick's or a volume's image opens
  as a zip archive, open volume `at:0` as well** (`cdexp ls DISK / -v at:0`). Disks with partitions look unaffected from
  the code; that has not been tested. The fix is being written.
- `logins`, `system` and `text-logs` misread `wtmp`, `btmp`, `utmp` and `lastlog` of 64-bit ARM Linux, with no warning:
  most records come out empty or with a made-up type. Read those files with the system's own `last` until the fix.

### stable-20261223: 98790e39 (named 2026-12-23, tag object `6182c2a0`)

The twenty-fourth named build, named on my own judgment under the owner's standing word of 2026-12-19:
`stable-20261222d` leaves out some deletions on Windows 10 and later. 23 commits after it:

- **Fixed, can affect results:** `journal --under FOLDER` left out the delete records of files that Windows 10 and later
  delete by renaming them into `/$Extend/$Deleted` first (981 of the 16,371 under one user's folder on the DFIR CTF 2021
  Windows 10 image). A count of deletions made this way with an older build can be too low.
- **Fixed, can affect results, Windows only:** a list of settings read at the moment another cdexp saved it could end the
  command with "Permission denied", or, for the examiner's time zones, the placements and the open case, read as none
  set (never seen; a result's zone basis says "set by the examiner" where it was used). Two processes that changed one
  list at once could lose a change, on every platform.
- **Fixed:** `launched` and `packages` ended with an error as CSV; `diff` with hashes ended with an error at a name used
  twice; two processes that built one volume's owner table at once both ended with an error; on Windows, `IMAGE:VOLUME` taken for one path.
- **Added:** `journal`'s `path_before_delete`, `path_now` and, in lifecycles, `wipe_renames`; a note in `launched` on
  first runs later than the last.
- **Changed:** Pillow is no longer a development package, and the docs site uses domutils 4.1.2 (security advisories).

Two candidates were dropped, each for one failed test on Windows x64: `33f115b2` (the settings read during a save) and
`1e28dfbd` (Windows says that a stream is there which is not). Both had passed on macOS. Commit
`98790e390f35d4654486afcf5bdfac24db8ce21c`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook) | 1 | `tools/ci.py run --jobs 2` | 5,053 passed, 0 failed, 0 errors, 48 skipped (the same as `stable-20261222d`'s run, by test and reason), 0 ResourceWarnings | 15 reports, all met or partly met, the same as the runs before it | 666 of 666 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 192 passed each; locked and unpinned installs passed | 47 min |
| Windows 11 x64, Azure VM (25H2, a standard user, no 7-Zip) | 1 | `tools/ci.py run --jobs 5` | 5,043 passed, 0 failed, 0 errors, 58 skipped (the same as the runs of `33f115b2` and `1e28dfbd`, by file and reason), 0 ResourceWarnings | 15 reports, all met or partly met, the same as the run before it | 666 of 666 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 190 passed each; both installs passed | 76 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run --jobs 5` | 5,050 passed, 0 failed, 0 errors, 51 skipped (the same as `stable-20261222d`'s run, by reason), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261222d`'s | 666 of 666 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 192 passed each; both installs passed | 32 min |
| Windows 11 ARM64 (the RTX Spark laptop) | 2 | `tools/ci.py run`, with Postgres | 5,046 passed, 0 failed, 0 errors, 47 skipped (the same as `stable-20261222d`'s run, by reason), 0 ResourceWarnings | 15 reports, all met or partly met, the same as its last run | 666 of 666 | 3.11.18, 3.12.16, 3.13.18 and 3.14.10, 191 passed each; the locked and the unpinned installs passed | 118 min, with other programs using the CPU (93 last time) |

Known in it, fixed on `main` after it: `--clock-corrected` on `evtx`, `prefetch` and `browser-history` ends with an
error where the evidence holds a time outside the years 1 to 9999 (`19915f8a`), and a row whose second time has a note
lacks the warning on its first time.

### stable-20261222d: ff8e8eb4 (named 2026-12-22, tag object `bd1bfaeb`)

The twenty-third named build, the fourth of its day, named on my own judgment under the owner's standing word of
2026-12-19: every build since 2026-10-30 can blank pages in the page cache of a remote disk. 24 commits after
`stable-20261222c`:

- **Fixed, can affect results:** two cdexp processes reading one remote disk, or one reading a remote disk and an image
  inside it, could blank each other's cached pages, which then read as zeros (macOS easily; Linux and Windows rarely);
  on Windows, one process alone could, since 2026-10-12, when the cache ended in a byte 0x1A. Older caches are gone
  through when first opened, and the pages in doubt are read again. **Restart every running cdexp and MCP server**: one
  still on an older build can blank pages again.
- **Fixed:** `launched` finds an Uninstall entry by its uninstaller's folder, and a drive letter that only folds to an
  ASCII one no longer ends its run.
- **Added:** `text-logs --address`; the nicks an mIRC user spoke as; the accounts that URLs name in `browser-history`;
  the paths deleted more than once in `ext-deleted`; the GUI's Clock changes form checks given times.

`5e6647b0`, the first candidate, failed one test on macOS (`tests/test_platform_layer.py`, a rule of where platform
checks live; no result was wrong) and was dropped. Commit `ff8e8eb41415a353b9c74f4bc98d7b082d236907`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook) | 1 | `tools/ci.py run --jobs 2` | 5,026 passed, 0 failed, 0 errors, 48 skipped (the same as `stable-20261222c`'s run, by file and reason), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261222c`'s | 666 of 666 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 191 passed each; locked and unpinned installs passed | 50 min |
| Windows 11 x64, Azure VM (25H2, a standard user, no 7-Zip) | 1 | `tools/ci.py run --jobs 5` | 5,016 passed, 0 failed, 0 errors, 58 skipped (the same as `stable-20261222c`'s run, by file and reason), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261222c`'s | 666 of 666 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 189 passed each; both installs passed | 80 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run --jobs 5` | 5,023 passed, 0 failed, 0 errors, 51 skipped (the same as `stable-20261222c`'s run, by reason), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261222c`'s | 666 of 666 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 191 passed each; both installs passed | 34 min |
| Windows 11 ARM64 (the RTX Spark laptop) | 2 | `tools/ci.py run`, with Postgres | 5,019 passed, 0 failed, 0 errors, 47 skipped (the same as `stable-20261222c`'s run, by file and reason), 0 ResourceWarnings | 15 reports, the same as `stable-20261222c`'s | 666 of 666 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 190 passed each; both installs passed | 93 min |

**The page cache's own checks**, beside the suite: 160 processes on one cache at once on Linux ARM64 (at `ea38e1d4`)
and 40 rounds on Windows x64 (at `d2a3813c`) left no page wrong; damaged caches made by older builds were repaired on
macOS (219 of 219 pages, each compared with the source) and on Windows x64. On Windows ARM64, the Windows-sensitive set
and the changed tests passed at this commit (1,680 passed, 29 skipped, 0 failed) before its whole run.

**Its pair** is the MCP server's `a009571`, whose tier 1 passed against this build on macOS (8,165 passed, 39 skipped, 0
failed) and the Azure VM's Windows x64 (8,117 passed, 87 skipped, 0
failed): named `mcp-stable-20261222e` (tag object `0ff0e18d`). Mind the letters: the MCP server's e goes with this d.

**Deployed** on macOS ARM64 (the MacBook) with its pair by the MCP session (2026-12-22): both tags verified with the
release key, `server_info` at both commits, not dirty, `doctor` 23 ok, 2 missing and 0 warnings, as that session
reported. No cdexp process of the older build was left. Six MCP servers of other sessions still ran the older MCP code;
they cannot blank a page: the cache is read and written by the `cdexp gui` a server starts, none had one, and a new one
starts from the new build.

**Deployed** on Windows 11 x64 (the laptop) with its pair under the standing delegation (2026-12-22): both tags
verified with the release key, `server_info` at both commits, not dirty, `doctor` 23 ok, 2 missing (aws, OpenZFS, as
before) and 0 warnings, an export verified (the same `/etc/passwd` hash as earlier deploys), no process of the older
build left. Rollback there: `stable-20261222c` with `mcp-stable-20261222d`, which lack the page cache fixes.

**Deployed** on Windows 11 ARM64 (the RTX Spark laptop) with its pair under the standing delegation (2026-12-22), after
both tier 2 runs passed (the MCP server's: 8,120 passed, 84 skipped, 0 failed): both tags verified, `server_info` at both
commits, not dirty, `doctor` 20 ok, 2 missing (aws, OpenZFS) and 0 warnings, an export verified, no server of the older
build left. Rollback there: the same older pair, to be kept off remote disks.

**Deployed** on Linux ARM64 (the ZGX) with its pair under the standing delegation (2026-12-22), after both tier 2 runs
passed (the MCP server's: 8,158 passed, 46 skipped, 0 failed): both tags verified, `server_info` at both commits, not
dirty, `doctor` 25 ok, an export of two files verified, no process of the older build left. Rollback there: the same
older pair. With this the pair runs on all four machines.

### stable-20261222c: 07931d30 (named 2026-12-22, tag object `13c97ab9`)

The twenty-second named build, the third of its day, named on my own judgment under the owner's standing word of
2026-12-19: `stable-20261222b` says a Windows clock was set back, and the session before ran fast, at boots where the
clock never moved. 35 commits after it:

- **Fixed:** `clock-changes` and `--clock-corrected` no longer read a clock change from records the event log service
  writes late at a boot, from the installed image's records before a log's first boot, or from a boot that began slow (12
  of 14 such steps on the 2012 USB scenario's virtual machine were the first kind, and the other 2 have a logged change);
  a log read past its file header no longer counts as read in part; the measured last session of a virtual machine is
  offered, as documented; `timeline --clock-corrected` counts each inferred stretch apart.
- **Added:** `clock-changes --check-time` (was a given time written on a wrong clock?); `clock-changes` gives the guest
  clock's offset with the times it stands for; `--clock-corrected` notes what the logs cannot show; `mail` says whether a
  message ever had its attachment.
- **Inside:** `dissect.cstruct` is held below version 5, which cdexp does not work with yet (`requirements.lock` is
  unchanged).

`639b9bde`, the first candidate, failed one test on macOS and Windows x64 (`tests/test_split_ops.py`, a rule of the
code's layout; no result was wrong) and was dropped. Commit `07931d30e651e2f58b8e93fe5676d8669631e59d`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook) | 1 | `tools/ci.py run --jobs 2` | 4,989 passed, 0 failed, 0 errors, 48 skipped (the same as `stable-20261222b`'s run, by test and reason), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261222b`'s | 662 of 662 | 3.11.16, 3.12.9, 3.13.9, 3.14.9: 191 passed each; locked and unpinned installs passed | 47 min |
| Windows 11 x64, Azure VM (25H2, a standard user, no 7-Zip) | 1 | `tools/ci.py run --jobs 5` | 4,979 passed, 0 failed, 0 errors, 58 skipped (the same as `stable-20261222b`'s run, by file and reason), 0 ResourceWarnings | 15 reports, all met or partly met | 662 of 662 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 189 passed each; both installs passed, with cstruct 4.7 in both | 76 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run --jobs 5` | 4,986 passed, 0 failed, 0 errors, 51 skipped (the same as its `stable-20261222b` run, by reason), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261222b`'s | 662 of 662 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 191 passed each; both installs passed | 32 min |
| Windows 11 ARM64 (the RTX laptop) | 2 | whole `tools/ci.py run`, with Postgres | 4,982 passed, 0 failed, 0 errors, 47 skipped (the same as its `stable-20261222b` run, by count, file and reason), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261222b`'s | 662 of 662 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 190 passed each; both installs passed, with cstruct 4.7 | 93 min |

**Its pair** is the MCP server's `cf67206`, whose tier 1 passed against this build on macOS (8,128 passed, 39 skipped, 0
failed) and the Azure VM's Windows x64 (8,080 passed, 87 skipped, 0 failed): named `mcp-stable-20261222d` (tag object
`5f546142`). Mind the letters: the MCP server's d goes with this c.

**Deployed** on macOS ARM64 (the MacBook) with its pair by the MCP session (2026-12-22): both checkouts at their tags,
clean, and `server_info` at both commits, not dirty, as that session reported.

**Deployed** on Windows 11 x64 (the laptop) with its pair under the standing delegation (2026-12-22): both tags
verified with the release key, `server_info` at both commits, not dirty, `doctor` 23 ok and 2 missing (aws, OpenZFS,
as before), an export verified (the same `/etc/passwd` hash as earlier deploys). Rollback there: `stable-20261222b`
with `mcp-stable-20261222c`.

**Deployed** on Linux ARM64 (the ZGX) with its pair under the standing delegation (2026-12-22), after the pair's tier 2
there (8,121 passed, 46 skipped, 0 failed): `server_info` at both commits, not dirty, `doctor` 25 ok and none missing, 2
of 2 exports verified. Rollback there: `stable-20261222b` with `mcp-stable-20261222c`.

**Deployed** on Windows 11 ARM64 (the RTX laptop) with its pair under the standing delegation (2026-12-22), after the
pair's tier 2 there (8,083 passed, 84 skipped, 0 failed): `server_info` at both commits, not dirty, `doctor` 20 ok and 2
missing (aws, OpenZFS), 0 warnings, the test export verified. Rollback there: `stable-20261222b` with
`mcp-stable-20261222c`.

Not verified: a screen reader, the cloud commands on live accounts, a signed Mac package.

### stable-20261222b: 22463b8b (named 2026-12-22, tag object `6144b772`)

The twenty-first named build, the second of its day, named on my own judgment under the owner's standing word of
2026-12-19: the MCP server had a security fix to release and features that need this build. 25 commits after
`stable-20261222`:

- **Fixed:** `journal --lifecycles --under` follows a file out of the folder, so its deletion is there (579 files under
  one user's folder on a Windows 10 image had read "no delete record"); `clock-changes` counts a logon Windows logged
  twice once; `diff --hash` no longer counts a file with different contents as accessed only.
- **Added:** `free-search` and `carve --free-only` on NTFS, FAT and exFAT; `evtx`'s `linked_logon`; `ext-deleted`'s
  `held_now_by`; `journal`'s `names_outside_bin`; `udf-history` says a file went with its folder; `diff` names the files
  whose accessed time alone changed; `ls` says whether an exFAT folder that lists nothing is empty.

Not in it, and on `main` after it: `mail`'s note on whether a message ever had its attachment (`3d2afcd7`). Commit
`22463b8ba5af829aa5267a102d6dc2b57d49f917`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook) | 1 | `tools/ci.py run --jobs 2` | 4,974 passed, 0 failed, 0 errors, 48 skipped, 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261222`'s | 662 of 662 | 3.11.16, 3.12.9, 3.13.9, 3.14.9: 191 passed each; locked and unpinned installs passed | 42 min |
| Windows 11 x64, Azure VM (25H2, a standard user, no 7-Zip) | 1 | `tools/ci.py run --jobs 5` | 4,964 passed, 0 failed, 0 errors, 58 skipped (the same as `stable-20261222`'s run, by file and reason), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261222`'s | 662 of 662 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 189 passed each; both installs passed | 80 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run --jobs 5` | 4,971 passed, 0 failed, 0 errors, 51 skipped (the same as its `stable-20261222` run, by reason), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261222`'s | 662 of 662 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 191 passed each; both installs passed | 32 min |
| Windows 11 ARM64 (the RTX laptop) | 2 | (pending) | | | | | |

**Its pair** is the MCP server's `fe18a73`, whose tier 1 passed against this build on macOS (8,072 passed, 39 skipped, 0
failed) and the Azure VM's Windows x64 (8,024 passed, 87 skipped, 0 failed): named `mcp-stable-20261222c` (tag object
`5aab380c`). Mind the letters: the MCP server's c goes with this b.

**Deployed** on macOS ARM64 (the MacBook) with its pair by the MCP session (2026-12-22): both checkouts at their tags,
clean; `doctor` exit 0 and `server_info` at both commits, as that session reported.

**Deployed** on Windows 11 x64 (the laptop) with its pair under the standing delegation (2026-12-22): both tags
verified with the release key, `server_info` at both commits, not dirty, `doctor` 23 ok and 2 missing (aws, OpenZFS,
as before), an export verified (the same `/etc/passwd` hash as earlier deploys). Rollback there: `stable-20261222`
with `mcp-stable-20261222b`.

**Deployed** on Linux ARM64 (the ZGX) with its pair under the standing delegation (2026-12-22), after the pair's tier 2
there (8,065 passed, 46 skipped, 0 failed): `server_info` at both commits, not dirty, `doctor` 25 ok and none missing, 2
of 2 exports verified. Rollback there: `stable-20261222` with `mcp-stable-20261222b`.

**Tier 2, Windows 11 ARM64** (the RTX laptop, 2026-12-22, 92 minutes, run `20261222-092816-22463b8b`): passed. Suite 4,967
passed, 47 skipped, 0 failed; 15 validation reports; GUI sweep 662 of 662; Python 3.11 to 3.14, 190 passed each; both
installs.

**Deployed** on Windows 11 ARM64 (the RTX laptop) with its pair under the standing delegation (2026-12-22), after the
pair's tier 2 there (8,027 passed, 84 skipped): `server_info` at both commits, not dirty; `doctor` 20 ok, 2 missing (AWS
and OpenZFS), 0 warnings; the test export verified. Rollback there: `stable-20261222` with `mcp-stable-20261222b`.

Known in it, fixed on `main` after it (`51938fdf`): `--clock-corrected` never offers the offset measured at a virtual
machine's last shutdown, as documented; no time is wrong for it. `clock-changes` lists
steps back "no change logged" at boots that are only the order the event log service writes in, and says the session
before most likely ran fast (fixed after it, `88f2d4a5`).

Not verified: a screen reader, the cloud commands on live accounts, a signed Mac package.

### stable-20261222: 8ea58ddc (named 2026-12-22, tag object `ebe2502b`)

The twentieth named build, the third of the daily rhythm, named on my own judgment under the owner's standing word of
2026-12-19. 79 commits after `stable-20261221`:

- **Fixed:** wildcard patterns with many stars no longer hang; a forged time in a ZFS label or an Ex01 header no
  longer keeps the image from opening; times before 1970 and past 3001 are read on Windows as elsewhere.
- **GUI:** the first accessibility audit's fixes (keyboard, 200% zoom, contrast themes, what a screen reader is told),
  with `ACCESSIBILITY.md`.
- **Analyses:** ZFS history's time, user and host; more deleted SQLite rows; desktop.ini's folder classes; the first of
  the round r1224 asks.
- **Inside:** `ops.py` split into a module per group of analyses, with no change of behaviour.
- **Development:** the public release's documents, and `tools/package.py` (no package is published).

Not in it, and on `main` after it: free-search and `carve --free-only` on NTFS, FAT and exFAT (`a9928b42`, `f353a9c7`,
`182809bc`). Commit `8ea58ddc97406ce23079206113b04cb7fd472f8a`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook) | 1 | `tools/ci.py run --jobs 2` | 4,937 passed, 0 failed, 0 errors, 48 skipped, 0 ResourceWarnings | 15 reports, all met or partly met | 658 of 658 | 3.11 to 3.14: 191 passed each; locked and unpinned installs passed | 46 min |
| Windows 11 x64, Azure VM (Credential Guard on; stock: no 7-Zip, a non-admin account) | 1 | `tools/ci.py run --jobs 5` | 4,927 passed, 0 failed, 0 errors, 58 skipped (the 53 of `stable-20261221`'s run and 5 of `tests/test_package.py`'s for macOS and Unix), 0 ResourceWarnings | 15 reports, all met or partly met | 658 of 658 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 189 passed each; both installs passed | 78 min |
| Linux ARM64 (the ZGX) | 2 | `tools/ci.py run --jobs 5`, in a clean worktree at the tag (its signature verified) | 4,934 passed, 0 failed, 0 errors, 51 skipped (each for a platform, or for local data or a service not there), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261221`'s | 658 of 658 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 191 passed each; both installs passed | 32 min |
| Windows 11 ARM64 (the RTX laptop) | 2 | `tools/ci.py run`, in a clean worktree at the tag (its signature verified), Postgres | 4,930 passed, 0 failed, 0 errors, 47 skipped (the 42 of `stable-20261221`'s run and 5 of `tests/test_package.py`'s for macOS and Unix), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261221`'s | 658 of 658 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 190 passed each; both installs passed | 94 min |

**The first candidate, `dda88887`, failed on Windows x64** (3 tests) after it had passed on macOS: a far-future time
stopped zfs-history, as Windows' `fromtimestamp` refuses times past January 3001, and two packaging tests met Windows'
path order and separators. Fixed in `86b4cdc6`.

**Its pair** is the MCP server's `a77e768`, whose tier 1 passed against this build on macOS (8,016 passed, 39
skipped) and the Windows x64 laptop (7,968 passed, 87 skipped), 0 failed: named `mcp-stable-20261222b` (tag object
`530d7241`). `mcp-stable-20261222`, without the b, goes with `stable-20261221`.

**Deployed** on macOS ARM64 (the MacBook) with its pair by the MCP session (2026-12-22): `doctor` exit 0,
`server_info` at both commits, clean, as that session reported.

**Deployed** on Windows 11 x64 (the laptop) with its pair under the standing delegation (2026-12-22): both tags
verified with the release key, `server_info` at both commits, not dirty, `doctor` 23 ok and 2 missing (aws, OpenZFS,
as before), an export verified (the same `/etc/passwd` hash as earlier deploys). Rollback there: `stable-20261221`
with `mcp-stable-20261222`.

**Deployed** on Linux ARM64 (the ZGX) with its pair under the standing delegation (2026-12-22), after the pair's tier 2
passed there (8,009 passed, 46 skipped, 0 failed): `doctor` 25 ok, `server_info` at both commits, not dirty, an export
verified (2 of 2 files).

**Deployed** on Windows 11 ARM64 (the RTX laptop) with its pair under the standing delegation (2026-12-22), after the
pair's tier 2 passed there (7,971 passed, 84 skipped, 0 failed): `doctor` 20 ok and 2 missing (aws, OpenZFS, as
before), `server_info` at `8ea58ddc`, not dirty, an export verified. Rollback there: `stable-20261221`.

Not verified: what no run covered (the cloud commands against live accounts); the GUI with a screen reader; the signed
macOS package.

### stable-20261221: 04e5a866 (named 2026-12-21, tag object `7c28367e`)

The nineteenth named build, the second of the daily rhythm, named on my own judgment under the owner's standing word
of 2026-12-19. 91 commits after `stable-20261220`: the rest of the MCP server's round r1221, the fixes for the RTX
laptop's evening run (`_static` refusing a NUL before resolving, git output read as UTF-8 in `tools/changelog.py` and
`tools/release.py`, the timestamp ESS binding taken as v2/SHA-2 only), every remaining low of the 2026-12-15
engineering review (tsp chain checks, 4Kn GPT, `exactSize` as BigInt, the CSV button's BOM, the ImageUnlock key
file and the rest), PPMd without 7-Zip on Windows named in the error and skipped in tests, the GUI sweep run against
its own checkout, and two raw caps moved to `bounded`. Not in it, and on `main` after it: the sweep's Open-inside
wait (`ee6ecaef`), two sweep checks (`5a763c44`, `7c5eb939`) and an inner disk's job titles (`7b9044a4`, `1b83e435`,
`ffd9f3be`). Commit `04e5a866105e8cb5a6f88eb186fc3730483c90d8`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook) | 1 | `tools/ci.py run`, parts one after another | 4,866 passed, 0 failed, 0 errors, 48 skipped, 0 ResourceWarnings | 15 reports, all met or partly met | 612 of 612 | 3.11 to 3.14: 191 passed each; locked and unpinned installs passed | 51 min |
| Windows 11 x64, Azure VM (25H2, D16as_v7, Credential Guard on; stock: no 7-Zip, a non-admin account) | 1 | `tools/ci.py run --jobs 5` | 4,861 passed, 0 failed, 0 errors, 53 skipped (the same by script as its `02975175` run, the three "needs 7-Zip" among them), 0 ResourceWarnings | 15 reports, all met or partly met | 612 of 612 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 189 passed each; both installs passed | 76 min |
| Linux ARM64 (the ZGX, Ubuntu 24.04) | 2 | `tools/ci.py run`, in a worktree at the commit, before the tag; the tag's signature then verified there as naming that commit | 4,864 passed, 0 failed | as reported: passed | as reported: passed | as reported: passed | 32 min |
| Windows 11 ARM64 (the RTX laptop) | 2 | `tools/ci.py run`, in a clean worktree at the tag (its signature verified), Postgres, network tests, PhotoRec | 4,864 passed, 0 failed, 0 errors, 42 skipped (the same 42), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261220`'s | 612 of 612 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 190 passed each; both installs passed | 103 min |

**Windows x64 tier 1 ran on the Azure VM, not the laptop.** The laptop's slot was taken by another project's nightly
build until 09:10 PST; the VM, a tier 1 Windows x64 machine since `stable-20261220`, ran it instead, and the laptop's
run was cancelled before it started. The VM is the stricter of the two (stock Windows, no 7-Zip, non-admin).

**Its pair** is the MCP server's `5c165cc`, whose tier 1 passed against this build on macOS (7,940 passed, 39
skipped) and the Windows x64 laptop (7,892 passed, 87 skipped), 0 failed: named `mcp-stable-20261221` (tag
object `11d8f9a0`), its record the MCP server's `docs/stable-builds.md` (`9285f61`). Its tier 2 is asked of RTX
and the ZGX, and the pair is being deployed on the Mac by the MCP session.

**Deployed** on Windows 11 x64 (the laptop) with its pair under the standing delegation (2026-12-21, about 17:35
PST): both tags verified with the release key, `server_info` at `04e5a866` not dirty, `doctor` 23 ok and 2 missing,
the MCP server connected, an export verified (the same `/etc/passwd` hash as earlier deploys). Rollback there:
`stable-20261220`.

**Deployed** on Windows 11 ARM64 (the RTX laptop) with its pair under the standing delegation (2026-12-21), after
both tier 2 runs passed there (the MCP server's: 7,895 passed, 84 skipped, 0 failed): `doctor` 20 ok and 2 optional
missing (aws, OpenZFS, as before), `server_info` at `04e5a866` not dirty, an export verified. Rollback there:
`stable-20261220`.

**Deployed** on Linux ARM64 (the ZGX) with its pair under the standing delegation (2026-12-21): `doctor` 25 ok,
`server_info` at both commits, not dirty, an export verified (2 of 2 files). It runs with `mcp-stable-20261222`
(`ae5ab41`) there since 2026-12-22.

Not verified: what no run covered (the cloud commands against live accounts).

### stable-20261220: 1872f0db (named 2026-12-20, tag object `dfe06c61`)

The eighteenth named build, the first of the daily rhythm (the owner's choice of 2026-12-19), named on my own
judgment under the owner's standing word of 2026-12-19. It carries the rest of the MCP server's round r1220 and the
start of r1221: diff's made-and-moved files as `added` and `--atime`'s feature, journal `--ref` counts, the UTF-16
SQLite fix, launched's folders and progress in hundredths, burns' folder at start, text-logs' `--group`, mail's
store numbers, the name index, the generated CHANGELOG, `bounded.py` and the MCP field list (summary fields behind
each note). Not in it, and on `main` after it: the rest of round r1221 (diff's shared-cluster wording and inner
side order, exFAT's writers in the before-created flag, doc-meta's, fat-orphans', check-disk's, volinfo's, owner's,
ps-history's, exif's and the shortcuts' items) and the test fix below.
Commit `1872f0dbd90b0021406f19a791d419ba85694811`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook) | 1 | `tools/ci.py run`, parts one after another | 4,829 passed, 0 failed, 0 errors, 48 skipped, 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261219b`'s | 610 of 610 | locked and unpinned installs passed | 57 min |
| Windows 11 x64 (Ryzen 9 7940HS, 32 GB, python.org 3.13.14) | 1 | `tools/ci.py run`, started by the Task Scheduler (a first: a clean environment) | 4,826 passed, **1 failed** (below), 0 errors, 50 skipped (the same files and reasons as `stable-20261219b`'s), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261219b`'s | 610 of 610 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 189 passed each; both installs passed | 68 min |
| Windows 11 x64, Azure VM (25H2, D16as_v7, Credential Guard on; stock: no 7-Zip, a non-admin account) | 1 (its baseline) | `tools/ci.py run --jobs 5` through the Postgres wrapper, the real `photorec_win`, network tests on | 4,823 passed, **3 failed** (below), 0 errors, 51 skipped (the laptop's 50 and one more needing 7-Zip), 0 ResourceWarnings | 15 reports, all met or partly met | 610 of 610 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 189 passed each; both installs passed | 80 min |
| Windows 11 ARM64 (the RTX laptop) | 2 | `tools/ci.py run`, in a clean worktree at the commit | 4,827 passed, 0 failed, 42 skipped (the same 42 as before) | as reported: passed | as reported: passed | as reported: passed | 107 min |
| Linux ARM64 (the ZGX, Ubuntu 24.04) | 2 | `tools/ci.py run`, in a worktree at the commit, before the tag; the tag's signature then verified there as naming that commit | 4,827 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261219b`'s | 610 of 610 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 191 passed each; both installs passed | 33 min |

**The one failure, and why the build is named with it.** `tests/test_winpath.py::
test_a_program_is_never_taken_from_the_current_folder_on_windows` failed on Windows x64 only. Its last check runs
the POSIX rules (`windows=False`, `shutil.which`) from the folder holding a planted `prog.exe`. On a Windows host
`shutil.which` looks in the current folder first unless `NoDefaultCurrentDirectoryInExePath` is set; the Claude app
sets it for every process it starts, and this run, the first the Task Scheduler started, did not have it. Windows x64
reproduced it both ways at this commit (passed with the variable, failed without), and no other test failed, so
nothing else leans on it. The product is not affected: on Windows `winpath.program` never takes that branch. The
test is fixed on `main` in `18b20337` (the check run from a folder with no planted copy, the variable cleared), and
that file passed there under the Task Scheduler with the variable unset (8 passed). The next candidate carries it.

**The Azure VM's three failures.** The same `test_winpath` failure (its runner sets no NoDefaultCurrentDirectoryInExePath
either), and two PPMd archive tests: stock Windows' `System32\tar.exe` (bsdtar 3.8.9) skips a PPMd 7z member whose name
it cannot convert and does not read a PPMd zip member from a pipe, and the VM has no 7-Zip to fall back to (the laptop
passes through NanaZip). A product difference of stock Windows, not a fault of this build: from `769efd2f` the error
names 7-Zip when none is installed, those tests skip without it, and `docs/platforms.md` records it.

**Its pair** is the MCP server's `e218a9e`, whose tier 1 passed against this build on macOS (7,893 passed) and
Windows x64 (7,845 passed, 87 skipped, the same skips as its run against `stable-20261219b`; under the Task
Scheduler, so without NoDefaultCurrentDirectoryInExePath, which none of its tests needed), 0 failed: named
`mcp-stable-20261220` (tag object `8556d32b`), its record the MCP server's `docs/stable-builds.md` (`f6b8212`).

**Deployed** on Windows 11 x64 with its pair under the standing delegation (2026-12-20, about 09:45 PST, with no
Ring-0 claim held): both tags verified with the release key, the locked install with hashes (the MCP server by `uv
sync --frozen`), `server_info` at `1872f0db` with tag `mcp-stable-20261220`, neither tree dirty, `doctor` 23 ok and
2 missing, an export verified (the same `/etc/passwd` hash as earlier deploys). Rollback there: `stable-20261219b`.

**Deployed** on Windows 11 ARM64 (the RTX laptop) with its pair under the standing delegation (2026-12-20), after
both tier 2 runs passed there (the MCP server's: 7,848 passed, 84 skipped, 0 failed): `doctor` 20 ok and 2 optional
missing (aws, OpenZFS, as before), `server_info` at `1872f0db` not dirty, an export verified. Rollback there:
`stable-20261219b`.

**Deployed** on Linux ARM64 (the ZGX) with its pair, `mcp-stable-20261220` (`e218a9e`), on 2026-12-20, as that session
reported on 2026-12-22.

Not verified: what no run covered (the cloud commands against live accounts).

### stable-20261219b: f5510c3e (named 2026-12-19, tag object `55fa59d5`)

The seventeenth named build, asked for by the MCP server's session so agents get round r1221's server fixes, and
named with the owner's confirmation here: most of the MCP server's round r1220 (exFAT's per-entry writers line, a
moved file's old entry said to be this file moved, udf-history's removal in plain words, ext slack names pointing to
the inode's earlier files, accounts' sudoers times, persistence's web scripts with the four commit-security-review
rounds that hardened them, and diff's row times, `modified_a` and `--atime`). Not in it, and on `main` after it: the
`diff-atime` feature, diff's made-and-moved files as `added`, journal `--ref` counts and the UTF-16 SQLite fix.
Commit `f5510c3ea5aaedbc5e46335c8d2fb18fcd2fd011`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook) | 1 | `tools/ci.py run`, parts one after another | 4,822 passed, 0 failed, 0 errors, 48 skipped, 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261219`'s | 610 of 610 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 191 passed each; locked and unpinned installs passed | 54 min |
| Windows 11 x64 (Ryzen 9 7940HS, 32 GB, python.org 3.13.14) | 1 | `tools/ci.py run --jobs 2`, the real `photorec_win` | 4,820 passed, 0 failed, 0 errors, 50 skipped (the same files and reasons as `stable-20261219`'s), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261219`'s | 610 of 610 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 189 passed each; both installs passed | 92 min |
| Windows 11 ARM64 (the RTX laptop) | 2 | `tools/ci.py run`, in a clean worktree at the commit, with the Postgres hash-set and network tests | 4,820 passed, 0 failed, 0 errors, 42 skipped (the same 42 as `stable-20261219`'s), 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261219`'s | 610 of 610 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 190 passed each; both installs passed | 111 min |
| Linux ARM64 (the ZGX, Ubuntu 24.04) | 2 | `tools/ci.py run --jobs 5`, in a worktree at the commit, before the tag; the tag's signature then verified there as naming that commit | 4,820 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261219`'s | 610 of 610 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 191 passed each; both installs passed | 32 min |

**Its pair** is the MCP server's `mcp-stable-20261219b` (`89c0e71`, tag object `d6c819d0`), whose tier 1 passed
against this build on macOS (7,877 passed, 39 skipped) and Windows x64 (7,829 passed, 87 skipped), 0 failed; its
record is the MCP server's `docs/stable-builds.md` (`b15d7e6`).

**Deployed** on Windows 11 x64 with its pair, with the owner's OK there (2026-12-19): both tags verified with the
release key, the locked install with hashes (the MCP server by `uv sync --frozen`), `server_info` at `f5510c3e` with
tag `mcp-stable-20261219b`, neither tree dirty, `doctor` 23 ok and 2 missing, an export verified.

**Deployed** on Windows 11 ARM64 (the RTX laptop) with its pair, on the owner's approval there (2026-12-19), after
both tier 2 runs passed (the MCP server's: 7,832 passed, 84 skipped, 0 failed): `doctor` 20 ok and 2 optional missing,
`server_info` at `f5510c3e` not dirty, an export verified. Rollback there: `stable-20261219`.

Not verified: what no run covered (the cloud commands against live accounts).

### stable-20261219: 23026cb1 (named 2026-12-19)

The sixteenth named build, asked for by the MCP server's session so agents get round r1220's server fixes, and named
with the owner's confirmation here: the rest of the MCP server's round r1218 (every group the owner chose: UDF
counts and removal times, nonzero-map's types, owner's shared notes, burns' second copies, the Windows, Hacking
Case and USB groups), round r1219's clock-verdict fix (a boot's step read as the next session's slow start, with
its two security fixes), the round-name leak fix (fe9d3b4c) and its guard, and the security fixes since
`stable-20261218b`. The first candidate, `0c50d77d`, failed one test on Windows (the Dhcp 1007 test expected a POSIX
path, found by RTX); `23026cb1` fixes the test, with no change under `cdexp/` or `frontend/`.
Commit `23026cb14047ffe9a7ee0ff7bd9b4cb443d9d888`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook) | 1 | `tools/ci.py run`, parts one after another | 4,799 passed, 0 failed, 0 errors, 48 skipped, 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261218b`'s | 610 of 610 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 191 passed each; locked and unpinned installs passed | 54 min (suite 31) |
| Windows 11 x64 (Ryzen 9 7940HS, 32 GB, python.org 3.13.14) | 1 | `tools/ci.py run --jobs 2`, the real `photorec_win` | 4,797 passed, 0 failed, 0 errors, 50 skipped (the planted-link test now skipped by the symlink probe; the rest the same), 0 ResourceWarnings | 15 reports, all met or partly met; 159 outcomes the same | 610 of 610 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 189 passed, 2 skipped each; both installs passed | 90 min |
| Windows 11 ARM64 (the RTX laptop) | 2 | `tools/ci.py run --keep 100`, tag verified, in a worktree at the tag, with the Postgres hash-set tests | 4,797 passed, 0 failed, 0 errors, 42 skipped (the planted-link test runs here now, Developer Mode on), 0 ResourceWarnings | 15 reports, all met or partly met | 610 of 610 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 190 passed each; both installs passed | 99 min |
| Linux ARM64 (the ZGX, Ubuntu 24.04) | 2 | `tools/ci.py run --jobs 5`, tag verified, in a worktree at the tag | 4,797 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261218b`'s | 610 of 610 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 191 passed each; both installs passed | 32 min |

**Its pair** is the MCP server's `mcp-stable-20261219` (`bdaac4b`, tag object `922bbcd0`), whose tier 1 passed
against this build on macOS (7,843 passed, 39 skipped) and Windows x64 (7,795 passed, 87 skipped), 0 failed; its record
is the MCP server's `docs/stable-builds.md` (`3c3f632`).

**Deployed** on Windows 11 x64 with its pair, with the owner's OK there (2026-12-19, about 11:06 PST): both tags
verified, the locked install with hashes (`requirements.lock` unchanged; the MCP server by `uv sync --frozen`), neither
tree dirty, the server started again by the first tool call with no `/mcp`, `server_info` at `23026cb1` with tag
`mcp-stable-20261219`, `doctor` 23 ok and 2 missing, an export verified.

**Deployed** on Windows 11 ARM64 (the RTX laptop) with its pair, on the owner's approval there (2026-12-19), after
both tier 2 runs passed (the MCP server's: 7,798 passed, 84 skipped, 0 failed): `doctor` 20 ok and 2 optional missing,
`server_info` at `23026cb1` not dirty, an export verified. Rollback there: `stable-20261218b`.

Not verified: what no run covered (the cloud commands against live accounts).

### stable-20261218b: 0feb6a51 (named 2026-12-18)

The fifteenth named build, asked for by the MCP server's session so agents get round r1219's server fixes, and named
with the owner's confirmation here: the GUI's file viewer and Open inside (the owner's two requests of 2026-12-18),
AWS snapshots shared with the account (D-604, with the commit security review's fix: a shared one opens by its ID
only), and more of round r1218 (Windows: `ntfs_recovery`, `ps-history`'s `likely_run`, `launched`'s `per_path`,
`usb_volume` by label; volinfo's UDF live counts, `udf-history`'s `removed`, `nonzero-map`'s `first_bytes_type`).
Commit `0feb6a516bdaa0e19b2b50a2fe1ba23adc988e0b`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook) | 1 | `tools/ci.py run`, parts one after another | 4,781 passed, 0 failed, 0 errors, 48 skipped, 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261218`'s | 610 of 610 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 191 passed each; locked and unpinned installs passed | 57 min (suite 32) |
| Windows 11 x64 (Ryzen 9 7940HS, 32 GB, python.org 3.13.14) | 1 | `tools/ci.py run --jobs 2`, the real `photorec_win` | 4,779 passed, 0 failed, 0 errors, 50 skipped (the same as `stable-20261218`'s, line for line), 0 ResourceWarnings | 15 reports, all met or partly met; 159 outcomes the same | 610 of 610 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 189 passed, 2 skipped each; both installs passed | 92 min |
| Windows 11 ARM64 (the RTX laptop) | 2 | `tools/ci.py run --keep 100`, tag verified, in a worktree at the tag, with the Postgres hash-set tests | 4,778 passed, 0 failed, 0 errors, 43 skipped, 0 ResourceWarnings | 15 reports, all met or partly met | 610 of 610 | 3.11.18, 3.12.16, 3.13.18, 3.14.10: 190 passed each; both installs passed | 109 min |
| Linux ARM64 (the ZGX, Ubuntu 24.04) | 2 | `tools/ci.py run --jobs 5`, tag verified, in a worktree at the tag | 4,779 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261218`'s | 610 of 610 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 191 passed each; both installs passed | 32 min |

**Its pair** is the MCP server's `mcp-stable-20261218b` (`d640281`, tag object `763d5d05`), whose tier 1 passed
against this build on macOS (7,819 passed, 39 skipped) and Windows x64 (7,771 passed, 87 skipped), 0 failed.
Carving is refused there unless `CDEXP_MCP_CARVE=1`.

**Deployed** on Windows 11 x64 with its pair, with the owner's confirmation there (2026-12-18, about 22:37 PST): both
tags verified, installed clean (`0.1.1.dev0+g0feb6a51`, the locked install with hashes; the MCP server by `uv sync
--frozen`), the server started again by the first tool call with no `/mcp`, `server_info` at `0feb6a51` with tag
`mcp-stable-20261218b`, neither tree dirty, `doctor` 23 ok and 2 missing, an export verified (its purpose text named
the older MCP tag by a slip in the check script, since fixed there; `server_info` gave the right one).

**Deployed** on Windows 11 ARM64 (the RTX laptop) with its pair, on the owner's approval there (2026-12-19), after
both tier 2 runs passed: the tag verified, `cdexp-stable` detached at it and clean, the locked install with hashes,
`doctor` 20 ok and 2 optional missing, `server_info` at `0feb6a51` not dirty, an export verified.

Not verified: what no run covered (the cloud commands against live accounts; the AWS shared-snapshot listing was
tested with a fake EC2 only, the test account's sign-in having expired).

### stable-20261218: 5ac6d251 (named 2026-12-18)

The fourteenth named build: the MCP server's evaluation round r1218 so far (the owner's picks: Internet Explorer's
local times by the zone in force when written, clock sessions, the unpaired USB volume's evidence, mail's store
numbers, exFAT's writer offsets, the Linux items to logins `--remote`), the rest of round r1217's chosen groups, and
the engineering review's lows since `stable-20261217` (batches 21 to 24 and more). Commit
`5ac6d2512b83b84938fce7c117160cac56497629`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook) | 1 | `tools/ci.py run`, parts one after another | 4,767 passed, 0 failed, 0 errors, 48 skipped, 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261217`'s | 596 of 596 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 191 passed each; locked and unpinned installs passed | 56 min (suite 32) |
| Windows 11 x64 (Ryzen 9 7940HS, 32 GB, python.org 3.13.14) | 1 | `tools/ci.py run --jobs 2`, the real `photorec_win` | 4,765 passed, 0 failed, 0 errors, 50 skips (one new: the runs folder's POSIX modes), 0 ResourceWarnings | 15 reports, all met or partly met; 159 outcomes the same | 596 of 596 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 189 passed, 2 skipped each (POSIX modes; the dangling-link half); both installs passed | 90 min |
| Windows 11 ARM64 (the RTX laptop) | 2 | (pending) | | | | | |
| Linux ARM64 (the ZGX, Ubuntu 24.04) | 2 | `tools/ci.py run --jobs 5`, tag verified, in a worktree at the tag | 4,765 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, all met or partly met | 596 of 596 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 191 passed each; both installs passed | 32 min |

**Its pair** is the MCP server's `mcp-stable-20261218` (`4d5836a`, tag object `f3ae9e77`), whose tier 1 passed
against this build on macOS (7,791 passed, 39 skipped) and Windows x64 (7,743 passed, 87 skipped), 0 failed.
Carving is refused there unless `CDEXP_MCP_CARVE=1`.

**Deployed** on Windows 11 x64 with its pair, with the owner's confirmation there (2026-12-18): both tags verified,
installed clean (`0.1.1.dev0+g5ac6d251`, the locked install with hashes; the MCP server by `uv sync --frozen`), the
server started again by the first tool call with no `/mcp`, `server_info` at `5ac6d251` with tag
`mcp-stable-20261218`, neither tree dirty, `doctor` 23 ok and 2 missing, an export verified.

Not verified: what no run covered (the cloud commands against live accounts).

### stable-20261217: b12eefda (named 2026-12-17)

The thirteenth named build: the MCP server's evaluation round r1217, the owner's picks (clock verdicts and
browser-history copies; mail, exFAT and diff), Codex's carve review fixes (cancellation, private staging, the private
pytest temp), the cloud panels' search box, and the engineering review's fixes since `stable-20261215b`. Commit
`b12eefda1a6254743b98f328ca20e8d0eb0698f4`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook) | 1 | `tools/ci.py run`, parts one after another | 4,727 passed, 0 failed, 0 errors, 48 skipped, 0 ResourceWarnings | 15 reports, all met or partly met, the same as the run at `98245149` | 594 of 594 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 186 passed each; locked and unpinned installs passed | 55 min (suite 32) |
| Windows 11 x64 (Ryzen 9 7940HS, 32 GB, python.org 3.13.14) | 1 | `tools/ci.py run --jobs 2`, the real `photorec_win` | 4,726 passed, 0 failed, 0 errors, skips as at `98245149` (39 lines), 0 ResourceWarnings | 15 reports, all met or partly met; 159 outcomes the same | 594 of 594 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 184 passed, 2 skipped each (POSIX modes; the dangling-link half); both installs passed | 86 min |
| Windows 11 ARM64 (the RTX laptop) | 2 | the per-commit set (Windows-sensitive tests and the changed files) | 780 passed, 0 failed, 13 skipped | | | | 464 s |
| Linux ARM64 (the ZGX, Ubuntu 24.04) | 2 | `tools/ci.py run`, tag verified | **4,715 passed, 12 failed** (below), 0 errors, 0 ResourceWarnings | 15 reports; carving not met (carve-1 and carve-2, the same cause) | 594 of 594 | 3.11 to 3.14: 186 passed each; both installs passed | 30 min |

**Linux ARM64's 12 failures** are all carve tests, from one cause in the CI tool, not the product. `ci.py` made its
runs folder with the shell's umask, Ubuntu's 0002, so it was group-writable (0775). The suite's temp is under it, and
carve refuses to stage under a folder its group can write, as it should. With the temp under a 0700 folder, the same
tests pass there at this commit (26 passed, 7 skipped). Fixed after this build: `ci.py` makes its runs folder private,
or stops before the run saying why (`c39e19e8`, `671e9a01`). Real use there is not affected: the default cache is 0700. The fix was checked
there at `ad2e1e6e` (2026-12-18): `ci.py` set the runs folder from 0775 to 0700 itself, and the whole run passed
(4,736 passed, 0 failed; validation with carving met; sweep 594 of 594; Pythons and installs). The MCP server's tier 2
of its pair passed there too (7,753 passed, 46 skipped).

**The candidate before it, `98245149`, failed tier 1 on both machines** with the same 7 failures, all three
fixed in this build: the mIRC "no UTC" note with no date (`5bba8856`), `privateroot.py` and casereport's platform
checks outside the platform layer (`7f3d560a`), and `applecompress.patch` wrapping its own wrapper when applied twice,
which read inline APFS files back empty (`b12eefda`).

**Its pair** is the MCP server's `mcp-stable-20261217` (`c526d651`, tag object `e0ae348e`), whose tier 1 passed
against this build on macOS (7,760 passed, 39 skipped) and Windows x64 (7,712 passed, 87 skipped), 0 failed; its six
Windows files passed on Windows 11 ARM64 (96 passed, 6 skipped). Carving is refused there unless
`CDEXP_MCP_CARVE=1`.

**Deployed** on Windows 11 x64 with its pair, with the owner's confirmation there (2026-12-18): both tags verified,
installed clean (`0.1.1.dev0+gb12eefda`, the locked install with hashes; the MCP server by `uv sync --frozen`), the
server started again by the first tool call with no `/mcp`, `server_info` at `b12eefda` with tag
`mcp-stable-20261217`, neither tree dirty, `doctor` 23 ok and 2 missing, an export verified.

Not verified: what no run covered (the cloud commands against live accounts).

### stable-20261215b: b94497f7 (named 2026-12-15)

The twelfth named build: the MCP server's evaluation round r1216 (the owner's picks: continuation times, the zone
label, the WebCache and Recycle Bin notes, IE copies and `--visits-once`, clock verdicts and inferred windows, carve
over the GUI API, mail store numbers) and the engineering review's fixes since `stable-20261215`. Commit
`b94497f7a18edc7c148c8328a693f61e855dd274`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --runs` on the external drive "Agent Backup" (the internal disk was under 30 GiB), dRAID maps named | 4,590 passed, 1 failed (below), 0 errors, 40 skipped, 0 ResourceWarnings | 15 reports, the same as `stable-20261215`'s | 560 of 560 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 184 passed each; locked and unpinned installs passed | 2 h 2 min |
| Windows 11 x64 (Ryzen 9 7940HS, 32 GB, python.org 3.13.14) | 1 | `tools/ci.py run --jobs 2`, Postgres given | 4,588 passed, 1 failed (below), 0 errors, skips the same 23 lines as `stable-20261215`'s, 0 ResourceWarnings | 15 reports, the same | 560 of 560 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 183 passed, 1 skipped each (a POSIX-modes test); both installs passed | 90 min |
| Linux ARM64 (the ZGX, Python 3.14.6) | 2 | `tools/ci.py run` at the tag, verified | 4,583 passed, 1 failed (the same, below), 0 errors, 0 ResourceWarnings | 15 reports, the same | 560 of 560 | 3.11.15, 3.12.3, 3.13.14, 3.14.6: 184 passed each; both installs passed | 28 min |
| Windows 11 ARM64 (the RTX laptop, run `20261216-214340-b94497f7`, 2026-12-16) | 2 | `tools/ci.py run --keep 100` at the tag (its signature good against the laptop's own signers file); Postgres not given, as agreed | 4,580 passed, 1 failed (the same, below), 0 errors, 43 skipped (the 7 Postgres hash-set tests, 3 APFS inline-file cases without Apple's lzfse library), 0 ResourceWarnings | 15 reports, the same | 560 of 560 | uv's aarch64 3.11.18, 3.12.16, 3.13.18, 3.14.10: 183 passed, 1 skipped each (a POSIX-modes test), the first such step there; both installs passed | 95 min |

**The one failure, on all four machines, is a stale test, not a defect.** `test_vhdx.py::test_parent_found_next_to_a_url_keeps_the_query`
asserted that `_describe("chain:URL?QUERY+x")` keeps `+x`. `7a05232a` (the engineering review's D-304) redacts a
signed URL's query to the end of the source on purpose, a signature holding `+` and `/`, and that commit's lane did
not run `test_vhdx.py`. The code is right; the test is corrected after the tag (`f5c9e2e4`). The owner chose to name
this commit with it (2026-12-15).

**Windows checks of this build's security changes** (Windows x64, direct probes): extracted files and their manifests
(D-301) get the private access list, at 353 and 359 characters too; folders made for them inherit the output folder's
list (made private after this build, the owner's choice). D-310's `--password-file` and `--password-stdin` work for
ASCII secrets; UTF-16 files, a byte order mark and non-ASCII standard input did not, fixed after this build
(`27ae1f40`). Windows 11 ARM64's per-commit set passed at this commit (753 passed, 0 failed).

**Carving over the API is in this build with open gaps** (Codex's review, 20261215T2337Z, needs changes): PhotoRec
cannot be cancelled while it runs, and its files and the input copy are written by path between the folder checks.
Only the local GUI client reaches cdexp's carve route; the MCP pair refuses carving unless `CDEXP_MCP_CARVE=1`.
The fixes (cancellation, a private staging folder, free space and an output cap) come in a later build.

**Its pair** is the MCP server's `mcp-stable-20261215b` (`94bea7d0`), whose tier 1 passed against this build on macOS
(7,730 passed, 39 skipped) and Windows x64 (7,682 passed, 87 skipped, its live PhotoRec test run); carving refused
there unless `CDEXP_MCP_CARVE=1`.

**Deployed** on Windows 11 x64 with its pair, with the owner's confirmation there (2026-12-16): both tags verified,
installed clean (`0.1.1.dev0+gb94497f7`), the running server stopped by its executable's path and started again on the
new pair at the first tool call with no `/mcp` (the procedure above, as written), `doctor` 23 ok and 2 missing,
`server_info` at `b94497f7` with tag `mcp-stable-20261215b`, not dirty, an export verified. **Deployed** on Linux ARM64
(the ZGX) with its pair, with the owner's confirmation there (2026-12-16), its export check passed.

Not verified: what no run covered (the cloud commands against live accounts).

### stable-20261215: b5d092d2 (named 2026-12-15)

The eleventh named build: the MCP server's round r1215 fixes, the claims audit's, and two new tier-1 steps. Commit
`b5d092d2f50ec0548a70d7d8cbe32801912ad555`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Pythons and install | Time |
|---|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run --runs` on the external drive "Agent Backup" (the internal disk was under 30 GiB), dRAID maps named | 4,540 passed, 1 failed (below), 0 errors, 39 skipped, 0 ResourceWarnings | 15 reports, all met or partly met | 560 of 560 | 3.11.16, 3.12.9, 3.13.2, 3.14.9: 183 passed each; locked and unpinned installs passed | 3 h 18 min |
| Windows 11 x64 (Ryzen 9 7940HS, 32 GB, python.org 3.13.14) | 1 | `tools/ci.py run --jobs 2`, Postgres given; the suite rerun alone after the first run's parts 1-2 were stopped by its RAM guard (the shared WSL VM grew) | 4,538 passed, 0 failed, 0 errors, 42 skipped (the same 23 lines as `stable-20261214b`'s), 0 ResourceWarnings | 15 reports, the same | 560 of 560 | 3.11.18, 3.12.10, 3.13.14, 3.14.6: 182 passed, 1 skipped each; both installs passed | 42 min (suite rerun) |

| Linux ARM64 (the ZGX, Python 3.14.6) | 2 | `tools/ci.py run --jobs 5` at the tag, verified against its own signers file | 4,533 passed, 0 failed, 0 errors, 0 ResourceWarnings | 15 reports, the same | 560 of 560 | 3.14.6: 183 passed; 3.11.15, 3.12.3, 3.13.14: 182 passed, 1 failed (below); both installs passed | 30 min |

| Windows 11 ARM64 (the RTX laptop) | 2 | `tools/ci.py run --keep 100 --skip pythons` at the tag, verified against its own signers file (Python 3.13 only there) | 4,539 passed, 0 failed, 0 errors, 34 skipped (the same set as `stable-20261214b`'s), 0 ResourceWarnings | 15 reports, the same | 560 of 560 | `pythons` left out; both installs passed (the locked one needed no source build on ARM64) | 65 min |

**Linux's `pythons` failure**, on 3.11-3.13 only: `test_a_name_longer_than_the_examiners_file_system_takes_is_
shortened_and_kept_apart[True]`. Checking Windows' 255 UTF-16 units on ext4 makes a name ext4 will not stat, and
`Path.exists()` raises that error on 3.11-3.13 where 3.14 returns False. A Linux or macOS export does not take
Windows' rules, so a real export there does not reach it; fixed after this build (c9978737). The new step found it;
the Mac's own `pythons` runs did not (APFS took the stat).

**The Mac's one failure** is `test_windows_platform`'s hole-punch test: the drive's APFS volume keeps the gaps a seek
leaves sparse, so there is nothing to punch. It passed on the internal disk at 131d72eb; the test now skips on such a
volume (90d56d2c, after this build).

**What it carries since `stable-20261214b`:** `ls`, `tree` and `find` write a file with `-o`; a BOM on CSV files
written with `-o` (Excel); an archive name's drive letter only before a separator; names in every script tested;
`grep` progress and cancel; STORE#IDENTIFIER with a long store path; forte-agent's note naming no answer key;
`--collapse` folding "message repeated" (which does not fire on real logs in this build: fixed in c24ae209, after
it); `--clock-corrected` on `evtx` and `prefetch`; the claims audit's fixes (install hints, the extras table, every
doc example parsed, PowerShell's encoding, the tested platforms said); `tools/ci.py`'s `pythons` and `install` steps
and its free-space floor on the run's disk.

**Its pair** is the MCP server's `mcp-stable-20261215` (`8a16e098`), whose tier 1 passed against this build on macOS and
Windows x64; it carries the engineering review's MCP fixes and the display form.

**Deployed** on Windows 11 x64 with its pair, with the owner's confirmation there (2026-12-15): both tags verified,
installed clean (`0.1.1.dev0+gb5d092d2`), `doctor` 23 ok and 2 missing, `server_info` at `b5d092d2` with tag
`mcp-stable-20261215`, not dirty, an export verified. **Deployed** on Windows 11 ARM64 (the RTX laptop) the same way,
with the owner's confirmation there (2026-12-15), after both its tier 2 runs: installed from the hashed lock, `doctor`
exit 0 (20 ok, 2 missing optional), `server_info` at `b5d092d2`, not dirty, an export verified.

Not verified: what no run covered (the cloud commands against live accounts).

### stable-20261214b: 131d72eb (named 2026-12-14)

The tenth named build, for one fix: **every named build before it fails on Python 3.11**, which they all claimed to
support. Two f-strings (`vmdk.py` since 2026-10-23, `evtx.py` since 2026-11-04) were syntax errors there, so every
command opening an image failed; and values written after options (`cdexp evtx IMG --id 1 /a.evtx`, `cdexp zone IMG
-v 0 UTC`) were refused. Found by a deploy to the owner's work Mac (2026-12-03, six Pythons); no fleet machine runs
3.11 (they run 3.13 and 3.14). It also refuses Python 3.15 at install until dissect.cstruct releases its fix. Commit
`131d72eb4287a1c8df7f20321f8ab7e04b5c716a`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Time |
|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.9) | 1 | `tools/ci.py run` at `131d72eb`, dRAID maps named; the minimum-Python guard ran with uv's 3.11.16 | 4,520 passed, 0 failed, 0 errors, 39 skipped (as `stable-20261214`'s), 0 ResourceWarnings | 15 reports, the same | 560 of 560 | 55 min |
| Windows 11 x64 (Ryzen 9 7940HS, 32 GB, python.org 3.13.14) | 1 | `tools/ci.py run --jobs 2` at `131d72eb`, Postgres given; the guard ran with uv's 3.11.18 | 4,517 passed, 0 failed, 0 errors, 42 skipped (the same 23 lines as `stable-20261214`'s), 0 ResourceWarnings | 15 reports, the same | 560 of 560 | 57.7 min |
| Windows 11 ARM64 (the RTX laptop) | per-commit set | the Windows-sensitive tests and `test_cli` at `131d72eb` (no 3.11 there: the guard skipped) | 695 passed, 0 failed, 11 skipped | | | 452 s |
| Linux ARM64 (the ZGX, Python 3.14.6) | 2 | `tools/ci.py run --jobs 5` at the tag, verified against its own signers file; the guard ran with uv's 3.11.15 (installed with the owner's confirmation there) | 4,512 passed, 0 failed, 0 errors, 47 skipped (the same set as `stable-20261214`'s), 0 ResourceWarnings | 15 reports, the same | 560 of 560 | 18.8 min |

On Python 3.11.16 itself (uv's, from the hashed locks), before the commit: the black-box tests 161 passed;
`test_cli`, `test_evtx`, `test_vmdk` and `test_vmdk_esxi` 83 passed; every command's `--help` parsed. No whole suite
has run on 3.11, and nothing on 3.12 (TODO; the owner chose a Python-version step for each stable, 2026-12-14).

**Its pair** is the MCP server's `mcp-stable-20261214b` (`3218f4d9`, the same server code as `mcp-stable-20261214`),
whose tier 1 passed against this build on macOS and Windows x64. **Deployed** on Windows 11 x64 with its pair, with
the owner's confirmation there (2026-12-14): both tags verified, installed from the hashed lock, the tree clean
(`0.1.1.dev0+g131d72eb`), `doctor` exit 0 (23 ok, 2 missing: aws and the dRAID maps), `server_info` at `131d72eb` with
tag `mcp-stable-20261214b`, not dirty, an export verified. **Deployed** on Linux ARM64 (the ZGX) the same way, with
the owner's confirmation there: both tags verified, `requirements.lock` unchanged, installed (`0.1.1.dev0+g131d72eb`,
Python 3.14.6), `doctor` 23 ok and 2 missing (the aws and gcloud CLIs) with the dRAID maps found, `server_info` at
`131d72eb` with tag `mcp-stable-20261214b`, not dirty, an export verified 2 of 2 (SHA-256 and SHA-384, folders 0700
and files 0600).

Not verified: what no run covered (the cloud commands against live accounts).

### stable-20261214: 12cb3eec (named 2026-12-14)

The ninth named build: the fixes of the MCP server's eval round r1214, PST high encryption, and a GUI fix found by
this build's own tier 1. Commit `12cb3eecaad3c0558f9cbc2edd1546381434d3b6`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Time |
|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.2) | 1 | `tools/ci.py run` at `a5b04b7e`, dRAID maps named; `12cb3eec` differs from it only in `tests/test_vhdx.py` | 4,517 passed, 1 failed (that test, below), 0 errors, 39 skipped, 0 ResourceWarnings | 15 reports, the same as `stable-20261213b`'s | 560 of 560 | 83 min |
| Windows 11 x64 (Ryzen 9 7940HS, 32 GB, python.org 3.13.14) | 1 | `tools/ci.py run --jobs 2` at `12cb3eec`, Postgres given | 4,515 passed, 0 failed, 0 errors, 42 skipped (the same 23 lines as `stable-20261213b`'s), 0 ResourceWarnings | 15 reports, the same | 560 of 560 | 58.1 min |
| Windows 11 ARM64 (the RTX laptop) | per-commit set | the Windows-sensitive tests and `test_vhdx` at `12cb3eec` | 753 passed, 0 failed, 10 skipped | | | 480 s |
| Windows 11 ARM64 (the RTX laptop) | 2 | `tools/ci.py run --keep 100` at the tag, verified against its own signers file; Postgres, PhotoRec, network tests, the cached NIST carving images and dRAID maps given | 4,517 passed, 0 failed, 0 errors, 33 skipped (the same reasons as `stable-20261213b`'s), 0 ResourceWarnings | 15 reports, the same | 560 of 560 | 65 min |
| Linux ARM64 (the ZGX, Python 3.14.6) | 2 | `tools/ci.py run --jobs 5` at the tag, verified against its own signers file | 4,510 passed, 0 failed, 0 errors, 47 skipped (the same set as `stable-20261213b`'s), 0 ResourceWarnings | 15 reports, the same | 560 of 560 | 18.9 min |

**The Mac's one failure** is `test_vhdx`'s parents test, which still asked for a path with a space to be refused:
`a5b04b7e` (below) let a plain space through, and its lane ran `test_ldm` and `test_gui` but not `test_vhdx`.
`12cb3eec` changes only that test, which passed there in its lane, on Windows ARM64 and in Windows x64's run.

**How `a5b04b7e` was found:** the Mac's first tier 1 at `e4790b1d` ran short of disk (its first suite part stopped by
the free-space watcher). Run again with its temp on the external drive "Agent Backup", the GUI refused the
multi-disk sources of `test_ldm` and `test_spaces`, whose paths now had a space in them. Windows x64's first two runs
(at `e4790b1d` and `a5b04b7e`) were stopped by its RAM guard when the shared WSL machine there grew by about 3 GB;
neither is counted. Its suite-only run at `e4790b1d` passed 4,514 with the same 42 skips.

**What it carries since `stable-20261213b`:** PST version 23's node B-tree (`7bf030f3`) and high (cyclic)
encryption, decoded within the scan's budgets (`e6af7dc4`, `e2dddb87`); `mail --message` keeping the store's other
messages (`5360b1aa`) and naming one store's message as `STORE#IDENTIFIER` (`80553f2e`, feature
`mail-message-store`); `text-logs --collapse` folding lines that differ only in a port or counter, never an address
(`4b189472`, `6c491bb5`); `clock-changes` inferring the steps back no change logged from a log's own record order,
and naming the logged set-back that explains one (`1f082e16` to `016d8cbc`); `ls` on ext giving no ref to deleted
names that share an inode (`0a01f1ac`); the GUI opening multi-disk sources whose paths have spaces (`a5b04b7e`);
`ci.py` stopping a GUI sweep silent for 20 minutes (`ae774071`); Python 3.11 or later (`cde84f0c`); the docs site's
build tools' advisories cleared (`fcf4494f`).

**Its pair** is the MCP server's `mcp-stable-20261214` (`3218f4d9`), whose tier 1 passed against this build on
macOS and Windows x64.

**Deployed** on Windows 11 x64 with its pair, with the owner's confirmation there (2026-12-14): both tags verified,
installed from the hashed lock, the tree clean (`0.1.1.dev0+g12cb3eec`), `doctor` exit 0 (23 ok, 2 missing: aws and
the dRAID maps), `server_info` at `12cb3eec` with tag `mcp-stable-20261214`, not dirty, an export verified.
**Deployed** on Linux ARM64 (the ZGX) the same way, with the owner's confirmation there: both tags verified, the
lock's only changes (`requires-python >=3.11`, pycparser's marker) no effect on its Python 3.14.6, installed
(`0.1.1.dev0+g12cb3eec`), `doctor` 23 ok and 2 missing (the aws and gcloud CLIs) with the dRAID maps found,
`server_info` at `12cb3eec` with tag `mcp-stable-20261214`, not dirty, an export verified 2 of 2 (SHA-256 and SHA-384,
folders 0700 and files 0600).
**Deployed** on Windows 11 ARM64 (the RTX laptop) after its tier 2, with the owner's confirmation there: the tag
verified, installed with `--require-hashes`, the checkout clean at the tag, `doctor` exit 0 (20 ok, 2 optional
missing), `server_info` at `12cb3eec`, not dirty, an export verified (SHA-256). So it is live on all three of the
other machines.
**Deployed** on this Mac's MCP registration with the owner's confirmation (2026-12-14), from `stable-20261204b`: both
tags verified, installed with `--require-hashes` (`pip check` clean, `0.1.1.dev0+g12cb3eec`), `doctor` exit 0 (22 ok,
2 missing: unrar and the dRAID maps; 1 warning: that venv's Python 3.13.2 is older than the 3.13.6 `doctor` asks for,
for `tarfile`'s fixes), `server_info` at `12cb3eec` with tag `mcp-stable-20261214`, not dirty. So the whole fleet runs
this pair.
Its venv was then rebuilt on Python 3.13.9 (MacPorts) by the owner's choice, from the same lock with
`--require-hashes` (`pip check` clean): `doctor` 23 ok, 2 missing, 0 warnings, and `server_info` the same.

Not verified: what no run covered (the cloud commands against live accounts).

### stable-20261213b: 04bf731d (named 2026-12-13)

The eighth named build, for one fix: **every named build before it drops the live messages of every PST and OST
`mail` reads with libpff** (from f7d61f42, 2026-11-11: each message carries a `note` field, and the reader took each
message for a note of its own; a store's messages came back as that many `None` notes, and only those recovered from
its unused space were listed). Found on a real PST Outlook made on Windows 11. Treat a "no live mail" finding from a
PST or OST on `stable-20261204` to `stable-20261213` as unreliable. Commit
`04bf731db53c68dd483b4140fb55ad6607e10074`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Time |
|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.2) | 1 | `tools/ci.py run` at `04bf731d`, dRAID maps named; the sweep rerun alone (`--skip suite,validation,docs`) after the first run's sweep hung | 4,510 passed, 0 failed, 0 errors, 39 skipped, 0 ResourceWarnings | 15 reports, passed | 560 of 560 (the rerun) | suite 33 min, sweep 10 min |
| Windows 11 x64 (Ryzen 9 7940HS, 32 GB, python.org 3.13.14) | 1 | `tools/ci.py run --jobs 5` at `04bf731d`, Postgres given | 4,507 passed, 0 failed, 0 errors, 42 skipped, 0 ResourceWarnings | 15 reports, the same as `stable-20261213`'s | 560 of 560 | 35.6 min |
| Windows 11 ARM64 (the RTX laptop) | 2 | `tools/ci.py run --keep 100` at the tag, verified against its own signers file; Postgres, PhotoRec, network tests, the NIST carving images (1.8 GB, the owner's approval there) and dRAID maps given | 4,509 passed, 0 failed, 0 errors, 33 skipped, 0 ResourceWarnings | 15 reports, the same as `stable-20261213`'s | 560 of 560 | 65 min |
| Linux ARM64 (the ZGX, Python 3.14.6) | 2 | `tools/ci.py run --jobs 5`, tag verified against its own signers file, run unasked when the tag appeared | 4,502 passed, 0 failed, 0 errors, 47 skipped, 0 ResourceWarnings | 15 reports, the same as `stable-20261213`'s | 560 of 560 | 19 min |

Linux's 47 skips are its 46 of `stable-20261213` and the real version 23 PST's test (its file kept on the Mac). Windows
ARM64's 33 are its 32 of `stable-20261213` and the same PST test; its 7 NIST carving tests ran.

**The Mac's first sweep hung** after its `recycle_bin` step, at both window sizes, for about seven hours: the
browsers idle and Playwright waiting on them, its 30-second timeouts never firing. Stopped, the sweep run again alone
at the same commit passed 560 of 560, as Windows x64's did; not seen before, not understood, left in TODO. Windows
x64's one new skip is the real version 23 PST's test, whose file is kept on the Mac (it holds an account's address);
it ran and passed on the Mac.

**What it carries since `stable-20261213`:** the mail fix above and PST version 23's encoded unused space
(`04bf731d`); `search-index` on Windows 11's `Windows.db` (not yet checked on a real Windows 11 index: one on the
Windows ARM64 laptop could not be copied for it); `carve --free-only`; `diff-root`'s `images=1` for the MCP server;
the GUI's Forté Agent menu item; the CLI docs' JSON keys named.

**Its pair** is the MCP server's `mcp-stable-20261213b` (`514bab7`). **Deployed** on Linux ARM64 (the ZGX) with the
owner's confirmation there (2026-12-14): both tags verified, no lock changes, installed (`0.1.1.dev0+g04bf731d`),
`doctor` 23 ok and 2 missing (the aws and gcloud CLIs) with the dRAID maps found, `server_info` at `04bf731d` with tag
`mcp-stable-20261213b`, neither dirty, an export verified 2 of 2 (SHA-256 and SHA-384, folders 0700 and files 0600).
**Deployed** on Windows 11 x64 the same way, with the owner's confirmation there: the tag verified again, installed
from the hashed lock, the tree clean, `doctor` exit 0 (23 ok, 2 missing: aws and OpenZFS), `server_info` at `04bf731d`
with tag `mcp-stable-20261213b`, an export verified. **Deployed** on Windows 11 ARM64 (the RTX laptop) after its
tier 2, with the owner's confirmation there: the tag verified, installed with `--require-hashes`, `doctor` exit 0 (20
ok, 2 optional missing), `server_info` at `04bf731d`, not dirty, an export verified (SHA-256). So the PST/OST fix is
live on all three of the other machines.

Not verified: what no run covered (the cloud commands against live accounts).

### stable-20261213: 126445a5 (named 2026-12-13)

The seventh named build: every ask of the MCP server's eval round r1212, paired by the owner's choice with an
mcp-stable. Commit `126445a53b3419d1e260db885c7fb9ae2ef1a7e1`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Time |
|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.2) | 1 | `tools/ci.py run` at `126445a5`, dRAID maps named (`CDEXP_ZFS_DRAID_MAPS`) | 4,500 passed, 0 failed, 0 errors, 39 skipped, 0 ResourceWarnings | 15 reports, all met or partly met, the same as the last run | 558 of 558 | 45 min (suite parts 33 min) |
| Windows 11 x64 (Ryzen 9 7940HS, 32 GB, python.org 3.13.14) | 1 | `tools/ci.py run --jobs 5` at `126445a5`, Postgres given | 4,498 passed, 0 failed, 0 errors, 41 skipped, 0 ResourceWarnings | 15 reports, the same as `stable-20261212`'s | 558 of 558 | 36.6 min |
| Windows 11 ARM64 (the RTX laptop) | 2 | `tools/ci.py run --keep 100` at `126445a5`, tag verified against its own signers file; Postgres, PhotoRec, network data and dRAID maps given | 4,500 passed, 0 failed, 0 errors, 32 skipped, 0 ResourceWarnings | 15 reports, the same as `stable-20261212`'s | 558 of 558 | 71 min |
| Linux ARM64 (the ZGX, Python 3.14.6) | 2 | `tools/ci.py run --jobs 5`, tag verified against its own signers file, run unasked when the tag appeared | 4,493 passed, 0 failed, 0 errors, 46 skipped, 0 ResourceWarnings | 15 reports, the same as `stable-20261212`'s | 558 of 558 | 20 min |

The Mac's 39 skips are the same count as `stable-20261212`'s. Windows x64's 41 were compared reason by reason with
`stable-20261212`'s by its own script: 41 and 41, 22 reasons and 22, nothing new or gone; only the dRAID skip's wording
changed (`ab0effb1`: they skip only where no OpenZFS maps can be found). Windows ARM64's 32 are the same 32 reasons as
`stable-20261212`'s. Linux's 46 are its 54 of `stable-20261212` less the 8 dRAID pool tests, which now run there
unaided (the maps found in its own OpenZFS, no `CDEXP_*` set). The per-commit set passed on Windows ARM64 for
every commit since `stable-20261212`, the last at `126445a5` (726 passed, 0 failed).

**What it carries since `stable-20261212`** (all from round r1212 unless said):

- **ext-deleted**: `--exclude GLOB`, `--no-earlier-files`, and each inode's `earlier_files_count`.
- **clock-changes**: one change both logs logged named in each row's `also_in` (both rows kept, after its commit
  security review), `summary.changes_distinct`, and `summary.affected_windows`.
- **packages**: a `state now` row for each package the logs show that is not installed now.
- **persistence on Linux**: an enabled package unit read by its link (the row the link's, scope `package` only in the
  packages' folders, after its review), and a `checked:` note.
- **system on Linux**: distribution, host name, zone, kernels, boots and install clues (kernel logs capped in number,
  bytes and boots kept, after three reviews).
- **webapps**: packaged applications, removed ones, and the web server's and PHP's versions.
- **mail**: Outlook Express's `from_owner` from the user's accounts in NTUSER.DAT.
- **text-logs**: the identity a chat client was set up with (`summary.chat_identities`).
- Earlier in the period: RTF bodies of carved PST messages, recovered mail identifiers, prefetch's volume match,
  pcap's user agents, diff's FAT and exFAT move note, ext slack and inode notes, Control Panel names, CDBURN.

**Its pair** is the MCP server's `mcp-stable-20261213` (`da45328`). **Deployed** on Linux ARM64 (the ZGX) with the
owner's confirmation there (2026-12-13): both tags verified with the release key, no lock changes, installed
(`0.1.1.dev0+g126445a5`), `doctor` 23 ok and 2 missing (the aws and gcloud CLIs) with the dRAID maps found in
`zfs.ko.zst`, `server_info` at `126445a5` with tag `mcp-stable-20261213`, neither dirty, an export verified 2 of 2
(SHA-256 and SHA-384, folders 0700 and files 0600). **Deployed** on Windows 11 x64 the same way, with the owner's
confirmation there (2026-12-13): the tag verified again, installed from the hashed lock (`0.1.1.dev0+g126445a5`),
the tree clean, `doctor` exit 0 (23 ok, 2 missing: aws and OpenZFS), `server_info` at `126445a5` with tag
`mcp-stable-20261213`, neither dirty, an export verified (SHA-256 and SHA-384 as on earlier deploys).

Not verified: what no run covered (the cloud commands against live accounts).

### stable-20261212: d6a6b10d (named 2026-12-12)

The sixth named build: ZFS dRAID (its maps read from an installed OpenZFS), `--timestamp` with `--seal`, SHA-384 in
PostgreSQL hash sets, `system --against`, recycle-bin's `other_names`, and the CI tool's pruning fixed. Commit
`d6a6b10d39ac51b722b241d98a51dc48e797e0f9`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Time |
|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.2) | 1 | `tools/ci.py run` at `b3f0a4d4`, dRAID maps named (`CDEXP_ZFS_DRAID_MAPS`) | 4,476 passed, 0 failed, 0 errors, 39 skipped, 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261211b`'s run | 536 of 536 | 43.1 min |
| Windows 11 x64 (Ryzen 9 7940HS, 32 GB, python.org 3.13.14) | 1 | `tools/ci.py run --jobs 5` at `d6a6b10d`, a new --runs folder | 4,475 passed, 0 failed, 0 errors, 41 skipped, 0 ResourceWarnings | 15 of 15 met (nothing earlier in the new folder to compare with) | 536 of 536 | 38.6 min |
| Windows 11 ARM64 (the RTX laptop) | 2 | `tools/ci.py run --keep 100`, tag verified against its own signers file; Postgres, network data and dRAID maps given | 4,477 passed, 0 failed, 0 errors, 32 skipped, 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261211b`'s run | 536 of 536 | 66 min |
| Linux ARM64 (the ZGX, Python 3.14.6) | 2 | `tools/ci.py run --jobs 5`, tag verified against its own signers file | 4,462 passed, 0 failed, 0 errors, 54 skipped, 0 ResourceWarnings | 15 reports, the same as `stable-20261211b`'s (carving partly met: CFReDS not fetched in this environment) | 536 of 536 | 18.2 min |

Linux's 54 skips are its 46 of `stable-20261211b` and the 8 dRAID pool tests: their condition at this build asked
only whether `CDEXP_ZFS_DRAID_MAPS` was set, though cdexp finds that machine's maps unaided (in the kernel's
`zfs.ko.zst`). Changed after this build (`ab0effb1`): they skip only where no maps can be found.

**The Mac's run was at `b3f0a4d4`**, the candidate before this one. `d6a6b10d` differs from it only in `tools/ci.py`
and `tests/test_ci.py`, the pruning fix below; Windows x64 ran `d6a6b10d` itself. The Mac's 39 skips are
`stable-20261211b`'s 37 and two more Postgres cases (no test database named there). Windows x64's 41 are its 33 of
`stable-20261211b`, compared reason by reason, and the 8 dRAID pool tests, which skip with no OpenZFS to read the maps
from (expected there).

**The candidate before it:** `b3f0a4d4`. Windows x64's suite passed (4,474, 0 failed), but `tools/ci.py` pruned every
folder under `--runs` by name, not only its own runs, and that machine's other folders sorted after the dated ones: the
run just made was deleted before its verdict was printed (as `stable-20261211`'s run had been the day before). Fixed
in `d6a6b10d`: only folders named as runs and holding a `summary.json` are pruned, never the current one.

**What it carries since `stable-20261211b`:**

- **ZFS dRAID**: read, with up to its parity count of children missing. Its permutation maps are OpenZFS's (CDDL), so
  cdexp ships none: it finds the table in the installed OpenZFS's `libzpool` or `zfs.ko` (or the file
  `CDEXP_ZFS_DRAID_MAPS` names), and uses a map only when it regenerates to its checksum. Checked on OpenZFS 2.2.2
  (the VM's library) and 2.4.1 (the ZGX's own `zfs.ko.zst`, found unaided); `doctor` says where the maps are.
- **`--timestamp` with `--seal`** on `cp`, `collect`, the `preserve` commands and `case close`.
- **SHA-384 in PostgreSQL hash sets**; a table an older build imported reads as before.
- **`system --against LABEL`**: the installed programs against a shadow copy (added, removed, changed, by Uninstall
  key; a key held twice never matched). On the Data Leakage PC: Eraser 6.2 added just after 1@vss1, iCloud removed.
- **recycle-bin `other_names`**: a recycled file's names outside the bin while it lay there, from the journal's paths
  at the time. On the Data Leakage PC 9 of 16 items stood in Desktop/temp, renamed by a wiper.
- **Security**: a refused private key's message is fixed text (verified by the Codex lead, with an injected-exception
  test); `image_keyfile`'s consenting end-to-end run passed on macOS (verified, scoped to MCP `e5c5bf0` / this build's
  code: the approved unlock, `saved: false` and the indexed file observed; the zero marker counts in its stderr and case
  record are attested and not independently rechecked, the run's working folder having been removed).
- Windows: gcloud with `-S`, on the PATH's Python where the SDK bundles none (ARM64); `az` on ARM64 checked.

**Its pair** is the MCP server's `mcp-stable-20261212` (`d639f63`), signed with the same release key; its tier 1:
macOS 7,291 and Windows x64 7,243 passed, 0 failed. **Deployed** on Windows 11 x64 with the owner's confirmation there
(2026-12-12): tags verified, installed from the hashed lock (`0.1.1.dev0+gd6a6b10d`), `doctor` exit 0 (its new line
says no OpenZFS dRAID maps there, as expected), `server_info` at `d6a6b10d` with tag `mcp-stable-20261212`, neither
dirty, an export verified (SHA-256 and SHA-384). **Deployed** on Linux ARM64 (the ZGX) the same way, with the owner's
confirmation there: `doctor`'s dRAID line found the 254 maps in the kernel's own `zfs.ko.zst`, `server_info` at
`d6a6b10d` with tag `mcp-stable-20261212`, neither dirty, an export verified 2 of 2. **Deployed** on Windows 11
ARM64 (RTX) too, with the owner's confirmation there: tags verified, `doctor` exit 0 (no OpenZFS dRAID maps there, as
expected without a named copy), `server_info` at `d6a6b10d` with tag `mcp-stable-20261212`, neither dirty, an export
verified. The pair runs on all three machines.

**Open at this build:** OpenZFS on OS X, FreeBSD and x64 builds not yet tried for dRAID's maps. Not verified by any run:
ZFS pools other than those made for the tests; a signed or packaged build. (The cloud commands against live accounts
on Windows: a read-only check on x64 passed at this build, 2026-12-12, the owner signing in: `azure tenants`, `azure
disks`, `azure open` of a snapshot for 30 minutes, `info`, `ls`, `cat`, `azure close` revoking the SAS, `gcp
projects`, `gcp disks`; no SAS signature in any output; nothing created. Preserving was not run.))

### stable-20261211b: 14dd905b (named 2026-12-11)

The fifth named build: the signed evidence seal, `crypto-inventory`, the post-quantum release signature, every ZFS
checksum, RAID-Z3, and the Azure and Google Cloud commands on Windows. Commit
`14dd905bd71ea39bdb330954204130eac40b9327`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Time |
|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.2) | 1 | `tools/ci.py run`, parts one after another | 4,449 passed, 0 failed, 0 errors, 37 skipped, 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261211`'s run | 536 of 536 | 44.2 min |
| Windows 11 x64 (Ryzen 9 7940HS, 32 GB, python.org 3.13.14) | 1 | `tools/ci.py run --jobs 5` | 4,453 passed, 0 failed, 0 errors, 33 skipped, 0 ResourceWarnings | 15 of 15 met, the same as the 5c66cea5 run (159 outcomes) | 536 of 536 | 31.6 min |
| Windows 11 ARM64 (the RTX laptop) | 2 | `tools/ci.py run`, tag verified against its own signers file | 4,447 passed, 0 failed, 0 errors, 32 skipped, 0 ResourceWarnings | 15 reports, all met or partly met, the same as `stable-20261211`'s run | 536 of 536 | 66 min |
| Linux ARM64 (the ZGX, Python 3.14.6) | 2 | `tools/ci.py run --jobs 5`, tag verified | 4,440 passed, 0 failed, 0 errors, 46 skipped, 0 ResourceWarnings | 15 reports, the same as `stable-20261211`'s (carving partly met: the CFReDS images not fetched in this environment) | 536 of 536 | 18.2 min |

The Mac's 37 skips are the same count as at `stable-20261211`: Windows-only cases (9), no Postgres named here (5),
data fetched over the network or kept elsewhere (AFF4, L01, AD1, FTK, AWS, Microsoft's cab: 19, in 8 lines of the log), unrar
not installed here (2), and one volume being enough (2). Windows x64's 33 skips are the same as at 5c66cea5's run,
compared reason by reason there; that run's list is kept on that machine for the next comparison. Windows ARM64's
32 and Linux ARM64's 46 are the same counts and reasons as at `stable-20261211`. Linux ran it in the plain tier-2
environment; with the network data and a Postgres server (the owner's gap work, the same day) 26 of its 46 run there
and pass (docs/platforms.md).

**The candidates before it:** `5436751b` (the Mac's run: `seal` had no page on the docs site, its section filed
under the wrong heading of cli.md; fixed in `722a7a8e`) and `5c66cea5` (x64's run: tsp.py's SHA-2 digest call not
listed in `test_legacy_hashes.py`, whose lane had not run there; fixed in `14dd905b`, with a test holding tsp's
digests to SHA-2). Neither was named. Windows ARM64's per-commit set passed both.

**What it carries since `stable-20261211`:**

- **The evidence seal** (`cdexp seal`, `--seal` on `cp`, `collect`, the `preserve` commands and `case close`):
  ML-DSA-87 and Ed25519 together over a canonical statement; the key encrypted under a passphrase; an RFC 3161
  timestamp only when asked, with the authority's chain checked given its roots. The seal's name is reserved in
  export folders.
- **`crypto-inventory`**: certificates, private key types, SSH, nginx and Apache TLS settings (with includes and
  links, bounded), disk encryption, Windows certificate stores; each classed by what breaks it.
- **The ML-DSA-87 release signature** beside Ed25519, required from 0.1.1 (`release/pq-signers.json`).
- **ZFS**: Skein and Edon-R checksums computed (cdexp's own Python, as BLAKE3); RAID-Z3 with up to three disks
  missing; a deduplicated dataset checked.
- **Windows**: `az` and `gcloud` run through their own Python entry points, never their batch files; gcloud on the
  Python `gcloud.cmd` would choose where the SDK bundles none (ARM64).
- `tools/ci.py`'s validation compare takes only an earlier run that finished its validation.
- Docs: the README's ZFS lines, a section on hashes, seals and post-quantum cryptography, credits for the ZFS
  sources and the cryptography standards, and a Seals section in docs/forensics/evidence-handling.md.

**Checked on real installs, outside the suite:** `doctor` and `az version` / `gcloud version` through cdexp on Windows
11 x64 (Azure CLI 2.94.1, Cloud SDK 595.0.0) and ARM64 (Azure CLI 2.94.1, x64 under emulation; Cloud SDK 594.0.1,
on the PATH's Python), no account signed in.

**Its pair** is the MCP server's `mcp-stable-20261211d` (`0beafbc`), named after the Codex lead verified MCP
`2a269b9` (its range export refuses cdexp's seal names) and `adc7737` (`image_keyfile`, as implemented; its
end-to-end run waits on the owner). **Deployed:** on the Windows ARM64 laptop, with the owner's confirmation there
(2026-12-12): both tags verified, `doctor` exit 0, the MCP server's build `14dd905b` with tag
`mcp-stable-20261211d`, neither dirty; an export there verified.

**Open at this build:** dRAID is not read. Not verified by any run: the cloud commands against live accounts on
Windows (a read-only Azure and Google Cloud check on x64 is planned, the owner signing in); ZFS pools other than those
made on Ubuntu's OpenZFS 2.2.2 for the tests; a signed or packaged build.

### stable-20261211: 2f96828c (named 2026-12-11)

The fourth named build: the post-quantum evidence review's fixes, SHA-384 beside SHA-256, and ZFS read whole
(datasets, RAID-Z, mirrors, stripes, clones, native encryption, earlier pool states, history, extended attributes).
Commit `2f96828c3a7c5e182abf3f524c139cec81c4dd83`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Time |
|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.2) | 1 | `tools/ci.py run`, parts one after another | 4,405 passed, 0 failed, 0 errors, 37 skipped, 0 ResourceWarnings | 15 reports, all met or partly met, as the 46a7f579 run | 536 of 536 | 38.6 min |
| Windows 11 x64 (Ryzen 9 7940HS, 32 GB, python.org 3.13.14) | 1 | `tools/ci.py run --jobs 5` | 4,409 passed, 0 failed, 0 errors, 33 skipped, 0 ResourceWarnings | 15 of 15 met | 536 of 536 | 34.3 min |
| Windows 11 ARM64 (the RTX laptop) | 2 | `tools/ci.py run`, tag verified | 4,403 passed, 0 failed, 0 errors, 32 skipped, 0 ResourceWarnings | 15 reports, all met or partly met | 536 of 536 | 62 min |
| Linux ARM64 (the ZGX, Python 3.14.6) | 2 | `tools/ci.py run --jobs 5`, tag verified | 4,396 passed, 0 failed, 0 errors, 46 skipped, 0 ResourceWarnings | 15 reports, as `stable-20261204c` (carving partly met: the CFReDS images not fetched) | 536 of 536 | 18.4 min |

Windows x64's 33 skips are the same set as at `stable-20261204c` (compared by a script there); one reason is worded
differently. Its run had memory pressure from another agent's WSL VM on that machine during the sweep and docs, after
the suite and validation had finished: no result was affected. Its validation comparison line named an earlier
stopped attempt with no reports, so it compared nothing; the last real comparison there is `stable-20261204c`'s run.

**The candidate before it:** `46a7f579`, not named. Its Mac run found one failure: `zfs-history` takes ZFS volumes,
but the GUI's file-system names had no ZFS, so refusing it on another file system would have been a 500. Fixed in
`2f96828c` (one line), which became the candidate. Windows ARM64 (per-commit set) passed both.

**What it carries since `stable-20261204c`:**

- **ZFS**: datasets and snapshots as volumes; mirrors, RAID-Z1/Z2 and stripes across disks (`zpool:A+B+C`); clones;
  native encryption (AES-GCM and CCM, passphrase, raw and hex keys, the authenticated tree checked); gang blocks;
  earlier pool states (`LABEL@txgN`); the pool's history (`zfs-history`); extended attributes as streams; SHA-512
  and BLAKE3 block checksums checked (Skein and Edon-R still read unverified, and said).
- **The post-quantum evidence review's fixes**: hash-set rows matched whole (a weak hash its row pairs with another
  SHA-256 is a conflict, never set aside); preservation samples drawn from inside written ranges; the case report
  checks every manifest row; EBS blocks only whole and checked.
- **SHA-384 beside SHA-256** (never replacing it): export manifests' last column, custody records, `check-image`,
  `check-archive` on L01 and AD1, the case record's whole-file SHA-384, hash sets naming a `sha384` column. A blank
  SHA-384 in a manifest that has the column is a difference.
- **pcap**: TLS hellos read whole, with whether the key exchange is post-quantum; **persistence**: SSH certificates,
  `cert-authority` lines and key types this reader does not list.
- MD5 and SHA-1 that identify data are made with `usedforsecurity=False`.
- GPT partitions to their inclusive last LBA; whole-millisecond times judged on nanoseconds.

**Its pair** is the MCP server's `mcp-stable-20261211b` (`be80dcf`; its source and tests are `0e801c2`'s, the
Codex lead's SHA-384 export candidate), signed with the same release key. **Deployed:** on the Windows ARM64 laptop,
with the owner's confirmation there (2026-12-11): both tags verified, the GUI's build `2f96828c`, not dirty; an export
there gave a manifest with its `sha384` column and the MCP record's SHA-384.

**Open at this build:**

- The signed evidence seal is designed in part (docs/design/evidence-seal-keys.md), not built.
- Skein and Edon-R ZFS checksums are not computed; RAID-Z3, dRAID and dedup are not read.

Not verified by any run: the cloud commands against live accounts; ZFS pools other than the eleven made on Ubuntu's
OpenZFS 2.2.2 for the tests; a signed or packaged build.


### stable-20261204c: 17a5eb9a (named 2026-12-04)

The third named build: the first in which an export can be tied to the folder a caller checked. Commit
`17a5eb9ab9a0e48419399925f335383b8bab216a`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Time |
|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.2) | 1 | `tools/ci.py run`, parts one after another | 4,234 passed, 0 failed, 0 errors, 35 skipped, 0 ResourceWarnings | 15 reports, as `stable-20261204b` | 492 of 492 | about 36 min |
| Windows 11 x64 (Ryzen 9 7940HS, 32 GB, python.org 3.13.14) | 1 | `tools/ci.py run --jobs 5` | 4,236 passed, 0 failed, 0 errors, 33 skipped, 0 ResourceWarnings | 15 of 15, as `stable-20261204b` | 492 of 492 | 26.4 min (suite 13.5, validation 3.5, sweep 9.4) |
| Windows 11 ARM64 (the RTX laptop, python.org 3.13.17) | 2 | `tools/ci.py run`, tag verified; beside other heavy work | 4,225 passed, 0 failed, 0 errors, 37 skipped, 0 ResourceWarnings | 15 reports, as `stable-20261204b` | 492 of 492 | 55 min (suite 41.1, validation 4.0, sweep 9.8) |
| Linux ARM64 (the ZGX, Ubuntu 24.04, Python 3.14.6) | 2 | `tools/ci.py run --jobs 5`, tag verified | 4,224 passed, 0 failed, 0 errors, 45 skipped, 0 ResourceWarnings | 15 reports, as `stable-20261204b` | 492 of 492 | 16.6 min |

Windows x64's 33 skips are the 17 of `stable-20261204b`, 11 that belong to the new export code's other platform
(the POSIX half's tests, and the cases that rename a held folder or need a symbolic link), and 5 link tests that ran
there before and skip now because Developer Mode was turned off on that machine: PhotoRec through a link, and the
four tests that a planted symbolic link to a file is refused (`test_dmg`, `test_release`, `test_secreview_cloud`,
`test_parallels`). On Windows those five now run only on the ARM64 laptop, where the account can make such a link. They ran and passed
there in its tier-2 run, with `test_winat`'s own symbolic-link test. One link test of the new export code skipped on
every Windows machine, that one included, because its skip did not ask whether the account can make a link: fixed
after this build.
The sweep has 246 checks a window size (one more: the new analysis in the menu).

**Its pair** is the MCP server's `mcp-stable-20261204c` (`81c87f35`), signed with the same release key (checked here
against `release/allowed_signers`). That build's tier 1: macOS 7,083 passed, Windows x64 7,044 passed, 0 failed on
both. It sends `output_identity` wherever cdexp declares it, reads the manifest's place-in-the-folder `output`,
offers `ps-history`, and checks every existing part of an export's folder before it makes anything. **Not deployed
anywhere yet:** the cross-account test's runs are in progress, and no build changes under them.

**What it carries since `stable-20261204b`:**

- **An export tied to the folder a caller checked** (the security review's export-root findings; the GUI API's
  `output_identity`, docs/reference/gui-api.md). The folder must exist and be the object named; it is held open, and
  every folder and file is made relative to it, links refused. The manifest then gives each file's place in that
  folder and the folder's identity. Its Windows half ran on both Windows machines (NTFS) before this build was
  named; the reviewers verified the record-of-location change for its focused path.
- `ps-history`: PowerShell's command history, with each program's Prefetch run times beside it as candidates.
- The case report finds a held folder's copies beside their manifest; the search for a free output name is bounded.

**Open at this build:**

- The cross-account test of a private export root has not been run by the owner. The reviewers have cleared it to
  be run as evidence collection; no result exists.
- The export option: only NTFS on Windows and APFS and ext4 elsewhere have run it; the `cp` command and the GUI's
  own exports still write by path; the reviewers have not judged the option as a whole, nor the MCP server's use of
  it.
- The `azure` and `gcp` commands do not run on Windows (TODO.md).

Not verified by any run: the cloud commands against live accounts; `ps-history` against a real Windows image (its
tests build their own data); a signed or packaged build.


### stable-20261204b: 39843d71 (named 2026-12-04)

The second named build, and the first with the security review's three fixes in cdexp. Commit
`39843d71d58cdd698a732fa6272c1f7d55958170`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Time |
|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.2) | 1 | `tools/ci.py run`, parts one after another | 4,212 passed, 0 failed, 0 errors, 28 skipped, 0 ResourceWarnings | 15 reports, all met, as the run before | 490 of 490 | about 41 min |
| Windows 11 x64 (Ryzen 9 7940HS, 32 GB, python.org 3.13.14) | 1 | `tools/ci.py run --jobs 5` | 4,223 passed, 0 failed, 0 errors, 17 skipped, 0 ResourceWarnings | 15 of 15 met, as `stable-20261204` | 490 of 490 | 26.4 min (suite 13.6, validation 3.5, sweep 9.3) |
| Windows 11 ARM64 (the RTX laptop, python.org 3.13.17) | 2 | `tools/ci.py run`, tag verified; beside other heavy work | 4,206 passed, 0 failed, 0 errors, 27 skipped, 0 ResourceWarnings | 15 reports, as `stable-20261204` | 490 of 490 | 76.4 min (suite 55.7, validation 7.1, sweep 13.5) |
| Linux ARM64 (the ZGX, Ubuntu 24.04, Python 3.14.6) | 2 | `tools/ci.py run --jobs 5`, tag verified | 4,202 passed, 0 failed, 0 errors, 38 skipped, 0 ResourceWarnings | 15 reports, as `stable-20261204` (carving partly met: its network cases are skipped there) | 490 of 490 | 16.7 min |

Linux ARM64's two `test_winpath` failures on the last build are gone. Its 38 skips: data fetched over the network
or kept elsewhere (26), no Postgres named (4), other platforms' own (5), one volume being enough (2), and one for
how the zstandard package feeds data there (1).

Windows x64's 17 skips are the same list as `stable-20261204`'s; Developer Mode was on there during this run and
changed none of them. The sweep has 245 checks a window size (one more than before: the new setting).

**Its pair** is the MCP server's `mcp-stable-20261204b` (`fb52ea0f`), a tag signed with the same release key (checked
here against `release/allowed_signers`). That build's tier 1: macOS 7,036 passed, Windows x64 7,011 passed, 0 failed
on both. It has the regex search's verified deadline, private export roots, the folder identity check (detection
only) and the handle code's fixes; it does not yet send `output_identity`.

**Deployed** as that pair, by "Deploying a named build" and the MCP repository's `docs/deployment.md`:

| Machine | Date | Checks |
|---|---|---|
| Windows 11 x64 | 2026-12-04 | both tags verified; `doctor` 21 ok, 3 missing (the cloud CLIs, as meant); registration unchanged; over stdio `cdexp_server_info` shows both commits and the MCP tag, neither tree dirty, and `cdexp_list_disks` answers. The owner's `/mcp` reconnect is still to do |
| Windows 11 ARM64 | 2026-12-04 | after both tier-2 runs passed, as the owner required: both tags verified; `doctor` 17 ok, 4 missing (Postgres' client library and the cloud CLIs, as meant), 3 not on this platform; registration unchanged; from the reconnected session `cdexp_server_info` shows both commits and the MCP tag, neither tree dirty, and an export of one file was verified. A program installed after Claude Code started (UnRAR, PhotoRec) is not seen by the server until Claude Code restarts: it inherits that session's PATH |
| Linux ARM64 | 2026-12-04 | both tags verified; `doctor` 22 ok, 2 missing (the AWS and Google Cloud CLIs, as meant); registration unchanged; from the reconnected session `cdexp_server_info` shows both commits and the MCP tag, neither tree dirty, and `cdexp_list_disks` answers. This time the old server's processes had ended by themselves a few seconds after the reconnect |
| macOS | 2026-12-04 | by the owner's decision: stable checkouts of both, both tags verified; `doctor` 22 ok, 1 missing (unrar), 1 warning (the Python version); the user-scope registration moved to the stable server; over stdio `cdexp_server_info` shows both commits and the MCP tag, and the saved disks are as before. Sessions need `/mcp` |

**What it carries since `stable-20261204`:**

- The security review's three findings in cdexp, each verified by the reviewers for its focused path (the review's
  private repository has the detail and the verdicts):
  - a macOS background-items store is read within bounds of text and work;
  - a web source with no strong ETag is asked again at every read, unless the examiner chooses reuse (the GUI's
    Settings, `--reuse-unversioned`); how it was read is said wherever its bytes go, for each opened disk;
  - the GUI's server closes a connection whose request headers do not come within 10 seconds, and serves at most 64
    connections at once.
- `reg` gives a Java program's preference names and values as the program wrote them; `lnk` says what a file that
  is not a shortcut holds; `jumplists` gives the same entry of one file once, with `times`.
- A helper program's name is matched whatever its case (Linux ARM64's two failures on the last build).

**A regression that reached `main` and is not in this build:** the merge of the security fixes (`52aafe18`) broke
every read of an AWS EBS snapshot, for one commit; this build's own commit is the repair. The focused tests of the
fix had not included the AWS reader's; the Mac's whole run on the merge found it. Since then the platform sessions'
per-commit sets include the cloud readers' tests.

**Open at this build:**

- The MCP server's findings are its own builds' matter: this build is paired by the MCP principal's record, not
  here. The cross-account test of a private export root has not been run.
- An export still writes by the output folder's path. The option that writes relative to a checked, open folder is
  being built on `main` after this commit, and is not in this build.
- The `azure` and `gcp` commands do not run on Windows (their CLIs are batch files there: TODO.md).

Not verified by any run: the cloud commands against live accounts; a running GUI with two disks of one web source;
a real remote web server without version markers; a signed or packaged build (none exists yet).


### stable-20261204: 9f61b4e6 (named 2026-12-04)

The first named build. Commit `9f61b4e685961e53d3c6e2b3a64af3e3c4f039f7`.

| Platform | Tier | Run | Suite | Validation | GUI sweep | Time |
|---|---|---|---|---|---|---|
| macOS ARM64 (MacBook, Python 3.13.2) | 1 | `tools/ci.py run`, parts one after another | 4,152 passed, 0 failed, 0 errors, 28 skipped, 0 ResourceWarnings | 15 reports, all met or partly met, as the run before | 488 of 488 | about 46 min (suite 26, validation 5, sweep 9.5) |
| Windows 11 x64 (Ryzen 9 7940HS, 32 GB, python.org 3.13.14) | 1 | `tools/ci.py run --jobs 5` | 4,163 passed, 0 failed, 0 errors, 17 skipped, 0 ResourceWarnings | 15 of 15 met | 488 of 488 | 29.9 min (suite 15.7, validation 4.5, sweep 9.7) |
| Windows 11 ARM64 (the RTX laptop, 64 GB, python.org 3.13.17) | 2 | `tools/ci.py run`, tag verified; taken beside other heavy work | 4,146 passed, 0 failed, 0 errors, 27 skipped, 0 ResourceWarnings | 15 of 15 met, 159 outcomes as before | 488 of 488 | 51.7 min (85 the night before, on uv's Python with the sweep in turn) |
| Linux ARM64 (the ZGX, Ubuntu 24.04, Python 3.14.6) | 2 | `tools/ci.py run --jobs 5`, tag verified | **4,140 passed, 2 failed**, 0 errors, 38 skipped, 0 ResourceWarnings | 15 reports, all met or partly met, as before | 488 of 488 | about 17 min |

**Linux ARM64's two failures** are both in `tests/test_winpath.py`, from the helper-program lookup added in
50226834 and 81cce82f. The Windows rules, run on a file system that tells case apart, looked for `prog.EXE` (PATHEXT's
case) where the file was `prog.exe`. Tier 1's file systems (APFS, NTFS) fold case, so neither run could see it. On
real Windows the lookup was right, except in a case-sensitive directory. Fixed after this build (names matched
whatever their case): it blocks the next name, not this one.

Windows x64's 17 skips, each with its reason: AWS, FTK, AD1 and L01 data not on that machine (6), macOS-only tools
and calls (3), FIFOs and POSIX modes that Windows has not (3), a folder holding an open file (1), a script standing
in for git (1), one volume being enough (2), and one Apple tool pair (1).

**Deployed** as the pair with the MCP server's `mcp-stable-20261204` (`ebfe3ffb`), by "Deploying a named build"
and the MCP repository's `docs/deployment.md`, both tags verified first:

| Machine | Date | Checks |
|---|---|---|
| Windows 11 x64 | 2026-12-04 | `doctor` 21 ok, 3 missing (the cloud CLIs, as meant); registered at local scope by the owner's choice; `cdexp_server_info` and `cdexp_list_disks` answered over stdio, showing both commits and the MCP tag, and again from a restarted session, neither tree dirty |
| Windows 11 ARM64 | 2026-12-04 | `doctor` 17 ok, 4 missing as meant, 3 not on this platform; registration moved off the test checkouts; `cdexp_server_info`, `cdexp_list_disks` and an export of two files answered over stdio. From the reconnected session `cdexp_server_info` shows both commits and the MCP tag, neither tree dirty, and `cdexp_list_disks` answers |
| Linux ARM64 | 2026-12-04 | `doctor` 22 ok, 2 missing as meant (the AWS and Google Cloud CLIs); registered at local scope by the owner's choice; from the reconnected session `cdexp_server_info` shows both commits and the MCP tag, neither tree dirty, and `cdexp_list_disks` answers. The reconnect did not end the old server's processes on Linux: they were stopped by hand afterwards |
| macOS | not yet | the owner's own registration moves with the owner's approval |

**Open at this build, known when it was named** (the owner's decision of 2026-12-04: a stable build is a tested
build for the project's own machines, not a release):

- Four confirmed findings of the independent security review of 2026-12-04 are not fixed in it: three in cdexp
  (two of medium severity, one low) and one of medium severity in the MCP server. None gives code execution or
  reaches data without the examiner's own access: they concern resource use on crafted input and the consistency
  of a remote source read without a strong version marker. Their detail is in the review's private repository.
  The fixes go into the next named build.
- The `azure` and `gcp` commands do not run on Windows (their CLIs are batch files there: TODO.md).

Not verified by any run: the cloud commands against live accounts, on any platform; a signed or packaged build
(none exists yet).


### Candidates that were not named

- **73b3c00f** (2026-12-04): the Mac's whole run failed one test, `test_windows_platform.py::
  test_windows_own_tar_is_used_as_bsdtar_only_from_system32`. It still stood in for `shutil.which`, which
  `archive/external` stopped using in 50226834 (the helper-program lookup). The product was right and the test was
  stale; the lanes of that fix had not run that file. Fixed in the next commit, which is the next candidate.
