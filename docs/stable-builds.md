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
   - adds its record to this file, below;
   - tags the commit with an annotated tag of that name;
   - pushes both to `origin` and `hobby`.

   The record says what was verified on which platform, and what was not.
5. **Tier 2.** The tier-2 platforms run the named build and report. Their results are added to its record.
6. **Using it.** Only a named stable build is:
   - released: docs/releasing.md, "Making a release", starts from one;
   - deployed by the platform sessions to the agents that use cdexp on their machines;
   - pinned by the MCP server for an evaluation round.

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
