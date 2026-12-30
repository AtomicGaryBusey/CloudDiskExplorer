"""The CHANGELOG's newest entries, written from the commit messages, not by hand (the owner's lifecycle choice of
2026-12-19: every commit edited the CHANGELOG, its test and its docs, though the commit message already says the same).

    python tools/changelog.py            write the generated block of `## Unreleased` from the commits since its marker
    python tools/changelog.py --check    exit 1 when the block is not what the commits give (for CI and release)

The block sits at the top of `## Unreleased`, between `<!-- commits since HASH -->` and `<!-- end of commits -->`:
one entry per commit after HASH, newest first, its subject as the heading (with the commit's date) and its message as
the text, the co-author trailer left out. Commits that change only TODO.md, docs/stable-builds.md or the CHANGELOG
itself are left out: they change nothing a user sees. The block is written at release (it need not be committed
with each change: the commits are its source). Entries below the block were written by hand before it and are kept
as they are.
`tools/release.py prepare` writes the block before it dates the section.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHANGELOG = ROOT / "CHANGELOG.md"
BEGIN = re.compile(r"<!-- commits since (?P<since>[0-9a-f]{7,40}) -->\n")
END = "<!-- end of commits -->\n"
QUIET = {"TODO.md", "docs/stable-builds.md", "CHANGELOG.md"}    # the block's own writing is no entry either
TRAILER = re.compile(r"^(Co-Authored-By|Signed-off-by):", re.I)
CONFLICTS = re.compile(r"^# Conflicts:\n(?:#\t.*(?:\n|\Z))*", re.M)       # git's own list in a merge's message: in Markdown, a title


def _git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True, text=True,
                          encoding="utf-8", errors="replace").stdout


def entries(since: str) -> list[str]:
    """One markdown entry per commit after `since` on HEAD's first-parent line, newest first."""
    out = []
    for commit in _git("rev-list", "--first-parent", f"{since}..HEAD").split():
        touched = set(_git("show", "--format=", "--name-only", commit).split())
        if touched and touched <= QUIET:
            continue
        subject, date = _git("show", "-s", "--format=%s%n%ad", "--date=short", commit).split("\n")[:2]
        body = [line for line in _git("show", "-s", "--format=%b", commit).splitlines() if not TRAILER.match(line)]
        text = CONFLICTS.sub("", "\n".join(body)).strip()
        out.append(f"### {subject} ({date}, {commit[:8]})\n" + (f"{text}\n" if text else ""))
    return out


def render(changelog: str) -> str:
    """The CHANGELOG with its generated block written from the commits."""
    found = BEGIN.search(changelog)
    if found is None:
        raise SystemExit("CHANGELOG.md has no '<!-- commits since HASH -->' marker under '## Unreleased'")
    end = changelog.find(END, found.end())
    if end < 0:
        raise SystemExit("CHANGELOG.md's generated block has no '<!-- end of commits -->'")
    block = "\n".join(entries(found["since"]))
    return changelog[:found.end()] + (block + "\n" if block else "") + changelog[end:]


def main(argv: list[str]) -> int:
    current = CHANGELOG.read_text(encoding="utf-8")
    wanted = render(current)
    if "--check" in argv:
        if wanted != current:
            print("CHANGELOG.md's generated block is not what the commits give: run python tools/changelog.py",
                  file=sys.stderr)
            return 1
        return 0
    if wanted != current:
        CHANGELOG.write_text(wanted, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
