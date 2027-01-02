"""Stage the documentation site's pages from the repository's own Markdown (docs/design/docs-site-plan.md).

    python tools/docs_site.py            # writes website/build-input/ (thrown away and made again each time)
    python tools/docs_site.py --out DIR  # writes DIR instead: a new or empty folder, or an earlier stage

The pages stay where they are and are the one copy: this script reads the files listed in PAGES and CUT, cuts
the long ones (the two guides and the API reference) into pages, rewrites the links between them to the site's own
paths, sends links to files that are not on the site to the public repository on GitHub, and writes the sidebar. Nothing here is edited by hand; a build starts from it again.
Only files listed there are read: the site shows user-facing pages and nothing else (the owner's decision,
2026-12-05)."""

from __future__ import annotations

import argparse
import json
import posixpath
import re
import shutil
import sys
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "website" / "build-input"
REPOSITORY = "https://github.com/AtomicGaryBusey/CloudDiskExplorer"      # public since 2026-12-21

# (source, site path without .md, sidebar group, title in the sidebar or None for the page's own heading)
PAGES = [
    ("docs/user-guide/install.md", "install", "Start here", "Install"),
    ("docs/user-guide/install-mac.md", "install-mac", "Start here", "Install on Mac"),
    ("docs/user-guide/install-linux.md", "install-linux", "Start here", "Install on Linux"),
    ("docs/user-guide/install-windows.md", "install-windows", "Start here", "Install on Windows"),
    ("docs/user-guide/update.md", "update", "Start here", "Update"),
    ("docs/user-guide/first-steps.md", "first-steps", "Start here", "First steps"),
    ("docs/user-guide/common-commands.md", "common-commands", "Start here", "Common commands"),
    ("docs/azure/access-and-snapshots.md", "azure/access-and-snapshots", "Cloud disks", "Azure: get a SAS URL"),
    ("docs/azure/disk-encryption.md", "azure/disk-encryption", "Cloud disks", "Azure Disk Encryption"),
    ("docs/user-guide/aws-snapshots.md", "aws-snapshots", "Cloud disks", "Amazon EBS snapshots"),
    ("docs/user-guide/gcp-snapshots.md", "gcp-snapshots", "Cloud disks", "Google Cloud snapshots"),
    ("docs/user-guide/disk-formats.md", "disk-formats", "Images and file systems", "What you can open"),
    ("docs/user-guide/forensic-images.md", "forensic-images", "Images and file systems", "Forensic images"),
    ("docs/user-guide/virtual-disks.md", "virtual-disks", "Images and file systems", "Virtual machine disks"),
    ("docs/user-guide/optical-and-floppy-images.md", "optical-and-floppy-images", "Images and file systems", "Optical discs and floppies"),
    ("docs/user-guide/apple-disks.md", "apple-disks", "Images and file systems", "Apple disks and images"),
    ("docs/user-guide/archives.md", "archives", "Images and file systems", "Archives"),
    ("docs/user-guide/file-systems.md", "file-systems", "Images and file systems", "File systems"),
    ("docs/user-guide/multi-disk-volumes.md", "multi-disk-volumes", "Images and file systems", "Volumes on more than one disk"),
    ("docs/user-guide/encrypted-volumes.md", "encrypted-volumes", "Images and file systems", "Encrypted volumes"),
    ("docs/user-guide/hostile-evidence.md", "hostile-evidence", "Examining evidence", "Hostile evidence"),
    ("docs/forensics/evidence-handling.md", "forensics/evidence-handling", "Examining evidence", "Evidence handling"),
    ("docs/user-guide/unread-sectors.md", "unread-sectors", "Examining evidence", "Sectors not read"),
    ("docs/user-guide/triage-collections.md", "triage-collections", "Examining evidence", "Triage collections"),
    ("docs/user-guide/hashes-and-seals.md", "hashes-and-seals", "Examining evidence", "Hashes and seals"),
    ("docs/user-guide/hash-sets.md", "hash-sets", "Examining evidence", "Known-file hash sets"),
    ("docs/user-guide/ntfs-and-refs.md", "ntfs-and-refs", "Examining evidence", "NTFS and ReFS"),
    ("docs/user-guide/slack-and-free-space.md", "slack-and-free-space", "Examining evidence", "Slack, free space, and carving"),
    ("docs/user-guide/mac-evidence.md", "mac-evidence", "Examining evidence", "Evidence on a Mac"),
    ("docs/forensics/guest-artifacts.md", "forensics/guest-artifacts", "Examining evidence", None),
    ("docs/forensics/azure-artifacts.md", "forensics/azure-artifacts", "Examining evidence", None),
    ("docs/forensics/aws-artifacts.md", "forensics/aws-artifacts", "Examining evidence", None),
    ("docs/forensics/gcp-artifacts.md", "forensics/gcp-artifacts", "Examining evidence", None),
    ("docs/forensics/ntfs-edge-cases.md", "forensics/ntfs-edge-cases", "Examining evidence", None),
    ("docs/user-guide/live-response.md", "live-response", "Examining evidence", "Live response"),
    ("docs/detecting-cdexp.md", "detecting-cdexp", "For defenders", "Detecting and blocking cdexp"),
    ("docs/user-guide/post-quantum-forensics.md", "post-quantum-forensics", "Reference", "Post-quantum forensics"),
    ("docs/user-guide/how-it-reads.md", "how-it-reads", "Reference", "How cdexp reads a disk"),
    ("docs/user-guide/how-we-tested.md", "how-we-tested", "Reference", "How we tested the readers"),
    ("CREDITS.md", "reference/credits", "Reference", "Credits"),
    ("UPSTREAM_ISSUES.md", "reference/upstream-issues", "Reference", "Upstream issues"),
    ("docs/release-notes/index.md", "release-notes/index", "Reference > Release notes", "All releases"),
    ("docs/release-notes/0.1.2.md", "release-notes/0.1.2", "Reference > Release notes", "0.1.2"),
    ("docs/release-notes/0.1.1.md", "release-notes/0.1.1", "Reference > Release notes", "0.1.1"),
    ("docs/release-notes/0.1.0.md", "release-notes/0.1.0", "Reference > Release notes", "0.1.0"),
]
GENERATED_PAGES = {"cli/syntax", "reference/optional-readers"}     # made from cdexp's own code, not a page
README = "README.md"                    # the front page, without its install commands
CLI = "docs/user-guide/cli.md"          # cut into cli/<section> and cli/commands/<command>
GUI = "docs/user-guide/gui.md"          # cut into gui/<section>
API = "docs/reference/gui-api.md"       # cut into reference/gui-api/<section> and /<subject>/<endpoint>
# the sidebar's groups at the top; "A > B" is a group in a group, and comes after the pages of A
# A page with its own pages below it in the menu: it stays a page to open.
UNDER = {"install": ("Install", ["install-mac", "install-linux", "install-windows"]),
         "forensics/guest-artifacts": ("Guest artifacts", [f"forensics/{n}-artifacts" for n in ("azure", "aws", "gcp")])}
ORDER = ["Start here", "Cloud disks", "Images and file systems", "Examining evidence", "Graphical interface",
         "Command line", "AI agents (MCP)", "For defenders", "Reference"]

# The one table of command groups: each command's page is in exactly one, in the sidebar and on "All commands".
# A command with commands of its own (azure, aws, gcp) is named once. Staging stops at a command in no group.
COMMAND_GROUPS = [
    ("Add and open a disk", ["add", "sources", "remove", "info", "pageranges", "volinfo", "index", "unlock"]),
    ("Browse, find and read", ["ls", "tree", "find", "stat", "cat", "read", "owner"]),
    ("Copy files out", ["cp", "collect"]),
    ("Search the contents", ["grep", "yara", "hashset", "mft-search", "free-search", "nonzero-map", "carve", "zipscan"]),
    ("The system and its times", ["system", "accounts", "network", "usb", "reg", "timezone", "zone", "encoding", "clock-changes",
                                  "persistence"]),
    ("Compare, and timelines", ["timeline", "diff"]),
    ("Windows artifacts", ["evtx", "launched", "execution", "prefetch", "ps-history", "tasks", "srum", "lnk", "jumplists",
                           "shellbags", "explorer", "recycle-bin", "search-index", "sticky-notes", "burns"]),
    ("macOS artifacts", ["unified-log", "fsevents", "spotlight", "biome", "ds-store", "recent", "installs", "quarantine",
                         "tcc"]),
    ("Linux artifacts", ["logins", "systemd-journal", "text-logs", "linuxaudit", "packages", "webapps", "containers"]),
    ("Applications and documents", ["browser-history", "browser-profiles", "ai-agents", "ai-settings", "mail", "mail-diff", "google-drive", "forte-agent", "sqlite",
                                    "doc-meta", "exif", "pcap", "crypto-inventory"]),
    ("Checks", ["check-volume", "check-disk", "check-image", "check-archive", "check-times"]),
    ("File system records and deleted files", ["journal", "logfile", "index-slack", "dedup", "mlog", "ext-deleted",
                                               "ext-journal", "xfs-deleted", "xfs-log", "f2fs-deleted", "reiserfs-deleted",
                                               "fat-orphans", "udf-history", "zfs-history"]),
    ("Cloud accounts", ["azure", "locate", "place", "aws", "gcp"]),
    ("Case record", ["case", "seal"]),
    ("Cloud Disk Explorer itself", ["gui", "doctor", "cache", "about", "limits", "validation", "reproduce"]),
]

# The API reference's endpoints by subject: (folder, title, [(the "###" heading of the source, the page's title)]).
# A heading that ends in * is the start of one; a title of None is the heading itself. Each heading is a page of its
# own, and staging stops at one that is not here. The menu shows the methods of the heading beside the title.
VOLUME = "/api/disks/{disk}/volumes/{label}"
API_GROUPS = [
    ("server-and-cases", "Server, settings and cases", [
        ("GET /api/info", "Server information"), ("GET /api/limits", "List the known limits"),
        ("GET /api/validation", "List the validation tests"), ("GET /api/settings", "Read the settings"),
        ("POST /api/settings", "Change the settings"), ("GET /api/cache*", "The cache's folders"), ("GET /api/case", "Show the open case"),
        ("POST /api/case/open*", "Open, close and check a case"), ("POST /api/case/note*", "Case notes and bookmarks")]),
    ("disks", "Disks", [
        ("GET /api/disks", "List disks"), ("POST /api/disks", "Save a disk"), ("GET /api/disks/{disk}", "Open a disk"),
        ("GET /api/disks/{disk}/source", "Check the source of a disk"), ("DELETE /api/disks/{disk}", "Remove a disk"),
        ("POST /api/disks/{disk}/unlock-image", "Unlock an image"), (f"POST {VOLUME}/unlock", "Unlock a volume"),
        (f"POST {VOLUME}/open-inner", "Open an image on a volume")]),
    ("volumes-and-entries", "Volumes and entries", [
        (f"POST {VOLUME}/index", "Index a volume"), (f"GET {VOLUME}/ls", "List a folder"),
        (f"GET {VOLUME}/entry", "Read one entry"), (f"GET {VOLUME}/find", "Find by name"),
        (f"GET {VOLUME}/metadata", "Volume properties"), (f"GET {VOLUME}/diff-root", "Find where to compare")]),
    ("system-information", "The system on a volume", [
        (f"GET {VOLUME}/zone and *", "Zone of record"), (f"GET {VOLUME}/encoding and *", "Character set of old names"), (f"GET {VOLUME}/timezone", "Time zone of the system"),
        (f"GET {VOLUME}/accounts", "Accounts and groups"), (f"GET {VOLUME}/network", "Network"),
        (f"GET {VOLUME}/system", "System"), (f"GET {VOLUME}/usb", "USB devices"),
        (f"GET {VOLUME}/registry", "Read a registry key")]),
    ("contents-and-export", "File contents and export", [
        (f"POST {VOLUME}/download-ticket", "Get a download ticket"), (f"GET {VOLUME}/view", "View a file"),
        (f"GET {VOLUME}/download", "Download a file"), ("GET /api/disks/{disk}/unread", "List the parts not read"),
        ("GET /api/disks/{disk}/bytes", "Read raw bytes"), ("POST /api/disks/{disk}/raw-ticket", "Get a raw bytes ticket"),
        ("GET /api/disks/{disk}/raw", "Download raw bytes"), (f"POST {VOLUME}/export", "Export files")]),
    ("analyses", "Analyses", [("Analyses", "Start an analysis"), ("GET /api/collect-targets", "List the collect targets"),
                                 ("GET /api/disks/{disk}/carve-plan", "What a carve takes")]),
    ("jobs", "Jobs and their results", [
        ("GET /api/jobs", "List jobs"), ("DELETE /api/jobs", "Clear finished jobs"),
        ("POST /api/jobs/{id}/cancel", "Cancel a job"), ("GET /api/jobs/{id}/result", "Read the results"),
        ("POST /api/jobs/{id}/result-ticket", "Save the results"),
        ("GET /api/jobs/{id}/result/provenance", "Provenance of the results"),
        ("GET /api/jobs/{id}/carved", "View a carved picture")]),
    ("cloud", "Cloud accounts", [("Azure", None), ("AWS", None), ("Google Cloud", None),
                                 ("The Explorer tree: where each disk lives", "Where each disk lives")]),
]
METHOD = re.compile(r"\b(GET|POST|PUT|DELETE)(?= /)")
FENCE = re.compile(r"^\s*(```|~~~)")
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
LINK = re.compile(r"(?<!!)\[([^\]]*)\]\(([^)\s]+)\)")
IMAGE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)\)")


def slug(text: str) -> str:
    """A heading's anchor as Docusaurus (github-slugger) makes it: lower case, punctuation dropped, spaces to -."""
    text = re.sub(r"`|\*\*|\*|_(?=\w)|(?<=\w)_", "", text).strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def headings(lines: list[str]):
    """(index, level, text) of each heading outside fenced code."""
    fenced = False
    for i, line in enumerate(lines):
        if FENCE.match(line):
            fenced = not fenced
            continue
        if not fenced:
            m = HEADING.match(line)
            if m:
                yield i, len(m.group(1)), m.group(2)


def command_page(title: str) -> str:
    name = slug(title) or "command"
    return "cli/commands/" + ("index-command" if name == "index" else name)      # index.md is the folder's own page


def command_groups(names: list[str]) -> dict[str, str]:
    """The group of each command's page: that of its whole name, else of its first word (`azure disks`)."""
    group_of = {command: group for group, commands in COMMAND_GROUPS for command in commands}
    lost = [n for n in names if n not in group_of and n.split()[0] not in group_of]
    if lost:
        raise SystemExit(f"docs_site.py: commands of {CLI} in no group of COMMAND_GROUPS: {lost}")
    return {n: group_of.get(n) or group_of[n.split()[0]] for n in names}


def command_list(names: list[str], group_of: dict[str, str]) -> list[str]:
    """The links to every command's page, by group, for the page "All commands"."""
    out = []
    for group, _ in COMMAND_GROUPS:
        inside = [n for n in names if group_of[n] == group]
        if inside:
            out += ["", f"## {group}", "", *(f"- [`{n}`](/{command_page(n)})" for n in inside)]
    return out


def cut_cli(text: str) -> list[tuple[str, str, str, str]]:
    """The CLI guide as (site path, sidebar group, title, text) pages: what comes before its first "##" and each
    "##" section is a page, and under "## Commands" each "###" command is a page of its own."""
    lines = text.splitlines()
    marks = list(headings(lines))
    sections = [(i, t) for i, lvl, t in marks if lvl == 2]
    pages = []
    first = sections[0][0] if sections else len(lines)
    pages.append(("cli/index", "Command line", "Overview", "\n".join(lines[:first])))
    for n, (start, title) in enumerate(sections):
        end = sections[n + 1][0] if n + 1 < len(sections) else len(lines)
        if title == "Commands":
            commands = [(i, t) for i, lvl, t in marks if lvl == 3 and start < i < end]
            intro_end = commands[0][0] if commands else end
            names = [t.strip("`") for _, t in commands]
            group_of = command_groups(names)
            pages.append(("cli/commands/index", "Command line > Commands", "All commands",
                          "\n".join(_promote(lines[start:intro_end], by=1) + command_list(names, group_of))))
            for k, (cstart, ctitle) in enumerate(commands):
                cend = commands[k + 1][0] if k + 1 < len(commands) else end
                body = _promote(lines[cstart:cend])               # its "###" becomes the page's h1
                title = ctitle.strip("`")
                pages.append((command_page(title), f"Command line > Commands > {group_of[title]}", title,
                              "\n".join(body)))
        else:
            body = lines[start:end]
            pages.append((f"cli/{slug(title)}", "Command line", title, "\n".join(_promote(body, by=1))))
    return pages


def sections(lines: list[str], level: int, start: int = 0, end: int | None = None) -> tuple[int, list[tuple[str, int, int]]]:
    """(where the first heading of `level` is, [(its text, first line, line after its last)]) within start..end."""
    end = len(lines) if end is None else end
    marks = [(i, t) for i, lvl, t in headings(lines) if lvl == level and start < i < end]
    ends = [i for i, _ in marks[1:]] + [end]
    return (marks[0][0] if marks else end), [(t, i, e) for (i, t), e in zip(marks, ends)]


def cut_gui(text: str) -> list[tuple[str, str, str, str]]:
    """The GUI guide: what comes before its first "##" is the overview, and each "##" section is a page."""
    lines = text.splitlines()
    first, parts = sections(lines, 2)
    return [("gui/index", "Graphical interface", "Overview", "\n".join(lines[:first]))] + [
        (f"gui/{slug(title)}", "Graphical interface", title, "\n".join(_promote(lines[a:b], by=1)))
        for title, a, b in parts]


def cut_api(text: str) -> list[tuple[str, str, str, str]]:
    """The API reference: a page per "##" section, and the "###" sections of "Endpoints" and of "Parity with the
    command line" each on a page of their own, by subject (API_GROUPS), in that table's order."""
    lines, base, group = text.splitlines(), "reference/gui-api", "Reference > The GUI's API"
    first, parts = sections(lines, 2)
    pages, subjects = [(f"{base}/index", group, "Overview", "\n".join(lines[:first]))], {}
    for title, a, b in parts:
        if title in ("Endpoints", "Parity with the command line"):
            intro_end, inner = sections(lines, 3, a, b)
            subjects.update({t: lines[i:e] for t, i, e in inner})
            b = intro_end
        pages.append((f"{base}/{slug(title)}", group, title, "\n".join(_promote(lines[a:b], by=1))))
        if title == "Endpoints":
            place = len(pages)
    grouped = []
    for name, title, wanted in API_GROUPS:
        for want, label in wanted:
            found = [t for t in subjects if t == want or (want.endswith("*") and t.startswith(want[:-1]))]
            if len(found) != 1:
                raise SystemExit(f"docs_site.py: API_GROUPS names {want!r}, which is {len(found)} headings of {API}, not one")
            body = subjects.pop(found[0])
            body = [f"# {label}", "", *_promote(body, by=1, top=False)] if label else _promote(body, by=2)
            grouped.append((f"{base}/{name}/{slug(label or found[0])}", f"{group} > {title}", label or found[0],
                            "\n".join(body)))
    if subjects:
        raise SystemExit(f"docs_site.py: no page of API_GROUPS has these headings of {API}: {sorted(subjects)}")
    return pages[:place] + grouped + pages[place:]


def cut_readme(text: str) -> list[tuple[str, str | None, str, str]]:
    """The README is the front page. The install commands stay on GitHub: the site has a page for each system, so the
    front page only links to them. The paragraph that sends a reader of GitHub to the two sites is left out too."""
    lines = re.sub(r"(?m)^\*\*Documentation:\*\*.*\n(?:.+\n)*\n", "", text, count=1).splitlines()
    [(start, end)] = [(a, b) for title, a, b in sections(lines, 2)[1] if title == "Install"]
    fences = [i for i in range(start, end) if FENCE.match(lines[i])]
    if fences:
        del lines[fences[0]:fences[-1] + 2]                          # the block and the blank line after it
    return [("index", None, "Introduction", "\n".join(lines))]


CUT = {README: cut_readme, GUI: cut_gui, CLI: cut_cli, API: cut_api}


def _promote(body: list[str], by: int | None = None, top: bool = True) -> list[str]:
    """Raise a cut section's headings, outside fenced code, so its first is the page's h1 (`top`)."""
    out, fenced = [], False
    first = HEADING.match(body[0]) if body else None
    shift = by if by is not None else (len(first.group(1)) - 1 if first else 0)
    for line in body:
        if FENCE.match(line):
            fenced = not fenced
            out.append(line)
            continue
        m = None if fenced else HEADING.match(line)
        if m and shift:
            level = max(1, len(m.group(1)) - shift)
            out.append("#" * level + " " + m.group(2))
        else:
            out.append(line)
    if top and out and not out[0].startswith("# ") and HEADING.match(out[0]):
        out[0] = "# " + HEADING.match(out[0]).group(2)
    return out


def anchors(text: str) -> set[str]:
    seen, out = {}, set()
    for _, _, title in headings(text.splitlines()):
        base = slug(title)
        count = seen.get(base, 0)
        seen[base] = count + 1
        out.add(base if count == 0 else f"{base}-{count}")
    return out


def rewrite(text: str, source: str, page: str, where: dict[str, str], anchor_page: dict[str, dict[str, str]],
            page_top: dict[str, str]) -> str:
    """Links to pages on the site become site paths; to an anchor of a file in CUT, the page that holds it; to a
    file not on the site, that file in the public repository (its main branch); to no file there, plain text."""
    here = Path(page).parent

    def site_link(target_page: str, anchor: str) -> str:
        if anchor and (anchor == page_top.get(target_page)
                       or anchor == page_top.get(target_page.removesuffix("/index") + "/index")):
            anchor = ""                                  # the page's own title: the page itself
        rel = Path(target_page)
        path = "/" + ("" if rel.as_posix() == "index" else rel.as_posix().removesuffix("/index"))
        return path + (f"#{anchor}" if anchor else "")

    def fix(m: re.Match) -> str:
        label, target = m.group(1), m.group(2)
        if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("mailto:"):
            return m.group(0)                                     # an outside link: kept
        if target.startswith("/"):
            return m.group(0)                                     # a site path already (the generated pages')
        path, _, anchor = target.partition("#")
        if not path:                                              # an anchor on the same source page
            if anchor in anchor_page.get(source, {}):
                return f"[{label}]({site_link(anchor_page[source][anchor], anchor)})"
            return m.group(0)
        resolved = (ROOT / Path(source).parent / path).resolve()
        try:
            key = resolved.relative_to(ROOT).as_posix()
        except ValueError:
            return label
        if anchor in anchor_page.get(key, {}):
            return f"[{label}]({site_link(anchor_page[key][anchor], anchor)})"
        if key in where:
            return f"[{label}]({site_link(where[key], anchor)})"
        if not resolved.exists():
            return label
        kind = "tree" if resolved.is_dir() else "blob"
        return f"[{label}]({REPOSITORY}/{kind}/main/{quote(key)}{'#' + anchor if anchor else ''})"

    def picture(m: re.Match) -> str:
        """An image from the repository is copied beside the pages (img/NAME) and linked from there."""
        alt, target = m.group(1), m.group(2)
        if re.match(r"^[a-z][a-z0-9+.-]*:", target):
            return m.group(0)
        found = (ROOT / Path(source).parent / target).resolve()
        if not found.is_file() or ROOT not in found.parents:
            return f"*(image not found: {alt or target})*"
        copy = OUT / "docs" / "img" / found.name
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(found, copy)
        depth = len(Path(page).parts) - 1
        return f"![{alt}]({'../' * depth or './'}img/{found.name})"

    out, fenced = [], False
    for line in text.splitlines():
        if FENCE.match(line):
            fenced = not fenced
        out.append(line if fenced else LINK.sub(fix, IMAGE.sub(picture, line)))
    return "\n".join(out) + "\n"


CODE_OR_DIRECTIVE = re.compile(r"(?P<code>(?<!`)(`+)(?!`).+?(?<!`)\2(?!`))|(?<![:\\]):(?=[A-Za-z][\w-]*[\[{])", re.S)


def plain_colons(text: str) -> str:
    """`parents:DIR[+DIR]` stays text: Docusaurus reads `:NAME[...]` and `:NAME{...}` outside code as a directive and
    drops the name, so the colon is escaped. Code, fenced or in backticks, is not read that way and is kept."""
    out, block, fenced = [], [], False

    def flush() -> None:
        if block:
            out.extend(CODE_OR_DIRECTIVE.sub(lambda m: m.group("code") or "\\:", "\n".join(block)).split("\n"))
            block.clear()

    for line in text.splitlines():
        if FENCE.match(line):
            flush()
            fenced = not fenced
            out.append(line)
        elif fenced or not line.strip():             # a code span does not go past an empty line
            flush()
            out.append(line)
        else:
            block.append(line)
    flush()
    return "\n".join(out) + "\n"


ALERT = re.compile(r"^> \[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*$")
BOX = {"NOTE": "note", "TIP": "tip", "IMPORTANT": "info[Important]", "WARNING": "warning", "CAUTION": "danger[Caution]"}


def boxes(text: str) -> str:
    """GitHub's alerts (`> [!NOTE]` and the quoted lines after it) as Docusaurus's boxes, outside fenced code."""
    out, box, fenced = [], False, False
    for line in [*text.splitlines(), ""]:
        if box and not line.startswith(">"):
            out += ["", ":::"]
            box = False
        fenced ^= bool(FENCE.match(line))
        found = None if fenced or box else ALERT.match(line)
        if found:
            out += [f":::{BOX[found.group(1)]}", ""]
            box = True
        else:
            out.append(line[1:].removeprefix(" ") if box else line)
    return "\n".join(out).rstrip("\n") + "\n"


GENERATED = ("<!-- Generated by tools/docs_site.py from cdexp's own argument parser (cdexp/cli.py build_parser). "
             "Do not edit: change the parser or its help text. -->\n\n")


def _cell(text) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ").strip()


PLAIN = re.compile(r"[A-Za-z0-9_.\-]{1,24}")


def plain_default(action) -> bool:
    """Whether an option's default is printed: a number, or a short word with no path or user in it. A default
    taken from the building machine (a path, an account, a profile) is never shown."""
    import argparse

    value = action.default
    if value in (None, False, argparse.SUPPRESS) or isinstance(action, argparse._StoreTrueAction):
        return False
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return True
    return isinstance(value, str) and bool(PLAIN.fullmatch(value)) and "examiner" not in value


def syntax_page() -> str:
    """Every command's usage and options as the parser defines them: what `cdexp COMMAND --help` prints, as one
    page. The user guide's sections say what the commands do; this page cannot drift from what they accept."""
    import argparse
    import os

    os.environ["COLUMNS"] = "100"                # the same line breaks on every machine
    # Nothing of the machine that builds the site goes on it: the parser is built with no cloud, cdexp or home
    # settings in the environment, and only plain defaults are printed (the commit review of 8d4f7c02)
    saved = dict(os.environ)
    for key in list(os.environ):
        if key.startswith(("CDEXP_", "AWS_", "AZURE_", "GOOGLE_", "CLOUDSDK_", "PG", "XDG_")) or key in (
                "HOME", "USERPROFILE", "USER", "USERNAME", "LOGNAME"):
            del os.environ[key]
    os.environ["HOME"] = os.environ["USERPROFILE"] = "/home/examiner"
    sys.path.insert(0, str(ROOT))
    try:
        from cdexp import cli
        parser = cli.build_parser()
    finally:
        os.environ.clear()
        os.environ.update(saved)

    def subparsers(parser):
        return next((a for a in parser._actions if isinstance(a, argparse._SubParsersAction)), None)

    out = [GENERATED, "# Command syntax", "",
           "Every command's arguments, exactly as `cdexp` defines them (what `cdexp COMMAND --help` prints). What each "
           "command does, with examples, is in [All commands](/cli/commands).", ""]

    def describe(name: str, parser) -> None:
        out.extend([f"## {name}", "", "```", parser.format_usage().strip().removeprefix("usage: "), "```", ""])
        rows = []
        for action in parser._actions:
            if isinstance(action, (argparse._HelpAction, argparse._SubParsersAction)):
                continue
            names = ", ".join(f"`{o}`" for o in action.option_strings) or f"`{action.metavar or action.dest}`"
            notes = []
            if action.choices and not isinstance(action.choices, dict):
                notes.append("one of " + ", ".join(f"`{c}`" for c in action.choices))
            if action.option_strings and plain_default(action):
                notes.append(f"default `{action.default}`")
            if action.required and action.option_strings:
                notes.append("required")
            help_text = (action.help or "") if action.help != argparse.SUPPRESS else ""
            rows.append(f"| {names} | {_cell(help_text)} | {_cell('; '.join(notes))} |")
        if rows:
            out.extend(["| Argument | Meaning | Values |", "|---|---|---|", *rows, ""])
        inner = subparsers(parser)
        if inner:
            for sub, sub_parser in sorted(inner.choices.items()):
                describe(f"{name} {sub}", sub_parser)

    top = subparsers(parser)
    for name, parser in sorted(top.choices.items()):
        describe(name, parser)
    return "\n".join(out) + "\n"


def optional_page() -> str:
    """The optional readers, from cdexp's own table of them (cdexp/optional.py READERS): what each reads, the extra
    that installs it, and what cdexp does without it. `cdexp doctor` reports the same table for one machine."""
    sys.path.insert(0, str(ROOT))
    from cdexp import optional

    out = [GENERATED.replace("argument parser (cdexp/cli.py build_parser)", "table of optional readers "
                             "(cdexp/optional.py READERS)").replace("change the parser or its help text",
                                                                    "change that table"),
           "# Optional readers", "",
           "A plain install reads most evidence. These readers come from packages a plain install leaves out; each "
           "row says what it reads, the extra that installs it (`pip install -e \".[EXTRA]\"` in the checkout), and what cdexp does "
           "without it. `cdexp doctor` says which of them this machine has; the GUI warns before an analysis that "
           "needs one that is missing.", "",
           "| Reads | Extra | Package | Without it |", "|---|---|---|---|"]
    for module, package, extra, reads, without in optional.READERS:
        out.append(f"| {_cell(reads)} | `{extra}` | `{package}` | {_cell(without)} |")
    return "\n".join(out) + "\n"


def llms(staged) -> tuple[str, str]:
    """`staged`: (page, group, title, text as written to the site, source): the rewritten text, so its links are
    the site's own, never a path relative to a file of the repository (the commit review of 8d4f7c02)."""
    """llms.txt (llmstxt.org): the site's pages by section, each with its path; and llms-full.txt, every page's text,
    from the same stage (no corpus kept apart for agents)."""
    index = ["# Cloud Disk Explorer", "",
             "> Reads cloud VM disks (Azure, AWS, Google Cloud) and local disk images in place, without downloading "
             "them: browse, search, export and analyse their file systems. Read-only toward the evidence.", ""]
    full = []
    groups: dict[str, list[str]] = {}
    for page, group, title, text, _ in staged:
        first = next((t for _, lvl, t in headings(text.splitlines()) if lvl == 1), None) or title or page
        path = "/" + ("" if page == "index" else page.removesuffix("/index"))
        groups.setdefault(group or "Introduction", []).append(f"- [{first}]({path})")
        full.append(f"<!-- page: {path} -->\n{text.strip()}\n")
    for group, lines in groups.items():
        index.extend([f"## {group}", "", *lines, ""])
    return "\n".join(index), "\n".join(full)


def page_methods(page: str, text: str) -> list[str]:
    """The HTTP methods in the headings of an endpoint's page, each once, for its tags in the menu."""
    if not any(page.startswith(f"reference/gui-api/{name}/") for name, *_ in API_GROUPS):
        return []
    return list(dict.fromkeys(m for _, _, title in headings(text.splitlines()) for m in METHOD.findall(title)))


def sidebar_of(staged) -> list:
    """The sidebar: a category per group, in ORDER, and "A > B" is the category B at the end of A."""
    top: list = ["index"]
    found: dict[str, dict] = {}

    def category(path: str) -> dict:
        if path not in found:
            parent, _, label = path.rpartition(" > ")
            found[path] = {"type": "category", "label": label, "items": [], "collapsed": path != ORDER[0]}
            (category(parent)["items"] if parent else top).append(found[path])
        return found[path]

    for group in ORDER:
        category(group)
    for depth in range(3):                                # a category's own pages come before the categories in it
        for name, _ in COMMAND_GROUPS if depth == 2 else []:
            category(f"Command line > Commands > {name}")             # in that table's order
        for page, group, _, text, _ in staged:
            if group and group.count(" > ") == depth:
                methods = page_methods(page, text)
                category(group)["items"].append(
                    {"type": "doc", "id": page, "customProps": {"methods": methods}} if methods else page)
    for category_ in found.values():
        for parent, (label, below) in UNDER.items():
            items = category_["items"]
            if parent in items:
                for page in below:
                    items.remove(page)
                items[items.index(parent)] = {"type": "category", "label": label, "collapsed": False,
                                              "link": {"type": "doc", "id": parent}, "items": below}
    return [item for item in top if not isinstance(item, dict) or item["items"]]     # no --mcp: no empty category


def sidebars_of(staged) -> dict[str, list]:
    """The three menus, one for each tab of the site: the API and the release notes are cut out of "Reference"."""
    guides = sidebar_of(staged)
    reference = next(c for c in guides if isinstance(c, dict) and c["label"] == "Reference")

    def cut_out(label: str) -> list:
        category = next(c for c in reference["items"] if isinstance(c, dict) and c["label"] == label)
        reference["items"].remove(category)
        return category["items"]
    return {"api": cut_out("The GUI's API"), "releases": cut_out("Release notes"), "guides": guides}


# The guide to the MCP server is in that server's repository: --mcp names a checkout of it at a release tag.
MCP_REPOSITORY = "https://github.com/AtomicGaryBusey/CloudDiskExplorer-MCP"
MCP_PAGES = ("README", "setup", "settings", "tools", "export", "secrets", "security", "versions")


def mcp_pages(checkout: Path) -> list[tuple[str, str, str | None, str, str]]:
    """The MCP guide's pages, their links made site paths, or addresses in that repository for other files."""
    guide = checkout / "docs" / "guide"
    missing = [name for name in MCP_PAGES if not (guide / f"{name}.md").is_file()]
    if missing:
        raise SystemExit(f"docs_site.py: {guide} has no {', '.join(missing)}")
    slugs = {name: "mcp" if name == "README" else f"mcp/{name}" for name in MCP_PAGES}

    def link(m: re.Match) -> str:
        label, target = m.group(1), m.group(2)
        if target.startswith("#") or re.match(r"^[a-z][a-z0-9+.-]*:", target):
            return m.group(0)
        path, _, anchor = target.partition("#")
        anchor = f"#{anchor}" if anchor else ""
        if path.removesuffix(".md") in slugs:
            return f"[{label}](/{slugs[path.removesuffix('.md')]}{anchor})"
        key = posixpath.normpath(f"docs/guide/{path}")
        return f"[{label}]({MCP_REPOSITORY}/blob/main/{quote(key)}{anchor})"
    return [("mcp/index" if name == "README" else slugs[name], "AI agents (MCP)", "Overview" if name == "README" else None,
             re.sub(r"(?<!!)\[([^\]]+)\]\(([^)\s]+)\)", link, (guide / f"{name}.md").read_text(encoding="utf-8")),
             "(mcp)") for name in MCP_PAGES]


# The two public sites: "docs" has all pages but the API's, "api" has only those. A link from one to the other is
# made a full address.
SITES = {"docs": "https://docs.clouddiskexplorer.app", "api": "https://api.clouddiskexplorer.app"}


def site_of(page: str) -> str:
    return "api" if page == "reference/gui-api" or page.startswith("reference/gui-api/") else "docs"


def across(body: str, mine: str) -> str:
    """Site paths to pages of the other site become full addresses of that site."""
    def link(m: re.Match) -> str:
        theirs = site_of(m.group(1).lstrip("/").partition("#")[0].rstrip("/"))
        return m.group(0) if theirs == mine else f"]({SITES[theirs]}{m.group(1)})"
    return re.sub(r"\]\((/[^)\s]*)\)", link, body)


API_HOME = """# Cloud Disk Explorer API

The graphical interface of Cloud Disk Explorer uses an HTTP API on your computer. These pages describe it. The API can
change from one version to the next.

[Read the API reference](/reference/gui-api/). For the guides to the program, go to
[the documentation](""" + SITES["docs"] + """/).
"""


def front(title: str | None, position: int, endpoint: bool = False) -> str:
    keys = [f"sidebar_position: {position}"]
    if title:
        keys.append(f"sidebar_label: {json.dumps(title)}")
    if endpoint:                                          # its requests are in the place of the page's contents
        keys.append("hide_table_of_contents: true")
    return "---\n" + "\n".join(keys) + "\n---\n\n"


def main(argv: list[str] | None = None) -> int:
    global OUT
    ap = argparse.ArgumentParser(description="Stage the documentation site's pages.")
    ap.add_argument("--out", type=Path, metavar="DIR", help="the folder to write (default: website/build-input); if it "
                    "has anything in it that is not an earlier stage, nothing is deleted and the script stops")
    ap.add_argument("--mcp", type=Path, metavar="DIR", help="a checkout of the MCP server's repository, for its guide")
    ap.add_argument("--site", choices=sorted(SITES), help="stage one of the two public sites (default: all pages in one)")
    args = ap.parse_args(argv or [])
    if args.out:
        OUT = args.out.resolve()
        if OUT.exists() and (not OUT.is_dir() or {p.name for p in OUT.iterdir()} - {"docs", "static", "sidebars.json"}):
            raise SystemExit(f"docs_site.py: {OUT} has something in it that this script did not write: name another folder")
    if OUT.exists():
        shutil.rmtree(OUT)
    docs = OUT / "docs"
    staged: list[tuple[str, str, str | None, str, str]] = []     # (page, group, title, text, source)
    for source, page, group, title in PAGES:
        staged.append((page, group, title, (ROOT / source).read_text(encoding="utf-8"), source))
    for source, cut in CUT.items():
        for page, group, title, text in cut((ROOT / source).read_text(encoding="utf-8")):
            staged.append((page, group, title, text, source))
    staged.append(("cli/syntax", "Command line", "Command syntax (generated)", syntax_page(), "(generated)"))
    staged.append(("reference/optional-readers", "Reference", "Optional readers (generated)", optional_page(),
                   "(generated)"))
    if args.mcp:
        staged += mcp_pages(args.mcp)
    if args.site == "api":
        staged.insert(0, ("index", "API home", "Introduction", API_HOME, "(generated)"))
    where: dict[str, str] = {}
    for page, _, _, _, source in staged:
        where.setdefault(source, page)                    # of a file in CUT, its first page
    anchor_page: dict[str, dict[str, str]] = {source: {} for source in CUT}
    page_top: dict[str, str] = {}
    for page, _, _, text, source in staged:
        first = next(headings(text.splitlines()), None)
        if first:
            page_top[page] = slug(first[2])
        if source in CUT:
            for a in anchors(text):
                anchor_page[source].setdefault(a, page)
    written = []
    for n, (page, group, title, text, source) in enumerate(staged):
        target = docs / f"{page}.md"
        target.parent.mkdir(parents=True, exist_ok=True)
        body = rewrite(text, source, page, where, anchor_page, page_top)
        if args.site:
            if group != "API home" and site_of(page) != args.site:
                continue
            body = across(body, args.site)
        written.append((page, group, title, body, source))
        target.write_text(front(title, n, bool(page_methods(page, text))) + boxes(plain_colons(body)), encoding="utf-8", newline="\n")
    menus = sidebars_of([page for page in staged if page[1] != "API home"])
    if args.site == "api":
        menus = {"api": ["index", *menus["api"]]}
    elif args.site:
        del menus["api"]
    (OUT / "sidebars.json").write_text(json.dumps(menus, indent=1), encoding="utf-8", newline="\n")
    static = OUT / "static"
    static.mkdir(parents=True, exist_ok=True)
    index, full = llms(written)
    (static / "llms.txt").write_text(index, encoding="utf-8", newline="\n")
    (static / "llms-full.txt").write_text(full, encoding="utf-8", newline="\n")
    for page, _, _, text, _ in written:                   # for the page's "Copy as Markdown" button
        copy = static / "md" / f"{page}.md"
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_text(text.strip() + "\n", encoding="utf-8", newline="\n")
    print(f"staged {len(written)} pages in {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
