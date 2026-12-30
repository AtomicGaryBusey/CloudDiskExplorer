"""Stage the documentation site's pages from the repository's own Markdown (docs/design/docs-site-plan.md).

    python tools/docs_site.py            # writes website/build-input/ (thrown away and made again each time)

The pages stay where they are and are the one copy: this script reads the files listed in PAGES, cuts the long
command-line guide into one page per section and per command, rewrites the links between them to the site's own
paths, sends links to files that are not on the site to the public repository on GitHub, and writes the sidebar. Nothing here is edited by hand; a build starts from it again.
Only files listed in PAGES are read: the site shows user-facing pages and nothing else (the owner's decision,
2026-12-05)."""

from __future__ import annotations

import json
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
    ("README.md", "index", None, "Introduction"),
    ("docs/user-guide/first-steps.md", "first-steps", "Using it", "First steps"),
    ("docs/user-guide/gui.md", "gui", "Using it", "The graphical interface"),
    ("docs/user-guide/live-response.md", "live-response", "Using it", "Live response"),
    ("docs/azure/access-and-snapshots.md", "azure/access-and-snapshots", "Cloud sources", None),
    ("docs/azure/disk-encryption.md", "azure/disk-encryption", "Cloud sources", None),
    ("docs/detecting-cdexp.md", "detecting-cdexp", "For defenders", "Detecting and blocking cdexp"),
    ("docs/forensics/evidence-handling.md", "forensics/evidence-handling", "Examining evidence", None),
    ("docs/forensics/azure-artifacts.md", "forensics/azure-artifacts", "Examining evidence", None),
    ("docs/forensics/aws-gcp-artifacts.md", "forensics/aws-gcp-artifacts", "Examining evidence", None),
    ("docs/forensics/ntfs-edge-cases.md", "forensics/ntfs-edge-cases", "Examining evidence", None),
    ("docs/forensics/parser-sources.md", "forensics/parser-sources", "Examining evidence", None),
    ("docs/reference/gui-api.md", "reference/gui-api", "Reference", "The GUI's API"),
    ("docs/platforms.md", "reference/platforms", "Reference", "Platforms"),
    ("docs/architecture.md", "reference/architecture", "Reference", "Architecture"),
    ("CHANGELOG.md", "release-notes", "Reference", "Release notes"),
]
GENERATED_PAGES = {"cli/syntax", "reference/optional-readers"}     # made from cdexp's own code, not a page
CLI = "docs/user-guide/cli.md"          # cut into cli/<section> and cli/commands/<command>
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
            pages.append(("cli/commands/index", "Commands", "All commands",
                          "\n".join(_promote(lines[start:intro_end], by=1))))
            for k, (cstart, ctitle) in enumerate(commands):
                cend = commands[k + 1][0] if k + 1 < len(commands) else end
                body = _promote(lines[cstart:cend])               # its "###" becomes the page's h1
                name = slug(ctitle) or "command"
                if name == "index":                       # `cdexp index`: index.md is the folder's own page
                    name = "index-command"
                pages.append((f"cli/commands/{name}", "Commands", ctitle.strip("`"),
                              "\n".join(body)))
        else:
            body = lines[start:end]
            pages.append((f"cli/{slug(title)}", "Command line", title, "\n".join(_promote(body, by=1))))
    return pages


def _promote(body: list[str], by: int | None = None) -> list[str]:
    """Raise a cut section's headings so its first is the page's h1, outside fenced code."""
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
    if out and not out[0].startswith("# ") and HEADING.match(out[0]):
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


def rewrite(text: str, source: str, page: str, where: dict[str, str], anchor_page: dict[str, str],
            page_top: dict[str, str]) -> str:
    """Links to pages on the site become site paths; to an anchor of the CLI guide, the page that holds it; to a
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
            if source == CLI and anchor in anchor_page:
                return f"[{label}]({site_link(anchor_page[anchor], anchor)})"
            return m.group(0)
        resolved = (ROOT / Path(source).parent / path).resolve()
        try:
            key = resolved.relative_to(ROOT).as_posix()
        except ValueError:
            return label
        if key == CLI:
            if anchor in anchor_page:
                return f"[{label}]({site_link(anchor_page[anchor], anchor)})"
            return f"[{label}]({site_link('cli/index', '')})"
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


def front(title: str | None, position: int) -> str:
    keys = [f"sidebar_position: {position}"]
    if title:
        keys.append(f"sidebar_label: {json.dumps(title)}")
    return "---\n" + "\n".join(keys) + "\n---\n\n"


def main() -> int:
    if OUT.exists():
        shutil.rmtree(OUT)
    docs = OUT / "docs"
    staged: list[tuple[str, str, str | None, str, str]] = []     # (page, group, title, text, source)
    for source, page, group, title in PAGES:
        staged.append((page, group, title, (ROOT / source).read_text(encoding="utf-8"), source))
    for page, group, title, text in cut_cli((ROOT / CLI).read_text(encoding="utf-8")):
        staged.append((page, group, title, text, CLI))
    staged.append(("cli/syntax", "Command line", "Command syntax (generated)", syntax_page(), "(generated)"))
    staged.append(("reference/optional-readers", "Reference", "Optional readers (generated)", optional_page(),
                   "(generated)"))
    where = {source: page for page, _, _, _, source in staged if source != CLI}
    anchor_page, page_top = {}, {}
    for page, _, _, text, source in staged:
        first = next(headings(text.splitlines()), None)
        if first:
            page_top[page] = slug(first[2])
        if source == CLI:
            for a in anchors(text):
                anchor_page.setdefault(a, page)
    groups: dict[str, list[str]] = {}
    order = ["Using it", "Command line", "Commands", "Cloud sources", "Examining evidence", "For defenders", "Reference"]
    written = []
    for n, (page, group, title, text, source) in enumerate(staged):
        target = docs / f"{page}.md"
        target.parent.mkdir(parents=True, exist_ok=True)
        body = rewrite(text, source, page, where, anchor_page, page_top)
        written.append((page, group, title, body, source))
        target.write_text(front(title, n) + plain_colons(body), encoding="utf-8", newline="\n")
        if group:
            groups.setdefault(group, []).append(page)
    sidebar = ["index"]
    for group in order:
        items = groups.get(group, [])
        if group == "Command line":
            items = items + [{"type": "category", "label": "Commands", "items": groups.get("Commands", [])}]
        if group == "Commands":
            continue
        sidebar.append({"type": "category", "label": group, "items": items, "collapsed": group != "Using it"})
    (OUT / "sidebars.json").write_text(json.dumps({"docs": sidebar}, indent=1), encoding="utf-8", newline="\n")
    static = OUT / "static"
    static.mkdir(parents=True, exist_ok=True)
    index, full = llms(written)
    (static / "llms.txt").write_text(index, encoding="utf-8", newline="\n")
    (static / "llms-full.txt").write_text(full, encoding="utf-8", newline="\n")
    print(f"staged {len(staged)} pages in {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
