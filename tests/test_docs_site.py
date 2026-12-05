"""The documentation site's staging (tools/docs_site.py; docs/design/docs-site-plan.md): every command has its page,
only the listed user-facing pages are on the site, and no link points into the private repository."""

import argparse
import importlib.util
import re
from pathlib import Path

import pytest

from cdexp import cli

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def staged(tmp_path_factory):
    spec = importlib.util.spec_from_file_location("docs_site", ROOT / "tools" / "docs_site.py")
    site = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(site)
    site.OUT = tmp_path_factory.mktemp("site") / "build-input"
    assert site.main() == 0
    return site, site.OUT / "docs"


def _commands():
    parser = cli.build_parser()
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return set(action.choices)
    return set()


def test_every_command_has_its_own_page(staged):
    site, docs = staged
    titles = set()
    for page in (docs / "cli" / "commands").glob("*.md"):
        first = next(line for line in page.read_text(encoding="utf-8").splitlines() if line.startswith("# "))
        titles.add(first[2:].strip().strip("`"))
    # a command with subcommands (azure, aws, gcp, hashsets) has a page per subcommand ("azure disks")
    # and one documented inside another's section (hashsets, under hashset) has its syntax line there
    pages = "\n".join(p.read_text(encoding="utf-8") for p in (docs / "cli" / "commands").glob("*.md"))
    missing = {name for name in _commands() if name not in titles and f"cdexp {name}" not in titles
               and not any(t.startswith(name + " ") for t in titles)
               and not re.search(rf"^cdexp {re.escape(name)}\b", pages, re.MULTILINE)}
    assert not missing, f"commands with no page on the site (a ### section in docs/user-guide/cli.md): {missing}"


def test_only_the_listed_pages_are_on_the_site(staged):
    site, docs = staged
    listed = {page for _, page, _, _ in site.PAGES}
    on_site = {p.relative_to(docs).with_suffix("").as_posix() for p in docs.rglob("*.md")}
    others = {p for p in on_site if not p.startswith("cli/")}
    assert others == listed
    text = "\n".join(p.read_text(encoding="utf-8") for p in docs.rglob("*.md"))
    for internal in ("research-log", "docs/findings/", "docs/upstream/", "OPERATOR-BACKLOG"):
        assert f"]({internal}" not in text and f"/{internal}" not in re.findall(r"\]\(([^)]+)\)", text)


def test_no_link_leads_into_the_repository(staged):
    """The repository is private: a link to one of its files, from the site, would not open for a reader."""
    site, docs = staged
    for page in docs.rglob("*.md"):
        fenced = False
        for line in page.read_text(encoding="utf-8").splitlines():
            if site.FENCE.match(line):
                fenced = not fenced
                continue
            if fenced:
                continue
            for _, target in site.LINK.findall(line):
                assert target.startswith(("/", "#", "http://", "https://", "mailto:")), (page.name, target)
                assert "github.com/AtomicGaryBusey/CloudDiskExplorer" not in target, (page.name, target)
