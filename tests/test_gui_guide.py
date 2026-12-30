"""The GUI guide against the GUI itself. The documentation session read the guide as a new user (2026-12-30): two
items of the Analyze menu were not in its table, two rows named fewer file systems than the analysis works on, and
four sections were not in its list of contents."""

import re
from pathlib import Path

from cdexp.gui.analysis import FS_NAMES, KINDS

ROOT = Path(__file__).resolve().parent.parent
GUIDE = (ROOT / "docs/user-guide/gui.md").read_text(encoding="utf-8")
MENU = (ROOT / "frontend/src/AnalysisDialogs.tsx").read_text(encoding="utf-8")
ITEM = re.compile(r'\{ (?:group: "([^"]+)", )?kind: "([^"]+)", label: "([^"]+)"')


def table_items(guide):
    """[(group or None, label, the file systems in brackets after it or None)] of the guide's table of analyses."""
    section = guide.split("\n## Analyzing a volume\n")[1].split("\n## ")[0]
    found = []
    for row in re.findall(r"^\| ([^|]*…[^|]*) \|", section, re.M):
        group, _, labels = row.rpartition(" ▸ ")
        found += [(group or None, label.strip(" ,"), (systems or "").split(", ") if systems else None)
                  for label, systems in re.findall(r"([^…]*?(?:\([^)]*\))?…)(?: \(([^)]*)\))?", labels.split(":")[0])]
    return found


def missing_items(guide):
    listed = {(group, label) for group, label, _ in table_items(guide)}
    return [label for group, _, label in ITEM.findall(MENU) if (group or None, label) not in listed]


def wrong_systems(guide):
    """Rows whose bracket holds only names of file systems, and not those the analysis works on."""
    kinds = {(group or None, label): kind for group, kind, label in ITEM.findall(MENU)}
    wrong = []
    for group, label, systems in table_items(guide):
        kind = kinds.get((group, label))
        if kind and systems and set(systems) <= set(FS_NAMES.values()):
            works_on = {FS_NAMES[name] for name in KINDS[kind][0] or FS_NAMES}
            if set(systems) != works_on:
                wrong.append((label, sorted(works_on)))
    return wrong


def not_in_contents(guide):
    contents = re.findall(r"^- \[(.*?)\]\(#", guide.split("\n## ")[0], re.M)
    return [heading for heading in re.findall(r"^## (.*)$", guide, re.M) if heading not in contents]


def test_the_guide_lists_every_analysis_of_the_menu():
    assert len(ITEM.findall(MENU)) > 50, "the menu's items are no longer found: the pattern needs a look"
    assert missing_items(GUIDE) == []


def test_the_guide_names_the_file_systems_an_analysis_works_on():
    assert wrong_systems(GUIDE) == []


def test_the_guides_contents_list_every_section():
    assert not_in_contents(GUIDE) == []


def test_these_checks_can_fail():
    assert missing_items(GUIDE.replace("| Owner of offsets… |", "| Owners |")) == ["Owner of offsets…"]
    assert [label for label, _ in wrong_systems(GUIDE.replace("(NTFS, APFS, FAT, exFAT)", "(NTFS)"))] == [
        "Check timestamps…"]
    assert not_in_contents(GUIDE.replace("- [Cases](#cases)\n", "")) == ["Cases"]
