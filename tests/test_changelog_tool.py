"""tools/changelog.py: the CHANGELOG's newest entries written from the commit messages (the owner's lifecycle choice
of 2026-12-19), in a throwaway repository."""
import importlib.util
import subprocess
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parent.parent / "tools" / "changelog.py"


def _load(root: Path):
    spec = importlib.util.spec_from_file_location("changelog_tool", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.ROOT, module.CHANGELOG = root, root / "CHANGELOG.md"
    return module


def _git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True).stdout.strip()


def _commit(root, name, text, message):
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")
    _git(root, "add", name)
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", message)
    return _git(root, "rev-parse", "HEAD")


def test_the_block_is_the_commits_since_its_marker_newest_first(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    base = _commit(root, "a.py", "1", "start")
    (root / "CHANGELOG.md").write_text(f"# Changelog\n\n## Unreleased (0.1.1.dev0)\n\n<!-- commits since {base} -->\n"
                                       f"<!-- end of commits -->\n\n### by hand\n- kept\n", encoding="utf-8")
    _commit(root, "cdexp/x.py", "2", "x: a fix\n\nWhy it was wrong.\n\n# Conflicts:\n#\tCHANGELOG.md\n#\tTODO.md\n\nCo-Authored-By: Someone <s@example.invalid>")
    _commit(root, "TODO.md", "todo", "TODO: noted")                  # only TODO: left out
    _commit(root, "CHANGELOG.md", (root / "CHANGELOG.md").read_text(encoding="utf-8"), "changelog: written")
    _commit(root, "cdexp/y.py", "3", "y: another")
    tool = _load(root)
    text = tool.render((root / "CHANGELOG.md").read_text(encoding="utf-8"))
    block = text.split(f"<!-- commits since {base} -->\n")[1].split("<!-- end of commits -->")[0]
    headings = [line for line in block.splitlines() if line.startswith("### ")]
    assert [h.split(" (")[0] for h in headings] == ["### y: another", "### x: a fix"]
    assert "Conflicts" not in block and "TODO.md" not in block
    assert "Why it was wrong." in block and "Co-Authored-By" not in block and "TODO: noted" not in block \
        and "changelog: written" not in block
    assert text.endswith("### by hand\n- kept\n")                          # what was written by hand stays
    assert tool.main(["--check"]) == 1                                     # not written yet
    assert tool.main([]) == 0 and tool.main(["--check"]) == 0              # written: matches
    assert tool.render(text) == text                                       # stable on a second run


def test_a_changelog_with_no_marker_is_refused(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    tool = _load(root)
    with pytest.raises(SystemExit, match="no '<!-- commits since HASH -->' marker"):
        tool.render("# Changelog\n\n## Unreleased\n")
