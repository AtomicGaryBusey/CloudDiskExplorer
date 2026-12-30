"""The platform layer stays where it is: code that asks which operating system it runs on lives only in the files
listed here, each for a reason docs/platforms.md gives (the owner's choice of 2026-12-04, from the platform-complexity
analysis: one code base with a small platform layer, kept from spreading).

A new check elsewhere fails this test. Put it in one of these files (most belong in winpath, private or sparse), or,
where it truly belongs elsewhere, add the file with its reason and a row in docs/platforms.md in the same commit.
"""

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "cdexp"

# file (relative to cdexp/) -> why it asks which platform it is on
ALLOWED = {
    "winpath.py": "long paths: Windows' extended-length form",
    "macprivacy.py": "what macOS's privacy settings refuse (EPERM): the message says so, and what to do",
    "private.py": "private files: access lists on Windows, file modes elsewhere",
    "awake.py": "holding off idle sleep: caffeinate on macOS, SetThreadExecutionState on Windows",
    "bulkhash.py": "the hashes of much data: Windows' own (CNG) on Windows ARM64, where Python's OpenSSL is slower",
    "sparse.py": "holes in written files: FSCTL_SET_SPARSE on NTFS, F_PUNCHHOLE on APFS",
    "case.py": "the examination record's lock: msvcrt on Windows, flock elsewhere",
    "proclock.py": "a lock held for a process's life (a session cache's): msvcrt on Windows, flock elsewhere",
    "archive/external.py": "bsdtar by its full System32 path on Windows; the machine's memory",
    "carve.py": "PhotoRec's Windows build asks for administrator: run as invoker",
    "cli.py": "UTF-8 output when redirected on Windows; making the cache and configuration folders private there",
    "files.py": "names an export may not use on Windows (CON, a trailing dot)",
    "gui/analysis.py": "whether a process is alive: os.kill(pid, 0) sends Ctrl+C on Windows",
    "reproduce.py": "describes the machine in a reproduce record (no branch)",
    "validation.py": "describes the machine in a validation report (no branch)",
    "doctor.py": "reports this machine's cdexp: Windows ARM64 lacks four extras and needs python.org's Python",
    "outdir.py": "writing relative to an open output folder: dir_fd on POSIX, handle-relative opens on Windows",
    "winjob.py": "a child process that ends with cdexp: a job object on Windows (elsewhere the child has an alarm)",
    "winat.py": "outdir's Windows half: folders and files opened by handle (ported from the MCP server's winfs.py)",
    "privateroot.py": "a private folder's path checked from the root: owners and access lists on Windows, modes and "
                      "owners elsewhere (ported from the MCP server)",
}


def _asks_platform(node) -> bool:
    """A comparison with sys.platform or os.name, or a call of platform.system, machine or platform."""
    def named(n, owner, attr):
        return isinstance(n, ast.Attribute) and n.attr == attr and isinstance(n.value, ast.Name) and n.value.id == owner

    if isinstance(node, ast.Compare):
        return any(named(n, "sys", "platform") or named(n, "os", "name") for n in [node.left, *node.comparators])
    if isinstance(node, ast.Call):
        return any(named(node.func, "platform", attr) for attr in ("system", "machine", "platform"))
    return False


def _files_asking(root: Path = ROOT) -> dict:
    found = {}
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        lines = [n.lineno for n in ast.walk(tree) if _asks_platform(n)]
        if lines:
            found[path.relative_to(root).as_posix()] = sorted(lines)
    return found


def _outside(root: Path = ROOT) -> dict:
    return {f: lines for f, lines in _files_asking(root).items() if f not in ALLOWED}


def test_platform_checks_stay_in_the_platform_layer():
    outside = _outside()
    assert not outside, (f"platform checks outside the platform layer: {outside}. Move them into winpath, private or "
                         f"sparse, or add the file to ALLOWED with its reason and a row in docs/platforms.md")


def test_the_allowed_list_has_no_stale_entries():
    """A file that no longer asks comes off the list, so the list stays the layer as it is."""
    stale = sorted(set(ALLOWED) - set(_files_asking()))
    assert not stale, f"no longer ask which platform they are on: take them off ALLOWED: {stale}"


def test_the_check_finds_each_form():
    forms = ['sys.platform == "win32"', 'os.name != "nt"', '"darwin" == sys.platform', "platform.system()",
             "platform.machine()"]
    for source in forms:
        assert any(_asks_platform(n) for n in ast.walk(ast.parse(source))), source
    assert not any(_asks_platform(n) for n in ast.walk(ast.parse('os.path.join("a", "b") == x; sys.argv[0]')))


def test_a_check_planted_outside_the_layer_is_found(tmp_path):
    (tmp_path / "gui").mkdir()
    (tmp_path / "winpath.py").write_text('import os\nWINDOWS = os.name == "nt"\n', encoding="utf-8")
    (tmp_path / "gui" / "new.py").write_text('import sys\n\nif sys.platform == "win32":\n    pass\n',
                                             encoding="utf-8")
    assert _outside(tmp_path) == {"gui/new.py": [3]}
