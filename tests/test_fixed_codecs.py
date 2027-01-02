"""Code that reads evidence in one fixed Western character set gives wrong letters for a Japanese or Russian system, without a word. Each place that names such a set is here with its
reason; a new one needs codepages.py (names and guesses), ansi.py (Windows' own page), unixtext.py (a system's locale) or nameencoding.py (what the examiner chose) first."""

import ast
import re
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1] / "cdexp"
WESTERN = re.compile(r"cp1252|cp437|latin[-_]?1|iso-?8859-?1|windows-1252", re.I)
FORMAT = "the format's own character set, or ASCII marks and names"
GUESS = "the page to fall back to: the text is read with the others, and a note says that it is a guess"
NAMES = "what names are read in until the examiner chooses another set (cdexp encoding)"
ALLOWED = {
    "codepages.py": "the list of character sets itself", "searchcodes.py": "the list of sets to search in", "ansi.py": "the one guess where no system is known", "nameencoding.py": NAMES,
    "optical.py": NAMES, "isowalk.py": NAMES, "volmeta.py": NAMES, "fatdirent.py": NAMES, "fatdeleted.py": NAMES, "fatcheck.py": NAMES, "analyses/checks.py": NAMES,
    "zipscan.py": GUESS, "parts.py": GUESS, "archive/cab.py": GUESS, "archive/rar.py": GUESS, "archive/zip.py": GUESS, "archive/ziplocal.py": GUESS, "rtftext.py": GUESS, "browsers.py": GUESS,
    "archive/retro.py": "the Amiga's set is Latin-1", "archive/tar.py": "gzip's own rule for a name, after UTF-8", "udf.py": "OSTA's 8-bit form is Latin-1", "pdfmeta.py": "PDFDocEncoding, with its own letters",
    "pdftext.py": "a PDF's operators and names; WinAnsi for a font that names no other", "wordtext.py": "compressed text in Word is Windows-1252 by its format", "officetext.py": "compressed text in Excel and PowerPoint is the low half of UTF-16",
    "pcap.py": "HTTP's rule for headers", "blob.py": "http.client reads headers so", "mbox.py": "back to the bytes that email read so", "forteagent.py": "a mark of ASCII letters", "floppy.py": "comments of IMD and TD0 images",
    "hivecells.py": "a name with the 8-bit flag is the low half of UTF-16", "winpersist.py": "a form is tried for its ASCII letters; text is given by ansi.py", "desktopini.py": "keys and CLSIDs are ASCII",
    **dict.fromkeys(("wmirepo.py", "diskcheck.py", "disk.py", "vhd.py", "dsstore.py", "partsaid.py", "mp4meta.py", "ewf.py", "bom.py", "ntfsmeta.py", "usb.py", "aff.py"), FORMAT)}


def _named(path: Path) -> bool:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docs = {id(node.value) for node in ast.walk(tree) if isinstance(node, ast.Expr)}
    return any(isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs and WESTERN.fullmatch(node.value) for node in ast.walk(tree))


def test_each_place_with_a_fixed_western_character_set_has_its_reason():
    found = {path.relative_to(PACKAGE).as_posix() for path in PACKAGE.rglob("*.py") if _named(path)}
    lists = {"codepages.py", "searchcodes.py"}              # names in longer texts there
    assert found - ALLOWED.keys() == set(), "read this file's first lines"
    assert ALLOWED.keys() - found - lists == set(), "no longer needed in the list"


def test_such_a_name_is_seen(tmp_path):
    path = tmp_path / "a.py"
    for code, wanted in (("x.decode('latin-1')", True), ("def f(e='CP437'): 'cp437'", True), ("'cp1252'", False), ("y = 'read as cp1252'", False), ("z = {'a': 'iso-8859-1'}", True)):
        path.write_text(code, encoding="utf-8")
        assert _named(path) is wanted, code
