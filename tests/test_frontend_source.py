"""Checks of the GUI's frontend source that need no browser (the frontend has no unit-test runner of its own)."""

import re
from pathlib import Path

FRONTEND = Path(__file__).resolve().parent.parent / "frontend" / "src"


def test_every_analysis_dialog_field_is_reset_for_each_request():
    """The engineering review's D-824: the AnalysisDialog's reset effect (deps [request, home]) left 22 of its fields
    unreset, so one request's choices carried into the next. Every useState setter of the dialog is called in that
    effect: a field added without its reset fails here."""
    source = (FRONTEND / "AnalysisDialogs.tsx").read_text(encoding="utf-8")
    start = source.index("export function AnalysisDialog(")
    end = source.index("}, [request, home]);", start)
    setters = set(re.findall(r"const \[\w+, (set\w+)\] = useState", source[start:end]))
    effect = source[source.rfind("useEffect(", start, end):end]
    unreset = sorted(setters - set(re.findall(r"\b(set\w+)\(", effect)))
    assert len(setters) > 50 and unreset == [], unreset


def test_a_page_says_that_the_disks_source_changed():
    """The page itself is checked in a browser (tests/gui/sweep.py, step source_changed); here, that folders and disks have the
    warning, and that the built page that is served has it too."""
    app = (FRONTEND / "App.tsx").read_text(encoding="utf-8")
    assert re.search(r't\.kind !== "results" && t\.id === activeId && \(\s*<SourceChanged\s+disk=\{t\.disk\}', app)
    built = FRONTEND.parent.parent / "cdexp" / "gui" / "static"
    script, = re.findall(r'src="\.?/?(assets/index-[^"]+\.js)"', (built / "index.html").read_text(encoding="utf-8"))
    assert "The source of this disk changed after it was opened" in (built / script).read_text(encoding="utf-8")


def test_the_products_icon_is_one_drawing():
    """The browser's tab, the title bar and the page that is served have the same one."""
    def drawn(text):
        return re.findall(r'<path fill="(#\w+)" d="([^"]+)"', text)

    tab = (FRONTEND.parent / "public" / "favicon.svg").read_text(encoding="utf-8")
    static = FRONTEND.parent.parent / "cdexp" / "gui" / "static"
    assert len(drawn(tab)) == 2 and drawn(tab) == drawn((FRONTEND / "ProductIcon.tsx").read_text(encoding="utf-8"))
    assert (static / "favicon.svg").read_text(encoding="utf-8") == tab
    script, = re.findall(r'src="\.?/?(assets/index-[^"]+\.js)"', (static / "index.html").read_text(encoding="utf-8"))
    assert all(d in (static / script).read_text(encoding="utf-8") for _, d in drawn(tab))
