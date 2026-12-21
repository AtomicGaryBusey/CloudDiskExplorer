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
