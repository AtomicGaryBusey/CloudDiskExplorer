"""`browser-profiles`: which browsers and profiles a volume has or had, and whose they are (cdexp/browserprofiles.py)."""

from __future__ import annotations

from .. import cli, norows
from ..norows import Looked
from ..ops import Result, _ns_text, _simple_result

BROWSER_PROFILE_COLUMNS = ["browser", "user", "profile", "profile_name", "signed_in", "version", "made_with", "state", "driven_by", "created", "last_used", "last_written", "holds",
                           "older_copies", "path", "note"]


def run_browser_profiles(session, opts, log) -> Result:
    """A row for each profile of a browser. Only the files that describe a profile are opened."""
    from .. import aisettings, browserprofiles

    log("looking for the profiles of browsers")
    found, summary, notes = browserprofiles.find(session.index, aisettings.reader(session.volume, session.disk))

    def rows(_result):
        for row in found:
            shown = {**row, "holds": "; ".join(row["holds"]) or None, "older_copies": "; ".join(row["older_copies"]) or None}
            yield {**{k: cli._printable(v) if isinstance(v, str) else v for k, v in shown.items()}, **{k: _ns_text(row[k]) for k in ("created", "last_used", "last_written")}}
    result = _simple_result("browser-profiles", BROWSER_PROFILE_COLUMNS, rows)
    result.summary.update({**summary, "browsers": {cli._printable(k): n for k, n in summary["browsers"].items()}, "users": [cli._printable(u) for u in summary["users"]]})
    result.notes.extend(map(cli._printable, notes))         # paths and names are evidence
    if found:
        result.notes.append("`holds` says which files are there: one of them can be empty, as a browser makes most of them at its first start. `created`, `last_used`, `profile_name` and "
                            "`signed_in` are what the browser wrote, and the account can change them. `last_written` is the newest time of those files")
        if summary["driven"]:
            result.notes.append("`driven_by` goes by the names of folders that such a program makes. A person can open the same profile, and an agent can drive a person's: no such name says nothing of that")
    return norows.explained(session, result, lambda: [
        Looked("profiles of a browser", trouble=[*map(cli._printable, notes.troubles())], hint="`limits` names the browsers that are not looked for")])
