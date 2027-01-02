"""`ai-settings`: what the settings of AI agents start, allow and trust (cdexp/aisettings.py)."""

from __future__ import annotations

from .. import cli, norows
from ..norows import Looked
from ..ops import Result, _ns_text, _simple_result

AI_SETTING_COLUMNS = ["application", "kind", "user", "scope", "project", "event", "name", "command", "address", "variables", "value", "flag", "path", "where",
                      "modified", "note"]


def run_ai_settings(session, opts, log) -> Result:
    """A row for each hook, command, MCP server, permission, trusted folder and address in the settings files of AI agents."""
    from .. import aisettings

    log("reading the settings of AI agents")
    found, summary, notes = aisettings.find(session.index, aisettings.reader(session.volume, session.disk))

    def rows(_result):
        for row in found:
            yield {**{k: cli._printable(v) if isinstance(v, str) else v for k, v in row.items()}, "modified": _ns_text(row["modified"])}
    result = _simple_result("ai-settings", AI_SETTING_COLUMNS, rows)
    result.summary.update(summary)
    result.notes.extend(map(cli._printable, notes))         # the target of a link and a path are evidence
    if found:
        result.notes.append("what the files say: a hook or a server that is listed here did not always run, and an app can ask before it uses the settings of a project. The values "
                            "of variables and headers are not given, as many are keys; a command or an address can have a key in it too, and is given as it is written")
    return norows.explained(session, result, lambda: [
        Looked("settings of an AI agent", found=summary["files_read"], trouble=[*map(cli._printable, notes.troubles())],
               hint="`ai-agents` lists the places of AI apps, and `limits` names the settings that are not read")])
