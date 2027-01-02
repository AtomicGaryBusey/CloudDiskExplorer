"""`ai-agents`: which AI agents and AI apps a volume has, or had, and for which account (cdexp/aiagents.py, cdexp/aiinstalled.py)."""

from __future__ import annotations

from .. import cli, norows
from ..norows import Looked
from ..ops import Result, _ns_text, _simple_result

AI_AGENT_COLUMNS = ["application", "vendor", "kind", "user", "path", "version", "state", "files", "deleted_files", "size", "first_written", "last_written", "note"]


def run_ai_agents(session, opts, log) -> Result:
    """A row for each place of an AI app that the volume has, from the index alone, and for each entry of one in Windows' lists of
    installed programs. Of an app's files, only the one that gives its version is opened."""
    from .. import aiagents, aiinstalled, files

    log("looking for the places of AI apps")
    unknown = f"cdexp does not know the places of {', '.join(aiagents.NOT_KNOWN)}: that none of them is listed says nothing of them"
    found, summary, notes = aiagents.find(session.index)
    log("reading Windows' lists of installed programs")
    listed, not_read, more = aiinstalled.find(session.volume, session.disk, session.index)
    found = aiinstalled.join(found, summary, listed, not_read)
    notes.extend(more)
    notes.extend(aiinstalled.own_versions(found, session.index, lambda entry: files.stream(session.volume, session.disk, entry)))

    def rows(_result):
        for row in found:
            yield {**{k: cli._printable(row[k]) if isinstance(row[k], str) else row[k] for k in AI_AGENT_COLUMNS},
                   "first_written": _ns_text(row["first_written"]), "last_written": _ns_text(row["last_written"])}
    result = _simple_result("ai-agents", AI_AGENT_COLUMNS, rows)
    result.summary.update(summary)
    result.notes.extend(map(cli._printable, notes))         # paths are evidence
    if found:
        result.notes.append(
            "by the names and places of files: no file of an app was opened but the one that gives its version, so that a folder is there says nothing of what was asked or done. `last_written` is the "
            "newest time of a file there, and an update or a start without a question can write one. `sessions` counts files: one database can hold many sessions")
        result.notes.append(unknown)
        if listed:
            result.notes.append(
                "`installed` is an entry in Windows' own lists of installed programs, and `path` the registry hive that has it. An account can write to its own hive. Most command-line "
                "agents have no such entry, and one can stay after the program is gone")
        if summary["without_a_program"]:
            result.notes.append(
                f"no program was found of: {', '.join(summary['without_a_program'])}. It can have been removed, be a copy that needs no installation, or be at a place that "
                "cdexp does not know; and another app can make such a folder. `system`, `launched` and `execution` show installed programs and what ran")
    return norows.explained(session, result, lambda: [
        Looked("places of an AI agent or AI app", trouble=[*map(cli._printable, notes.troubles())], hint=f"cdexp knows the places of {len(aiagents.APPS)} apps; {unknown}")])
