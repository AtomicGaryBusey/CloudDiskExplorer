"""`ai-agents`: which AI agents and AI apps a volume has, or had, and for which account (cdexp/aiagents.py)."""

from __future__ import annotations

from .. import cli, norows
from ..norows import Looked
from ..ops import Result, _ns_text, _simple_result

AI_AGENT_COLUMNS = ["application", "vendor", "kind", "user", "path", "version", "state", "files", "deleted_files", "size", "first_written", "last_written", "note"]


def run_ai_agents(session, opts, log) -> Result:
    """A row for each place of an AI app that the volume has. From the index alone: no file is opened."""
    from .. import aiagents

    log("looking for the places of AI apps")
    unknown = f"cdexp does not know the places of {', '.join(aiagents.NOT_KNOWN)}: that none of them is listed says nothing of them"
    found, summary, notes = aiagents.find(session.index)

    def rows(_result):
        for row in found:
            yield {**{k: cli._printable(v) if isinstance(v, str) else v for k, v in row.items()},
                   "first_written": _ns_text(row["first_written"]), "last_written": _ns_text(row["last_written"])}
    result = _simple_result("ai-agents", AI_AGENT_COLUMNS, rows)
    result.summary.update(summary)
    result.notes.extend(notes)
    if found:
        result.notes.append(
            "by the names and places of files: no file was opened, so that a folder is there says nothing of what was asked or done. `last_written` is the "
            "newest time of a file there, and an update or a start without a question can write one. `sessions` counts files: one database can hold many sessions")
        result.notes.append(unknown)
        if summary["without_a_program"]:
            result.notes.append(
                f"no program was found of: {', '.join(summary['without_a_program'])}. It can have been removed, be a copy that needs no installation, or be at a place that "
                "cdexp does not know; and another app can make such a folder. `system`, `launched` and `execution` show installed programs and what ran")
    return norows.explained(session, result, lambda: [
        Looked("places of an AI agent or AI app", trouble=notes.troubles(), hint=f"cdexp knows the places of {len(aiagents.APPS)} apps; {unknown}")])
