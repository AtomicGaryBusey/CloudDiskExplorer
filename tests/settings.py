"""Put a whole file of cdexp's settings in place, for a test's start (cdexp itself changes them: private.changing)."""

import json

from cdexp import cli, private


def save(path, data: dict) -> None:
    private.mkdir(path.parent)
    private.write_text(path, json.dumps(data))


def save_sources(sources: dict) -> None:
    save(cli._sources_file(), sources)
