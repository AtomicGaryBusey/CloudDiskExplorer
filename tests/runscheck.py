"""A check shared by the readers' tests: each file's runs on the volume (the reader's own (byte offset or None, length),
which files.open_entry turns into allocated, owner and nonzero-map --live's places) hold the file's bytes, read in
pieces, holes as zeros; allocated is their sum; and owner names the file at a byte inside them."""

import json
import types

from cdexp import cli, files

PIECE = 1 << 20


def check(image: str, label: str, capsys, expect_runs: set[str]) -> dict:
    """{path: allocated} for the files with runs; asserts the files in `expect_runs` have them."""
    session = cli.Session(types.SimpleNamespace(disk=image, volume=label, rebuild=False))
    volume = session.volume
    found = {}
    for row in session.index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND size > 0"):
        fh, runs, unit = files.open_entry(volume, row)
        if not runs:
            continue
        placed = volume.fs.entry(row["ref"]).runs
        at = 0
        for where, length in placed:
            length = min(length, row["size"] - at)
            for done in range(0, length, PIECE):
                take = min(PIECE, length - done)
                fh.seek(at + done)
                want = fh.read(take)
                if where is None:
                    assert want == bytes(take), (row["path"], at + done)
                else:
                    volume.fh.seek(where + done)
                    assert volume.fh.read(take) == want, (row["path"], at + done)
            at += length
            if at >= row["size"]:
                break
        assert at == row["size"], row["path"]
        allocated = files.allocated_bytes(volume, row)
        assert allocated == sum(n for start, n in runs if start is not None) * unit, row["path"]
        found[row["path"]] = allocated
    assert expect_runs <= set(found), expect_runs - set(found)
    path = sorted(expect_runs)[0]
    row = session.index.lookup(path)
    first = next(where for where, _ in volume.fs.entry(row["ref"]).runs if where is not None)
    session.close()
    capsys.readouterr()
    cli.main(["owner", "-v", label, "--format", "json", image, str(first + 1)])
    said = capsys.readouterr().out
    assert any(json.loads(line).get("path") == path for line in said.splitlines() if line.strip()), said[:500]
    return found
