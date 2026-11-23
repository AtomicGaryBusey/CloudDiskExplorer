"""Compare cdexp's reading of a Mac's cron and at files (cdexp/macsched.py) with what Apple's own tools said, from the
folder the cron collector's `collect` filled. Prints counts and mismatches, never the commands themselves.

    .venv/bin/python tools/mac-cron-collector/check.py OUT
"""

from __future__ import annotations

import calendar
import sys
import time
from pathlib import Path

from cdexp import linuxpersist as L, macsched as M


class FileReader(L.Reader):
    """linuxpersist's reader over the collector's copies."""

    def __init__(self):
        super().__init__(None, None, None)

    def text(self, row):
        return Path(row["local"]).read_bytes().decode("utf-8", "replace")


def row_for(local: Path, path: str) -> dict:
    return {"path": path, "name": local.name, "kind": "file", "size": local.stat().st_size, "btime": None,
            "mtime": None, "local": str(local)}


def jobs_of(text: str) -> list[tuple[str, str]]:
    """The jobs cdexp reads from a user's crontab text: (schedule, command)."""
    reader = FileReader()
    reader.text = lambda _row: text
    L._cron(reader, {"path": "crontab", "btime": None, "mtime": None}, "someone", "user")
    return [(r["schedule"], r["program"]) for r in reader.rows if r and r["kind"] == "cron job"]


def main(out: Path) -> int:
    files, truth = out / "files", out / "truth"
    problems, checked = [], 0
    stat = {line.split(" uid=")[0]: line for line in (out / "stat.txt").read_text().splitlines()}
    # cron: the copied tab file, read by cdexp, against `crontab -u USER -l`
    for user_file in sorted(truth.glob("crontab-*.user")):
        user = user_file.read_text().strip()
        listed = (truth / user_file.name.replace(".user", ".txt")).read_text()
        copy = files / "private/var/at/tabs" / user
        if not copy.exists():
            problems.append("crontab of a user: listed by crontab -l but not copied")
            continue
        ours, apple = jobs_of(copy.read_bytes().decode("utf-8", "replace")), jobs_of(listed)
        checked += 1
        if ours != apple:
            problems.append(f"a crontab: cdexp read {len(ours)} job(s) from the file, crontab -l shows {len(apple)}, "
                            f"or they differ")
        print(f"crontab: {len(ours)} job(s) from the file, {len(apple)} in crontab -l, "
              f"{'the same' if ours == apple else 'DIFFERENT'}")
    # at: each job file, read by cdexp, against atq and at -c
    atq = (truth / "atq.txt").read_text().splitlines()
    for copy in sorted((files / "private/var/at/jobs").glob("*")) if (files / "private/var/at/jobs").exists() else []:
        if copy.name.startswith("."):
            continue
        reader = FileReader()
        path = f"/private/var/at/jobs/{copy.name}"
        M._at_job(reader, row_for(copy, path), {}, "atrun: not checked here")
        found = [r for r in reader.rows if r]
        if not found or not found[0]["label"].startswith("job "):
            problems.append(f"an at job file not read as one: {copy.name}")
            continue
        r = found[0]
        number = r["label"].split()[1]
        queue = r["label"].split("queue ")[1].rstrip(")")
        checked += 1
        line = next((a for a in atq if number in a.split()), None)
        if line is None:
            problems.append(f"at job {number}: cdexp's job number is not in atq")
            continue
        when = r["schedule"].removeprefix("once, at ")
        local = time.localtime(calendar.timegm(time.strptime(when, "%Y-%m-%dT%H:%M:%SZ")))
        # atq gives the time in the Mac's own zone: cdexp's UTC time, shown there, must be in its line
        tokens = [time.strftime("%b", local), str(local.tm_mday), time.strftime("%H:%M", local), str(local.tm_year)]
        words = line.replace(":00 ", " ").split()
        same = all(any(w.startswith(t) for w in words) for t in tokens)
        print(f"at job {number} (queue {queue}): cdexp's time {when} is {' '.join(tokens)} here; "
              f"atq {'agrees' if same else 'DIFFERS'}")
        if not same:
            problems.append(f"at job {number}: cdexp's time {when} is not the one atq gives")
        c = truth / f"at-{number}.txt"
        if not c.exists():
            problems.append(f"at job {number}: no at -c output for cdexp's job number")
        elif c.read_bytes() != copy.read_bytes():
            problems.append(f"at job {number}: at -c differs from the file (the file is not the job as at shows it)")
        uid = stat.get(path, "").split("uid=")[1].split()[0] if " uid=" in stat.get(path, "") else None
        print(f"  file uid {uid}; cdexp's user from '# atrun uid=': {r['user']}")
    print(f"{checked} file(s) checked; {len(problems)} problem(s)")
    for p in problems:
        print("  " + p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
