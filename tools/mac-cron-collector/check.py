"""Compare cdexp's reading of a Mac's cron and at files (cdexp/macsched.py) with what Apple's own tools said, from the
folder the cron collector's `collect` filled. Prints counts and mismatches, never the commands themselves.

    .venv/bin/python tools/mac-cron-collector/check.py OUT
"""

from __future__ import annotations

import calendar
import os
import pwd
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


def row_for(local: Path, path: str, stat_line: str = "") -> dict:
    """An index row for a copy; `attributes` the POSIX mode from stat.txt (octal=), as APFS keeps it."""
    octal = stat_line.split(" octal=")[1].split()[0] if " octal=" in stat_line else None
    return {"path": path, "name": local.name, "kind": "file", "size": local.stat().st_size, "btime": None,
            "mtime": None, "local": str(local), "attributes": int(octal, 8) if octal else None}


class SpoolReader(FileReader):
    """FileReader with live() and children() over the copies, for macsched's tab header and at's counter."""

    def __init__(self, files: Path, stat: dict):
        super().__init__()
        self.files, self.stat = files, stat

    def live(self, path):
        local = self.files / path.lstrip("/")
        return row_for(local, path, self.stat.get(path, "")) if local.is_file() else None

    def children(self, folder):
        local = self.files / folder.lstrip("/")
        return [row_for(c, f"{folder}/{c.name}", self.stat.get(f"{folder}/{c.name}", ""))
                for c in sorted(local.glob("*"))] if local.is_dir() else []


def jobs_of(text: str) -> list[tuple[str, str]]:
    """The jobs cdexp reads from a user's crontab text: (schedule, command)."""
    reader = FileReader()
    reader.text = lambda _row: text
    L._cron(reader, {"path": "crontab", "btime": None, "mtime": None}, "someone", "user")
    return [(r["schedule"], r["program"]) for r in reader.rows if r and r["kind"] == "cron job"]


def main(out: Path) -> int:
    files, truth = out / "files", out / "truth"
    problems, checked = [], 0
    stat = {line.split(" uid=")[0]: line for line in (out / "stat.txt").read_text(encoding="utf-8").splitlines()}
    # cron: the copied tab file, read by cdexp, against `crontab -u USER -l`
    for user_file in sorted(truth.glob("crontab-*.user")):
        user = user_file.read_text(encoding="utf-8").strip()
        listed = (truth / user_file.name.replace(".user", ".txt")).read_text(encoding="utf-8")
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
    atq = (truth / "atq.txt").read_text(encoding="utf-8").splitlines()
    for copy in sorted((files / "private/var/at/jobs").glob("*")) if (files / "private/var/at/jobs").exists() else []:
        if copy.name.startswith("."):
            continue
        reader = FileReader()
        path = f"/private/var/at/jobs/{copy.name}"
        M._at_job(reader, row_for(copy, path, stat.get(path, "")), {}, "atrun: not checked here")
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
        when = r["schedule"].rsplit(" ", 1)[-1]   # "once, at TIME" or "batch: ..., from TIME"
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
        login = "queued by the login" in r["note"]
        started = "execute bit is off" in r["note"]
        batch = r["schedule"].startswith("batch:")
        # macOS's atq gives no queue: the file name's letter is checked against at's rule instead
        print(f"  '# mail' login read: {login}; started (execute bit off): {started}; batch: {batch}")
        if not login:
            problems.append(f"at job {number}: no '# mail' login read")
        if started:
            problems.append(f"at job {number}: read as started, but atq lists it as queued")
        if batch != (queue.isupper() or queue == "b"):
            problems.append(f"at job {number}: queue {queue} read as {'batch' if batch else 'timed'}")
    # what crontab writes at a tab's top, and at's counter (macsched, from Apple's source: research log 103)
    reader = SpoolReader(files, stat)
    users = {0: "root", os.getuid(): pwd.getpwuid(os.getuid()).pw_name}
    for row in reader.children(M.TABS):
        M._tab_header(reader, row, users)
    for r in [r for r in reader.rows if r and r["kind"] == "crontab"]:
        when = r["note"].split("installed on ")[1].split(" by the")[0] if "installed on " in (r["note"] or "") else None
        shown = f"installed from {r['label']!r} on {when}" if when else "no header read"
        mtime = stat.get(r["path"], "").split("mtime=")[1].split()[0] if "mtime=" in stat.get(r["path"], "") else None
        near = None
        if when and mtime:
            local_mtime = time.mktime(time.strptime(when, "%a %b %d %H:%M:%S %Y"))
            near = abs(local_mtime - int(mtime)) <= 120
        print(f"crontab header: {shown}; within 2 min of the file's mtime by this Mac's clock: {near}")
        if when is None:
            problems.append("a crontab: no header read")
        elif near is False:
            problems.append("a crontab: its header's time is not the file's mtime by this Mac's clock")
        seeded = "cdexp-seed" in (files / r["path"].lstrip("/")).read_text(encoding="utf-8", errors="replace")
        if seeded and r["label"] != "-":
            problems.append("the seed crontab was piped in, but the header does not name '-'")
        if "no local account" in (r["note"] or ""):
            problems.append("a crontab read as named for no account")
    M._at_spool(reader, users)
    counter = [r for r in reader.rows if r and r["kind"] == "at counter"]
    numbers = [int(a.split()[0]) for a in atq if a.split() and a.split()[0].isdigit()]
    if counter:
        last = counter[0]["label"]
        print(f"at counter: {last}; highest job number atq lists: {max(numbers) if numbers else None}")
        if last is None or (numbers and int(last.split()[-1]) < max(numbers)):
            problems.append("at's counter is not read, or is below a job number atq lists")
    else:
        print("at counter: no .SEQ copied")
    print(f"at output files: {sum(1 for r in reader.rows if r and r['kind'] == 'at output')}; unfinished tabs: "
          f"{sum(1 for r in reader.rows if r and r['kind'] == 'crontab' and r['path'].startswith(M.TAB_TMP))}")
    # Background Task Management's view: only its lines about cron and atrun are shown, never a login item's
    btm = truth / "dumpbtm.txt"
    if btm.exists():
        lines = btm.read_text(encoding="utf-8", errors="replace").splitlines()
        hits = [ln.strip() for ln in lines if any(w in ln.lower() for w in ("cron", "atrun"))]
        print(f"sfltool dumpbtm: {len(lines)} lines; {len(hits)} mention cron or atrun:")
        for ln in hits[:40]:
            print("  " + ("(a path under /Users, not shown)" if "/Users/" in ln else ln[:200]))
    stores = sorted((files / "private/var/db/com.apple.backgroundtaskmanagement").glob("*.btm"))
    print(f"BTM stores copied: {len(stores)}" + ("" if stores else " (no Full Disk Access?)"))
    from cdexp import persistence as P
    for store in stores:
        if P.store_uuid(store.name) is None:
            continue
        status = P.btm_enablement(store.read_bytes())
        uid = P.store_uid(store.name)
        print(f"  {'uid ' + str(uid) if uid is not None else 'an account'}'s store: enablementStatus {status}")
    print(f"{checked} file(s) checked; {len(problems)} problem(s)")
    for p in problems:
        print("  " + p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
