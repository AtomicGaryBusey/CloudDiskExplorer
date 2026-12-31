"""Linux software analyses, moved from ops.py with no change of behaviour (the owner's lifecycle choice of
2026-12-19: ops.py split into a module per analysis, a group at a time): `webapps` (the web applications a server
serves, their URLs and requests) and `packages` (dpkg's and apt's logs and status). ops re-exports both names.
`containers` (Docker's, Podman's and containerd's containers, images and volumes) is newer."""

from __future__ import annotations

from .. import ops as _ops

from .. import cli
from .. import norows
from ..norows import Looked
from ..unread import unread_because
from ..ops import Result, _simple_result


WEBAPP_COLUMNS = ["application", "version", "folder", "root", "named_by", "marker", "marker_modified", "note", "url",
                  "requests", "first_request", "last_request", "clients"]


def run_webapps(session, opts, log) -> Result:
    """The web applications a Linux server serves (webapps.py): each document root and alias its Apache or nginx
    configuration names, and the usual roots; under them each known application with its version from its own file,
    and every folder that holds none (the MCP server's eval round r1204)."""
    from .. import webapps

    log("reading the web server's configuration and its roots")
    rows, notes = webapps.find(session.volume, session.disk, session.index)
    servers = [r for r in rows if r["named_by"] == webapps.SERVER_SOURCE]
    removed = [r for r in rows if r["application"] and (r["note"] or "").endswith(webapps.REMOVED_NOTE)]
    found = [r for r in rows if r["application"] and r["named_by"] != webapps.SERVER_SOURCE and r not in removed]
    result = _simple_result("webapps", WEBAPP_COLUMNS, lambda result: iter(rows))
    result.summary.update(applications=len(found), folders_without=len(rows) - len(found) - len(servers) - len(removed),
                          roots=len({r["root"] for r in rows if r["root"]}), server_packages=len(servers),
                          removed_packages=len(removed))
    result.notes.extend(notes)
    result.notes.append(f"{len(found)} known application(s) by their own files, "
                        f"{result.summary['folders_without']} folder(s) "
                        f"under a root holding none (read them: an application the table does not know, or files "
                        f"put there by hand); packaged ones are in `packages` too"
                        + (f"; {len(servers)} row(s) are the web server's and PHP's packages installed now, with "
                           f"their versions (dpkg's status)" if servers else "")
                        + (f"; {len(removed)} packaged application(s) removed, not served now" if removed else ""))
    return norows.explained(session, result, lambda: [
        Looked("web roots and web applications", trouble=notes.troubles(),
               hint="the roots Apache's and nginx's configuration names, and the usual ones")])


PACKAGE_COLUMNS = ["source", "time", "time_local", "action", "package", "arch", "version", "old_version", "status",
                   "installed_now", "commandline", "requested_by", "by_hand", "note"]
PACKAGE_FOLDERS = ("/var/lib/dpkg", "/var/lib/rpm", "/var/log")
PACKAGE_LOGS = __import__("re").compile(r"(?i)^/var/log/(?:dpkg\.log|apt/history\.log)(?:\.\d+)?(?:\.gz)?$")


def run_packages(session, opts, log) -> Result:
    """Linux packages (packages.py): dpkg's status, dpkg.log and apt's history (rotated copies too), and rpmdb.sqlite;
    local times converted with the volume's zone."""
    import zoneinfo

    from .. import packages, timezone

    index = session.index
    zone_name, zone_unknown = None, "not found"
    try:
        finding = timezone.unix(session.volume, session.disk, index)
        zone_name = finding.get("name") if finding else None
        zone = zoneinfo.ZoneInfo(zone_name) if zone_name else None
    except Exception as exc:
        zone, zone_unknown = None, unread_because(exc, zone_unknown)
    sources = []
    for path in ("/var/lib/dpkg/status", "/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages"):
        # a live one first; a deleted one only where there is none, and read as what it is: index.lookup gave a
        # deleted dpkg status where no live one was, and its packages were listed "installed now" (the engineering
        # review's D-433)
        found = [r for r in index.lookup_all(path) if r["kind"] == "file"]
        row = next((r for r in found if not r["deleted"]), found[0] if found else None)
        if row is not None:
            sources.append((path, row))
    for row in index.db.execute("SELECT * FROM entries WHERE kind = 'file' AND deleted = 0 AND "
                                "(parent_path = '/var/log' OR parent_path = '/var/log/apt') ORDER BY path"):
        if PACKAGE_LOGS.match(row["path"]):
            sources.append((row["path"], row))
    log(f"reading {len(sources)} package record file(s)")
    problems: list = []

    # apt's history keeps each run's command line. The installer runs apt with -o APT::Status-Fd=N (its progress
    # pipe); one a person or a script ran has none: the installs run outside the installer, after the system was installed, are what an
    # examiner looks for (the cdexp MCP server's round 29: the webserver's last, `apt-get install eggdrop`, a month
    # after the installer, was missed among 2,066 rows two rounds running)
    typed: dict = {}            # command line -> [first time, requested_by, packages]
    installer_end = [None]

    def by_hand(commandline: str | None) -> bool:
        return bool(commandline) and "APT::Status-Fd" not in commandline and \
            not commandline.startswith(("/usr/bin/unattended-upgrade", "/usr/sbin/unattended-upgrade"))

    def rows(result):
        listed, times_seen, capped = 0, set(), False
        in_status: dict = {}            # package -> {architecture: dpkg's Status}, when dpkg's status was read
        live_dpkg = any(p == "/var/lib/dpkg/status" and not r["deleted"] for p, r in sources)
        last_seen: dict = {}            # package -> {architecture: (UTC ns, order, action, log, version)}, latest

        def instances():
            """(package, architecture, its latest record) of each the logs name: one for a package of architecture
            "all", which apt names by the system's own; records naming none belong to each architecture named."""
            for package in sorted(last_seen):
                arches = last_seen[package]
                named = sorted(a for a in arches if a not in ("all", None))
                if "all" in arches or "all" in in_status.get(package, {}):
                    yield package, "all", max(arches.values(), key=lambda r: r[:2])
                    continue
                for arch in named or [None]:
                    yield package, arch, max((arches[a] for a in {arch, None} if a in arches), key=lambda r: r[:2])

        for path, row in sources:
            name, told = path.rsplit("/", 1)[1], []
            try:
                if path.endswith("/Packages"):
                    problems.append(f"{path}: rpm's Berkeley DB package database is not read (rpmdb.sqlite is)")
                    continue
                data = _ops._read_capped(session, row, packages.MAX_LOG)
                if name == "status":
                    was = bool(row["deleted"])          # a deleted status: what it said, never what is installed now
                    updates = [] if was else packages.dpkg_updates(session.volume, session.disk, index, problems)
                    if updates:
                        problems.append(f"{packages.UPDATES}: {len(updates)} change(s) an interrupted dpkg left, read "
                                        f"over status as dpkg reads them; their rows name the file")
                    found = ({"action": ("installed when this deleted status was written" if was else "installed now")
                              if packages.is_installed(status) else f"listed ({status})",
                              "package": pkg, "arch": arch, "version": version, "status": status,
                              **({"note": "from a deleted dpkg status (no live one is on the volume)"} if was else {}),
                              **({"source": update, "note": "from dpkg's journal: dpkg was interrupted before it put "
                                                            f"this in status, which says {before}"} if update else {})}
                             for pkg, arch, version, status, update, before in
                             packages.dpkg_database(data.decode("utf-8", "replace"), updates))
                elif name == "rpmdb.sqlite":
                    found = packages.rpm_sqlite(data, problems)
                elif name.startswith("dpkg.log"):
                    found = packages.dpkg_log(packages.decompress(data, name).decode("utf-8", "replace"), zone,
                                              times_seen, told)
                else:
                    found = packages.apt_history(packages.decompress(data, name).decode("utf-8", "replace"), zone,
                                                 times_seen, told)
                for item in found:
                    commandline, when = item.get("commandline"), item.get("time")
                    if name == "status" and item.get("package"):
                        in_status.setdefault(item["package"], {})[item.get("arch")] = item.get("status") or ""
                    elif item.get("package") and when is not None and name != "rpmdb.sqlite":
                        arches = last_seen.setdefault(item["package"], {})
                        held = arches.get(item.get("arch"))
                        if held is None or when >= held[0]:
                            arches[item.get("arch")] = (when, listed, item.get("action"), path, item.get("version"))
                    if commandline and not by_hand(commandline) and when is not None and \
                            (installer_end[0] is None or when > installer_end[0]):
                        installer_end[0] = when
                    if by_hand(commandline) and item.get("action") in ("install", "reinstall"):
                        seen = typed.setdefault(commandline, [when, item.get("requested_by"), []])
                        if when is not None and (seen[0] is None or when < seen[0]):
                            seen[0] = when
                        if item.get("package") and len(seen[2]) < 50:
                            seen[2].append(item["package"])
                        item = dict(item, note="; ".join(filter(None, [
                            item.get("note"), "by a command run outside the installer (apt's command line: typed "
                            "by hand, or run by a script)"])))
                    # as a field too, where apt recorded the command line (the MCP server matched the note's words;
                    # its list of 2026-12-19): true for a command run outside the installer, false for the installer's
                    # own, empty where no command line was recorded (dpkg.log keeps none)
                    item = dict(item, by_hand=by_hand(commandline) if commandline else None)
                    listed += 1
                    if listed > packages.MAX_ROWS:
                        # stopped here, and the summary and notes below still filled in (a return skipped them:
                        # the engineering review's D-433)
                        problems.append(f"more than {packages.MAX_ROWS} rows: the rest are not listed")
                        capped = True
                        break
                    # whether the package is installed now, on every row (the MCP server's round r1218: the logs'
                    # rows had to be matched to the status by hand): by the live dpkg status, read first; an rpm
                    # database lists only installed ones; null where neither was read
                    pkg = item.get("package")
                    now = (True if name == "rpmdb.sqlite" or path.endswith("/rpm/Packages") else
                           packages.is_installed(packages.state_of(in_status.get(pkg, {}), item.get("arch")))
                           if live_dpkg and pkg else None)
                    yield {"source": item.get("source") or path, "time": packages.utc_text(item.get("time")),
                           "time_local": item.get("time_local"), "action": item.get("action"),
                           "package": pkg, "arch": item.get("arch"), "version": item.get("version"),
                           "old_version": item.get("old_version"), "status": item.get("status"),
                           "installed_now": now,
                           "commandline": item.get("commandline"), "requested_by": item.get("requested_by"),
                           "by_hand": item.get("by_hand"), "note": item.get("note")}
            except Exception as exc:
                problems.append(f"{cli._printable(path)}: {cli._printable(unread_because(exc))}")
                if name == "status":        # then nothing says what is installed now: not "false"
                    live_dpkg = False
            problems.extend(f"{cli._printable(path)}: {t}" for t in told)
            if capped:
                break
        # Each package the logs show that dpkg's status does not list as installed: its state now and the logs'
        # last record of it, so installed-then-removed is one row (the MCP server's round r1212: phpMyAdmin in apt's
        # history, absent from the status, read as a lookup that failed)
        gone = 0
        if not capped and live_dpkg and in_status:
            for package, arch, record in instances():
                status = packages.state_of(in_status.get(package, {}), arch)
                if packages.is_installed(status):
                    continue
                when, _order, action, where, version = record
                state = ("not in dpkg's status (purged, or its record lost)" if status is None else
                         "removed, its configuration files kept" if status.endswith(" config-files") else
                         "purged" if status.endswith(" not-installed") else status)
                gone += 1
                listed += 1
                if listed > packages.MAX_ROWS:
                    problems.append(f"more than {packages.MAX_ROWS} rows: the rest are not listed")
                    break
                yield {"source": "(dpkg's status and the logs)", "time": packages.utc_text(when), "time_local": None,
                       "action": f"state now: {state}", "package": package, "arch": arch, "version": version,
                       "old_version": None, "status": status, "installed_now": False, "commandline": None,
                       "requested_by": None, "by_hand": None, "note": f"the logs' last record of it: {action} ({where})"}
        result.summary.update(files=len(sources), rows=listed, problems=len(problems), installs_by_hand=len(typed),
                              not_installed_now=gone)
        if gone:
            result.notes.append(f"{gone} package(s) the logs show are not installed now (action \"state now: ...\", "
                                f"source \"(dpkg's status and the logs)\"): removed, purged, left part-installed, or gone from "
                                f"dpkg's status; time is the logs' last record of each")
        if typed:
            ordered = sorted(typed.items(), key=lambda kv: (kv[1][0] is None, kv[1][0] or 0))
            end = installer_end[0]

            def after(when):
                if end is None or when is None or when <= end:
                    return ""
                days = (when - end) / 86_400e9
                return f", {days:.0f} days after the installer" if days >= 1 else f", {days * 24:.1f} h after the installer"
            said = "; ".join(f"{packages.utc_text(when) or '?'} `{cli._printable(command)}`"
                             + (f" (by {cli._printable(who)})" if who else "") + after(when)
                             + f": {', '.join(sorted(set(pkgs))[:8])}" + (" ..." if len(set(pkgs)) > 8 else "")
                             for command, (when, who, pkgs) in ordered[-30:])
            result.notes.append(
                f"{len(typed)} install command(s) run outside the installer, by hand or by a script (apt's history: "
                f"without the installer's progress pipe, "
                f"APT::Status-Fd)" + (f"; the installer's last ran {packages.utc_text(end)}" if end else "")
                + (f"; the last 30 of them" if len(typed) > 30 else "") + ", oldest first: " + said)
        result.notes.append(f"{len(sources)} file(s), {listed} row(s); dpkg.log and apt's history record local "
                            f"time: converted with the volume's zone ({zone_name or zone_unknown + ': times are left out'}); "
                            f"time_local is as the log has it")
        result.notes.extend(sorted(times_seen))
        result.notes.extend(problems)

    return norows.explained(session, _simple_result("packages", PACKAGE_COLUMNS, rows), lambda: [
        Looked("package record file(s)", len(sources), problems, places=PACKAGE_FOLDERS,
               hint="dpkg's status and logs, apt's history, and rpm's database")])


CONTAINER_LOOKED = ("Docker's, Podman's and containerd's usual folders, and those that their configuration on this volume names (one on another "
                    "volume is given with --root)")


def run_containers(session, opts, log) -> Result:
    """The containers, pods, images and volumes of Docker, Podman and containerd, and what of them nothing names any
    more (containers.py). opts.root: [ENGINE:PATH] of stores that nothing on the volume names."""
    from .. import containers

    given = []
    for text in getattr(opts, "root", None) or []:
        engine, colon, path = text.partition(":")
        if not colon or engine not in containers.ENGINES or not path.startswith("/"):
            raise SystemExit(f"--root is ENGINE:PATH, with ENGINE one of {', '.join(containers.ENGINES)} and PATH from the volume's root, "
                             f"for example docker:/docker (given: {cli._printable(text)[:200]})")
        given.append((engine, path))
    log("reading the containers' settings, lists and databases")
    rows, notes = containers.find(session.volume, session.disk, session.index, given)
    result = _simple_result("containers", containers.COLUMNS, lambda result: iter(rows))
    count = {record: sum(r["record"] == record for r in rows) for record in containers.RECORDS}
    result.summary.update({f"{record}s": n for record, n in count.items()},
                          running=sum(r["state"] == "running" for r in rows))
    result.notes.extend(notes)
    if rows:
        result.notes.append("each row says what the engine's own files say, which whoever controls the machine can write; a variable's value and "
                            "a command's other words are not shown here, but `cat` of the file in `source` shows them")
    result.notes.append("not read: Kubernetes' own records (etcd, the kubelet's folder), LXC, and images in an archive")
    return norows.explained(session, result, lambda: [
        Looked("containers", trouble=notes.troubles(), hint=CONTAINER_LOOKED)])
