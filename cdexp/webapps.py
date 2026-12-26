"""The web applications a Linux server serves, and their versions, each read from the application's own file (the MCP
server's eval round r1204: a run on the VulnOSv2 web server found the Drupal and OpenDocMan versions by grepping
`bootstrap.inc` and `version.php` by hand).

Where it looks: every document root and alias the web server's configuration names (Apache's sites-enabled,
conf-enabled, httpd.conf and conf.d; nginx's sites-enabled and conf.d: `DocumentRoot`, `Alias`, `root`, `alias`),
and the usual roots (/var/www, /var/www/html, /srv/www, /srv/http, /usr/share/nginx/html) whether named or not.
Under each, an application is found by its marker file (a file only that application keeps, at a fixed place in its
folder), at most MAX_DEPTH folders down, and its version read from that file by the line its project writes it on.
Every folder directly under a root that holds no known application is listed too, as such: an application this table
does not know, or something put there by hand, is a row to read, not left out.

The table is each project's own source: Drupal's `define('VERSION', ...)` (7) and `const VERSION` (8 and later),
WordPress's `$wp_version`, Joomla's version classes, phpMyAdmin's, phpPgAdmin's `$appVersion`, OpenDocMan's
`current_version`, MediaWiki's `$wgVersion` and `MW_VERSION`, Moodle's `$release`, Nextcloud's and ownCloud's
`$OC_VersionString`, Roundcube's `RCMAIL_VERSION`; and Webmin, a server of its own, by its `version` file.

Each row's URL, where the configuration gives one (a DocumentRoot or root serves its folder at "/", an Apache Alias at
its first word; an nginx alias's location and a usual root no configuration names are not guessed), and the requests
the web server's access logs hold for it (Apache's and nginx's combined or common format, rotated and gzipped ones
too): how many, the first and last, and from how many addresses. A request counts for the row whose URL is the
longest that begins its path (the MCP server's round r1215: the applications found were not linked to the requests)."""

from __future__ import annotations

import posixpath
import re

from . import bounded
from . import files
from . import packages
from .unread import Notes

MAX_FILE = 1 << 20            # bytes of a configuration or marker file read
MAX_DEPTH = 3                 # folders below a root an application's own folder may be
MAX_ROOTS = 64
MAX_ROWS = 2000
MAX_LINKS = 8                 # links followed to a configuration file

APACHE_CONFIG = ("/etc/apache2/sites-enabled", "/etc/apache2/conf-enabled", "/etc/apache2/conf.d",
                 "/etc/apache2/apache2.conf",
                 "/etc/httpd/conf/httpd.conf", "/etc/httpd/conf.d", "/etc/apache2/httpd.conf")
NGINX_CONFIG = ("/etc/nginx/sites-enabled", "/etc/nginx/conf.d", "/etc/nginx/nginx.conf")
USUAL_ROOTS = ("/var/www", "/var/www/html", "/srv/www", "/srv/http", "/usr/share/nginx/html")

# (application, marker path within its folder, the version: a pattern whose groups make it, joined with ".")
MARKERS = [
    ("Drupal", "includes/bootstrap.inc", [r"define\(\s*'VERSION'\s*,\s*'([^']{1,40})'"]),
    ("Drupal", "core/lib/Drupal.php", [r"const\s+VERSION\s*=\s*'([^']{1,40})'"]),
    ("WordPress", "wp-includes/version.php", [r"\$wp_version\s*=\s*'([^']{1,40})'"]),
    ("Joomla", "libraries/src/Version.php", [r"MAJOR_VERSION\s*=\s*(\d{1,4})", r"MINOR_VERSION\s*=\s*(\d{1,4})",
                                             r"PATCH_VERSION\s*=\s*(\d{1,4})"]),
    ("Joomla", "libraries/cms/version/version.php", [r"RELEASE\s*=\s*'([^']{1,20})'", r"DEV_LEVEL\s*=\s*'([^']{1,20})'"]),
    ("Joomla", "libraries/joomla/version.php", [r"\$RELEASE\s*=\s*'([^']{1,20})'", r"\$DEV_LEVEL\s*=\s*'([^']{1,20})'"]),
    ("phpMyAdmin", "libraries/classes/Version.php", [r"VERSION\s*=\s*'([^']{1,40})'"]),
    ("phpMyAdmin", "libraries/Config.class.php", [r"'PMA_VERSION'\s*,\s*'([^']{1,40})'"]),
    ("phpMyAdmin", "libraries/Config.php", [r"'PMA_VERSION'\s*,\s*'([^']{1,40})'"]),
    ("phpPgAdmin", "libraries/lib.inc.php", [r"\$appVersion\s*=\s*'([^']{1,40})'"]),
    ("OpenDocMan", "version.php", [r"\['current_version'\]\s*=\s*'([^']{1,40})'"]),
    ("Moodle", "version.php", [r"\$release\s*=\s*'([^']{1,60})'"]),
    ("Nextcloud or ownCloud", "version.php", [r"\$OC_VersionString\s*=\s*'([^']{1,40})'"]),
    ("MediaWiki", "includes/Defines.php", [r"define\(\s*'MW_VERSION'\s*,\s*'([^']{1,40})'"]),
    ("MediaWiki", "includes/DefaultSettings.php", [r"\$wgVersion\s*=\s*'([^']{1,40})'"]),
    ("Roundcube", "program/include/iniset.php", [r"define\(\s*'RCMAIL_VERSION'\s*,\s*'([^']{1,40})'"]),
]
# Applications a distribution packages: (application, package, its folder, its configuration folder). A package's
# folder is read whether the web server's configuration names it or not; a folder gone with its configuration left
# is a removed package, said (the MCP server's round r1212: phpMyAdmin and phpPgAdmin, packaged, were not listed)
PACKAGED = [("phpMyAdmin", "phpmyadmin", "/usr/share/phpmyadmin", "/etc/phpmyadmin"),
            ("phpPgAdmin", "phppgadmin", "/usr/share/phppgadmin", "/etc/phppgadmin"),
            ("WordPress", "wordpress", "/usr/share/wordpress", "/etc/wordpress"),
            ("Roundcube", "roundcube-core", "/usr/share/roundcube", "/etc/roundcube"),
            ("MediaWiki", "mediawiki", "/usr/share/mediawiki", "/etc/mediawiki"),
            ("Drupal", "drupal7", "/usr/share/drupal7", "/etc/drupal")]
# The web server's and PHP's packages, as dpkg's status lists them installed (the MCP server's round r1212: "not the
# Apache or PHP versions")
SERVER_PACKAGES = re.compile(r"^(?:apache2|apache2-bin|nginx|nginx-(?:core|full|light|extras)|lighttpd|"
                             r"php\d{0,2}(?:\.\d{1,2})?(?:-(?:cli|fpm|common|cgi))?|libapache2-mod-php\d{0,2}(?:\.\d{1,2})?)$")
SERVER_SOURCE = "dpkg's status: installed now"
REMOVED_NOTE = ": the package removed, not served now (packages lists when)"
MAX_STATUS = 64 << 20
ACCESS_LOG_FOLDERS = ("/var/log/apache2", "/var/log/httpd", "/var/log/nginx")
MAX_ACCESS_LOGS = 64            # access log files read
MAX_ACCESS_BYTES = 512 << 20    # bytes of access logs read in all, uncompressed
MAX_CLIENTS = 100_000           # distinct addresses counted per row
WEBMIN = ("/usr/share/webmin/version", "/usr/libexec/webmin/version", "/etc/webmin/version")

APACHE_LINE = re.compile(r"^\s*(DocumentRoot|Alias|AliasMatch|ScriptAlias)\s+(.+?)\s*$", re.IGNORECASE)
NGINX_LINE = re.compile(r"^\s*(root|alias)\s+([^;]+);", re.IGNORECASE)


def _words(text: str) -> list[str]:
    """A directive's arguments, quotes taken off."""
    return [w.strip("\"'") for w in re.findall(r'"[^"]*"|\'[^\']*\'|\S+', text)]


class Reader:
    def __init__(self, volume, disk, index, notes: list):
        self.volume, self.disk, self.index, self.notes = volume, disk, index, notes

    def live(self, path: str):
        found = [row for row in self.index.lookup_all(path) if not row["deleted"]]
        return found[0] if found else None

    def resolve(self, path: str):
        """The live entry at `path`, following links (relative to the link's folder) up to MAX_LINKS."""
        for _ in range(MAX_LINKS):
            row = self.live(path)
            if row is None or row["kind"] != "symlink" or not row["link"]:
                return row
            path = posixpath.normpath(row["link"] if row["link"].startswith("/")
                                      else posixpath.join(posixpath.dirname(path), row["link"]))
        return None

    def text(self, row) -> str | None:
        if row is None or row["kind"] != "file":
            return None
        if (row["size"] or 0) > MAX_FILE:
            self.notes.append(f"{row['path']}: {row['size']} bytes, larger than {MAX_FILE}: not read")
            return None
        try:
            return b"".join(files.stream(self.volume, self.disk, row))[:MAX_FILE].decode("utf-8", "replace")
        except Exception as exc:
            self.notes.append(f"{row['path']}: not read: {str(exc)[:200]}")
            return None

    def config_files(self, where: str) -> list[tuple[str, object]]:
        """(path as named, the file it resolves to) for a configuration file or every file in a folder."""
        row = self.resolve(where)
        if row is None:
            return []
        if row["kind"] == "file":
            return [(where, row)]
        if row["kind"] != "dir":
            return []
        out = []
        for child in self.index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND parent_path = ? ORDER BY name "
                                           "LIMIT 1000", (row["path"],)):
            target = self.resolve(child["path"]) if child["kind"] == "symlink" else child
            if target is not None and target["kind"] == "file":
                out.append((child["path"], target))
        return out


def sites(reader: Reader) -> list[dict]:
    """Every root the web server's configuration names: {"root", "server", "config" (file:line), "directive"}."""
    found = []
    for server, places, pattern in (("Apache", APACHE_CONFIG, APACHE_LINE), ("nginx", NGINX_CONFIG, NGINX_LINE)):
        for place in places:
            for named, row in reader.config_files(place):
                for number, raw in enumerate((reader.text(row) or "").splitlines(), 1):
                    if raw.lstrip().startswith("#"):
                        continue
                    match = pattern.match(raw)
                    if not match:
                        continue
                    words = _words(match.group(2))
                    if not words:
                        continue
                    directive = match.group(1)
                    # DocumentRoot/root give the folder; Alias and alias its last word (Alias URL PATH)
                    target = words[-1] if directive.lower() in ("alias", "aliasmatch", "scriptalias") \
                        and server == "Apache" else words[0]
                    if target.startswith("/"):
                        kind = directive.lower()
                        # the URL it serves the folder at: a root's is "/" (the path below it is the URL's); an
                        # Apache Alias's its first word; an nginx alias's is its location's, not read here
                        url = "/" if kind in ("documentroot", "root") else \
                            words[0] if server == "Apache" and kind in ("alias", "scriptalias") and len(words) > 1 \
                            and words[0].startswith("/") else None
                        found.append({"root": posixpath.normpath(target), "server": server, "directive": directive,
                                      "config": f"{named}:{number}", "url": url})
    return found


def _version(text: str, patterns: list[str]) -> str | None:
    parts = []
    for pattern in patterns:
        match = re.search(pattern, text)
        if not match:
            return None if not parts else ".".join(parts)
        parts.append(match.group(1))
    return ".".join(parts)


def find(volume, disk, index) -> tuple[list[dict], list[str]]:
    notes = Notes()
    reader = Reader(volume, disk, index, notes)
    named = sites(reader)
    roots: dict[str, list[str]] = {}
    urls: dict[str, str] = {}    # root -> the URL the configuration serves it at (the first named)
    aliases: set = set()         # an alias names one application's folder: its own subfolders are not listed apart
    for site in named:
        roots.setdefault(site["root"], []).append(f"{site['server']} {site['directive']} ({site['config']})")
        if site["url"]:
            urls.setdefault(site["root"], site["url"])
        if site["directive"].lower() in ("alias", "aliasmatch", "scriptalias"):
            aliases.add(site["root"])
    for root in USUAL_ROOTS:
        row = reader.resolve(root)
        if row is not None and row["kind"] == "dir":
            roots.setdefault(root, []).append("a usual web root, whether configured or not")
            aliases.discard(root)
    packages_status = _dpkg(reader)
    for app, package, folder, _ in PACKAGED:
        row = reader.resolve(folder)
        if row is not None and row["kind"] == "dir" and folder not in roots:
            roots[folder] = [f"the {package} package's folder, whether configured or not"]
            aliases.add(folder)
    for root in list(roots):     # a folder a root holds through a link: read where it leads, as the server does
        top = reader.resolve(root)
        if top is None or top["kind"] != "dir":
            continue
        for child in index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND kind = 'symlink' AND "
                                      "parent_path = ? ORDER BY name LIMIT 200", (top["path"],)):
            target = reader.resolve(child["path"])
            if target is not None and target["kind"] == "dir" and target["path"] not in roots:
                roots[target["path"]] = [f"linked from {child['path']}"]
                aliases.add(target["path"])
                if root in urls:     # served below the root's URL by the link's own name
                    urls.setdefault(target["path"], urls[root].rstrip("/") + "/" + child["name"])
    if len(roots) > MAX_ROOTS:
        notes.append(f"more than {MAX_ROOTS} web roots: the first {MAX_ROOTS} are read")
    rows: list[dict] = []
    seen_apps: set = set()
    names = sorted({posixpath.basename(m) for _, m, _ in MARKERS})
    for root, why in list(roots.items())[:MAX_ROOTS]:
        top = reader.resolve(root)
        if top is None or top["kind"] != "dir":
            rows.append({"application": None, "version": None, "folder": root, "root": root, "named_by": "; ".join(why),
                         "marker": None, "marker_modified": None,
                         "note": "named in the configuration but not on this volume (or not a folder)"})
            continue
        base = top["path"]
        if root in urls:
            urls.setdefault(base, urls[root])
        # "/" for a root of /: base + "/" was "//", which no path begins with, so a DocumentRoot of / found nothing
        # (the engineering review's D-441)
        prefix = base.rstrip("/") + "/"
        holding: set = set()
        candidates = index.db.execute(
            "SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND substr(path, 1, ?) = ? AND name IN "
            f"({','.join('?' * len(names))}) ORDER BY path LIMIT 20000", (len(prefix), prefix, *names))
        for row in candidates:
            for app, marker, patterns in MARKERS:
                if not row["path"].endswith("/" + marker) and row["path"] != prefix + marker:
                    continue
                folder = row["path"][:-len(marker) - 1] or "/"
                depth = 0 if folder == base else folder[len(prefix):].count("/") + 1
                if depth > MAX_DEPTH or (folder, app) in seen_apps:
                    continue
                text = reader.text(row)
                version = _version(text or "", patterns)
                if version is None:
                    continue        # the same file name, another application's (OpenDocMan, Moodle: version.php)
                seen_apps.add((folder, app))
                holding.add(folder)
                rows.append({"application": app, "version": version, "folder": folder, "root": base,
                             "named_by": "; ".join(why), "marker": row["path"],
                             "marker_modified": files_time(row["mtime"]), "note": None})
        if root in aliases:
            if not holding:
                rows.append({"application": None, "version": None, "folder": base, "root": base,
                             "named_by": "; ".join(why), "marker": None, "marker_modified": None,
                             "note": "no known application's marker file: an application this table does not know, "
                                     "or files served as they are: read it"})
            continue
        for child in index.db.execute("SELECT * FROM entries WHERE deleted = 0 AND kind = 'dir' AND parent_path = ? "
                                      "ORDER BY name LIMIT 500", (base,)):
            if child["path"] in roots:
                continue            # a root of its own, read as such
            if not any(h == child["path"] or h.startswith(child["path"] + "/") for h in holding):
                rows.append({"application": None, "version": None, "folder": child["path"], "root": base,
                             "named_by": "; ".join(why), "marker": None, "marker_modified": None,
                             "note": "no known application's marker file: an application this table does not know, "
                                     "or something put here by hand: read it"})
        if len(rows) >= MAX_ROWS:
            notes.append(f"more than {MAX_ROWS} rows: the rest are not listed")
            break
    for path in WEBMIN:
        row = reader.live(path)
        text = (reader.text(row) or "").strip() if row is not None else ""
        if text and re.fullmatch(r"[0-9][0-9.]{0,20}", text):
            rows.append({"application": "Webmin", "version": text, "folder": posixpath.dirname(path), "root": None,
                         "named_by": "its own server (port 10000 by default)", "marker": path,
                         "marker_modified": files_time(row["mtime"]), "note": None})
            break
    for app, package, folder, config in PACKAGED:
        if reader.resolve(folder) is not None:
            continue
        status, version = packages_status.get(package, (None, None))
        left = reader.resolve(config)
        if status is None and left is None:
            continue
        rows.append({"application": app, "version": version, "folder": folder, "root": None,
                     "named_by": f"the {package} package" + (f" (dpkg: {status})" if status else ""),
                     "marker": None, "marker_modified": None,
                     "note": "its folder is not on this volume" + (f"; its configuration is left in {config}"
                                                                    if left is not None else "")
                             + REMOVED_NOTE})
    for package in sorted(packages_status):
        status, version = packages_status[package]
        if SERVER_PACKAGES.match(package) and packages.is_installed(status):
            rows.append({"application": package, "version": version, "folder": None, "root": None,
                         "named_by": SERVER_SOURCE, "marker": "/var/lib/dpkg/status", "marker_modified": None,
                         "note": "the web server's or PHP's package"})
    rows = rows[:MAX_ROWS]
    for row in rows:
        row["url"] = _url(row, urls)
    _requests(reader, rows)
    return rows, notes


def _url(row: dict, urls: dict) -> str | None:
    """The URL a row's folder is served at, from its root's; None where the configuration gives none."""
    root, folder = row.get("root"), row.get("folder")
    if not root or not folder or root not in urls:
        return None
    base = urls[root]
    if folder == root:
        return base
    return base.rstrip("/") + "/" + posixpath.relpath(folder, root)


def _requests(reader: Reader, rows: list[dict]) -> None:
    """Each row with a URL: the requests the access logs hold for it (see the module's note). Rows with no URL, or with
    no access log on the volume, get None; a URL no request reached gets 0."""
    import datetime

    from . import bounded, textlogs

    for row in rows:
        row.update(requests=None, first_request=None, last_request=None, clients=None)
    served = sorted({row["url"] for row in rows if row["url"]}, key=len, reverse=True)
    if not served:
        return
    db = reader.index.db
    logs = db.execute(
        f"SELECT * FROM entries WHERE deleted = 0 AND kind = 'file' AND parent_path IN "
        f"({','.join('?' * len(ACCESS_LOG_FOLDERS))}) AND name LIKE '%access%' ORDER BY path LIMIT ?",
        (*ACCESS_LOG_FOLDERS, MAX_ACCESS_LOGS + 1)).fetchall()
    if not logs:
        reader.notes.remark("no access log in " + ", ".join(ACCESS_LOG_FOLDERS) + ": no requests counted")
        return
    if len(logs) > MAX_ACCESS_LOGS:
        reader.notes.append(f"more than {MAX_ACCESS_LOGS} access logs: the first {MAX_ACCESS_LOGS} are read")
        logs = logs[:MAX_ACCESS_LOGS]
    stats = {url: {"count": 0, "first": None, "last": None, "clients": bounded.Distinct(MAX_CLIENTS)} for url in served}
    budget, unread, other = MAX_ACCESS_BYTES, [], 0
    for log in logs:
        if budget <= 0:
            unread.append(log["path"])
            continue
        try:
            # read no more than the budget: a planted log of any size costs at most that (the commit security
            # review of 74041888: the whole file was joined before the cut)
            chunks, held = [], 0
            for chunk in files.stream(reader.volume, reader.disk, log):
                chunks.append(chunk[:budget + 1 - held])
                held += len(chunks[-1])
                if held > budget:
                    break
            raw = b"".join(chunks)
            if held > budget:
                reader.notes.append(f"{log['path']}: read to the {MAX_ACCESS_BYTES}-byte limit of access logs, the "
                                    "rest not counted")
            data = textlogs.decompress(raw, log["name"])[:budget]
        except Exception as exc:
            reader.notes.append(f"{log['path']}: not read: {str(exc)[:200]}")
            continue
        budget -= len(data)
        for line in data.decode("utf-8", "replace").splitlines():
            found = textlogs.ACCESS.match(line)
            if not found:
                continue
            parts = found["request"].split()
            path = parts[1].split("?", 1)[0] if len(parts) > 1 else ""
            url = next((u for u in served if path == u.rstrip("/") or path.startswith(u.rstrip("/") + "/")
                        or u == "/"), None)
            if url is None:
                other += 1
                continue
            try:
                when = datetime.datetime.strptime(found["when"], "%d/%b/%Y:%H:%M:%S %z").astimezone(
                    datetime.timezone.utc)
            except (ValueError, OverflowError):
                when = None
            got = stats[url]
            got["count"] += 1
            got["clients"].add(found["addr"])
            if when is not None:
                got["first"] = when if got["first"] is None else min(got["first"], when)
                got["last"] = when if got["last"] is None else max(got["last"], when)
    if unread:
        reader.notes.append(f"{MAX_ACCESS_BYTES} bytes of access logs read: {len(unread)} not read "
                            f"({', '.join(unread[:5])}{', ...' if len(unread) > 5 else ''})")
    for url, got in stats.items():
        if got["clients"].dropped:
            reader.notes.append(f"{url}: more than {MAX_CLIENTS} addresses; clients counts the first {MAX_CLIENTS}")
    shared: dict = {}
    for row in rows:
        if row["url"] and row["folder"]:
            shared.setdefault(row["url"], set()).add(row["folder"])
    for url, folders in sorted(shared.items()):
        if len(folders) > 1:
            reader.notes.remark(f"{url} is the URL of {len(folders)} folders ({', '.join(sorted(folders)[:4])}"
                                f"{', ...' if len(folders) > 4 else ''}): other virtual hosts or servers, and the "
                                "access log does not say which host a request was for, so each shows the same requests")
    for row in rows:
        got = stats.get(row["url"]) if row["url"] else None
        if got is None:
            continue
        row.update(requests=got["count"], clients=len(got["clients"]),
                   first_request=got["first"].strftime("%Y-%m-%dT%H:%M:%SZ") if got["first"] else None,
                   last_request=got["last"].strftime("%Y-%m-%dT%H:%M:%SZ") if got["last"] else None)
    reader.notes.remark(f"requests from {len(logs)} access log(s) counted against each row's URL (the longest that "
                        f"begins a request's path)" + (f"; {other} request(s) under no row's URL" if other else ""))


def _dpkg_rows(reader: Reader, text: str):
    updates = packages.dpkg_updates(reader.volume, reader.disk, reader.index, reader.notes)
    return ((name, arch, version, status) for name, arch, version, status, _, _ in
            packages.dpkg_database(text, updates))


def _dpkg(reader: Reader) -> dict:
    """package -> (Status, Version) from dpkg's status, {} where there is none."""
    row = reader.live("/var/lib/dpkg/status")
    if row is None or row["kind"] != "file":
        return {}
    if (row["size"] or 0) > MAX_STATUS:
        reader.notes.append(f"/var/lib/dpkg/status: {row['size']} bytes, larger than {MAX_STATUS}: not read")
        return {}
    try:
        text = b"".join(files.stream(reader.volume, reader.disk, row))[:MAX_STATUS].decode("utf-8", "replace")
    except Exception as exc:
        reader.notes.append(f"/var/lib/dpkg/status: not read: {str(exc)[:200]}")
        return {}
    found: dict = {}
    for name, _, version, status in _dpkg_rows(reader, text):
        # one instance per architecture: a removed one never hides the installed one
        if name not in found or not packages.is_installed(found[name][0]):
            found[name] = (status or "", version)
    return found


def files_time(ns) -> str | None:

    if ns is None:
        return None
    try:
        return bounded.utc(int(ns) / 1e9).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, OSError, TypeError):
        return None
