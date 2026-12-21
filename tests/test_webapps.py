"""Web applications and their versions (cdexp/webapps.py; `cdexp webapps`), on an index built here. The real check was
the OSDFCon 2019 web server (VulnOSv2), where the MCP server's eval round r1204 found by hand what this gives: Drupal
7.26 in /var/www/html/jabc (includes/bootstrap.inc) and OpenDocMan 1.2.7 in /var/www/html/jabcd0cs (version.php),
under the DocumentRoot that sites-enabled/000-default.conf, a link to sites-available, names."""

import types

from cdexp import files, ops, webapps
from test_gui import env, server  # noqa: F401 (fixtures)
from cdexp.index import Index

APACHE_SITE = b"<VirtualHost *:80>\n\t# DocumentRoot /not/this\n\tDocumentRoot /var/www/html\n</VirtualHost>\n"
ALIAS = b'Alias /wiki "/opt/wiki"\nAlias /js /usr/share/javascript\n'
NGINX = b"server {\n  root /srv/shop;\n}\n"
DRUPAL = b"<?php\ndefine('VERSION', '7.26');\n"
ODM = b"<?php\n$GLOBALS['CONFIG']['current_version'] = '1.2.7';\n"
MOODLE = b"<?php\n$release  = '3.9.2+ (Build: 20201016)';\n"
WORDPRESS = b"<?php\n$wp_version = '6.4.2';\n"
MEDIAWIKI = b"<?php\ndefine( 'MW_VERSION', '1.35.0' );\n"
JOOMLA = b"<?php\nconst MAJOR_VERSION = 4;\nconst MINOR_VERSION = 3;\nconst PATCH_VERSION = 4;\n"


def _session(tmp_path, monkeypatch, contents, links=(), deleted=()):
    rows, dirs = [("/", None, "", "dir", 0, 1, 0)], set()
    for path in list(contents) + [link for link, _ in links] + list(deleted):
        parts = path.strip("/").split("/")
        for n in range(1, len(parts)):
            dirs.add("/" + "/".join(parts[:n]))
    for d in sorted(dirs):
        rows.append((d, d.rsplit("/", 1)[0] or "/", d.rsplit("/", 1)[1], "dir", 0, 2 + len(rows), 0))
    for path, data in contents.items():
        rows.append((path, path.rsplit("/", 1)[0] or "/", path.rsplit("/", 1)[1], "file", len(data), 2 + len(rows),
                     0, None, 1_600_000_000 * 10**9))
    for link, target in links:
        rows.append((link, link.rsplit("/", 1)[0], link.rsplit("/", 1)[1], "symlink", 0, 2 + len(rows), 0, None, None,
                     None, None, None, None, target))
    for path in deleted:
        rows.append((path, path.rsplit("/", 1)[0], path.rsplit("/", 1)[1], "file", 10, 2 + len(rows), 1))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["path"]]]))
    return types.SimpleNamespace(index=ix, case_insensitive=False, disk=None,
                                 volume=types.SimpleNamespace(fs_type="ext", label="0"))


def test_applications_their_versions_and_the_folders_that_hold_none(tmp_path, monkeypatch):
    contents = {
        "/etc/apache2/sites-available/000-default.conf": APACHE_SITE,
        "/etc/apache2/conf-enabled/wiki.conf": ALIAS,
        "/etc/nginx/sites-enabled/shop": NGINX,
        "/var/www/html/jabc/includes/bootstrap.inc": DRUPAL,
        "/var/www/html/jabcd0cs/version.php": ODM,
        "/var/www/html/learn/version.php": MOODLE,
        "/var/www/html/blog/wp-includes/version.php": WORDPRESS,
        "/var/www/html/stray/shell.php": b"<?php system($_GET['c']);",
        "/opt/wiki/includes/Defines.php": MEDIAWIKI,
        "/usr/share/javascript/jquery/jquery.js": b"",
        "/srv/shop/libraries/src/Version.php": JOOMLA,
        "/srv/data/linked/includes/bootstrap.inc": DRUPAL,
        "/usr/share/webmin/version": b"1.890\n",
    }
    links = [("/etc/apache2/sites-enabled/000-default.conf", "../sites-available/000-default.conf"),
             ("/var/www/html/other", "/srv/data/linked")]
    session = _session(tmp_path, monkeypatch, contents, links,
                       deleted=["/etc/apache2/conf-enabled/phpmyadmin.conf"])
    result = ops.run_webapps(session, types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    found = {(r["application"], r["version"], r["folder"]) for r in rows if r["application"]}
    assert found == {("Drupal", "7.26", "/var/www/html/jabc"), ("OpenDocMan", "1.2.7", "/var/www/html/jabcd0cs"),
                     ("Moodle", "3.9.2+ (Build: 20201016)", "/var/www/html/learn"),
                     ("WordPress", "6.4.2", "/var/www/html/blog"), ("MediaWiki", "1.35.0", "/opt/wiki"),
                     ("Joomla", "4.3.4", "/srv/shop"), ("Drupal", "7.26", "/srv/data/linked"),
                     ("Webmin", "1.890", "/usr/share/webmin")}
    drupal = next(r for r in rows if r["folder"] == "/var/www/html/jabc")
    assert drupal["marker"] == "/var/www/html/jabc/includes/bootstrap.inc"
    assert "Apache DocumentRoot (/etc/apache2/sites-enabled/000-default.conf:3)" in drupal["named_by"]   # not line 2
    assert next(r for r in rows if r["folder"] == "/srv/data/linked")["named_by"] == "linked from /var/www/html/other"
    unknown = {r["folder"]: r for r in rows if not r["application"]}
    assert "/var/www/html/stray" in unknown and "/usr/share/javascript" in unknown      # read them: never left out
    assert "/usr/share/javascript/jquery" not in unknown                                  # an alias is one folder
    assert result.summary["applications"] == 8 and result.summary["folders_without"] == len(unknown)


def test_a_marker_with_no_version_line_is_not_taken_for_its_application(tmp_path, monkeypatch):
    """version.php is OpenDocMan's, Moodle's and Nextcloud's file name: only the one whose line is there is named; a
    file of that name with none of them is no application."""
    contents = {"/var/www/html/app/version.php": b"<?php echo 'hello';", "/var/www/html/app/index.php": b""}
    rows = list(ops.run_webapps(_session(tmp_path, monkeypatch, contents), types.SimpleNamespace(),
                                lambda m: None).rows)
    assert [(r["application"], r["folder"]) for r in rows] == [(None, "/var/www/html/app")]


def test_hostile_configuration_is_read_without_error(tmp_path, monkeypatch):
    contents = {"/etc/apache2/sites-enabled/x.conf": b"DocumentRoot\nAlias\nDocumentRoot ''\nAlias /a relative/path\n"
                + b"DocumentRoot /missing/root\n" + b"x" * 5000}
    links = [("/etc/apache2/sites-enabled/loop", "/etc/apache2/sites-enabled/loop")]
    rows = list(ops.run_webapps(_session(tmp_path, monkeypatch, contents, links), types.SimpleNamespace(),
                                lambda m: None).rows)
    assert [r["note"] for r in rows if r["folder"] == "/missing/root"] == [
        "named in the configuration but not on this volume (or not a folder)"]
    assert webapps._version("define('VERSION', '7.26');", webapps.MARKERS[0][2]) == "7.26"


def test_packaged_applications_removed_ones_and_the_servers_packages(tmp_path, monkeypatch):
    """The MCP server's round r1212, as the OSDFCon web server has it: phpMyAdmin and phpPgAdmin installed as packages
    and removed (phpmyadmin's configuration left in /etc/phpmyadmin, the conf-enabled link gone), Drupal 7 packaged in
    /usr/share/drupal7, phpPgAdmin's Apache file in Apache 2.2's conf.d, and Apache's and PHP's versions."""
    status = (b"Package: apache2\nStatus: install ok installed\nVersion: 2.4.7-1ubuntu4.9\n\n"
              b"Package: php5\nStatus: install ok installed\nArchitecture: all\nVersion: 5.5.9+dfsg-1ubuntu4.14\n\n"
              b"Package: php5-json\nStatus: install ok installed\nVersion: 1.3.2-2build1\n\n"
              b"Package: nginx\nStatus: deinstall ok config-files\nVersion: 1.4.6\n\n"
              b"Package: phpmyadmin\nStatus: deinstall ok config-files\nVersion: 4:4.0.10-1\n\n"
              b"Package: phppgadmin\nStatus: deinstall ok config-files\nVersion: 5.1-1\n")
    session = _session(tmp_path, monkeypatch, {
        "/var/lib/dpkg/status": status,
        "/etc/phpmyadmin/apache.conf": b"Alias /phpmyadmin /usr/share/phpmyadmin\n",
        "/etc/apache2/conf.d/pgadmin": b"Alias /pg /srv/pg\n",
        "/srv/pg/libraries/lib.inc.php": b"<?php\n$appVersion = '5.1';\n",
        "/usr/share/drupal7/includes/bootstrap.inc": DRUPAL})
    rows, notes = webapps.find(session.volume, session.disk, session.index)
    by = {(r["application"], r["folder"]): r for r in rows}
    assert by[("Drupal", "/usr/share/drupal7")]["named_by"] == "the drupal7 package's folder, whether configured or not"
    assert by[("phpPgAdmin", "/srv/pg")]["named_by"].startswith("Apache Alias (/etc/apache2/conf.d/pgadmin:1)")
    gone = by[("phpMyAdmin", "/usr/share/phpmyadmin")]
    assert gone["version"] == "4:4.0.10-1" and gone["named_by"] == "the phpmyadmin package (dpkg: deinstall ok config-files)"
    assert gone["note"] == ("its folder is not on this volume; its configuration is left in /etc/phpmyadmin: the "
                            "package removed, not served now (packages lists when)")
    assert by[("phpPgAdmin", "/usr/share/phppgadmin")]["note"].startswith("its folder is not on this volume: the")
    servers = {r["application"]: r["version"] for r in rows if r["named_by"] == webapps.SERVER_SOURCE}
    assert servers == {"apache2": "2.4.7-1ubuntu4.9", "php5": "5.5.9+dfsg-1ubuntu4.14"}     # not nginx: removed
    assert ("WordPress", "/usr/share/wordpress") not in by       # no package, no folder, no configuration: no row
    result = ops.run_webapps(session, types.SimpleNamespace(), lambda m: None)
    assert {k: result.summary[k] for k in ("applications", "server_packages", "removed_packages", "folders_without")} \
        == {"applications": 2, "server_packages": 2, "removed_packages": 2, "folders_without": 0}
    assert any(n.startswith("2 known application(s) by their own files, 0 folder(s)") and
               "2 packaged application(s) removed, not served now" in n for n in result.notes)


def test_the_api_names_the_feature(server):
    """An MCP server offers an analysis only where the cdexp it talks to names it in /api/info's features."""
    features = server.json("GET", "/api/info")["features"]
    assert {"webapps", "text-logs-mirc", "persistence-setuid", "find-mode", "unix-owner", "writer-utc-offsets",
            "mail-message", "browser-clock-corrected", "case-recent"} <= set(features)    # each of 2026-12-05/06's


def test_a_web_root_of_slash_finds_its_applications(tmp_path, monkeypatch):
    """The engineering review's D-441 (2026-12-15): a root of / made the prefix "//", which no path begins with, so a
    DocumentRoot or nginx root of / (unusual, but valid) found none of its applications."""
    contents = {"/etc/nginx/sites-enabled/all": b"server {\n  root /;\n}\n",
                "/blog/wp-includes/version.php": WORDPRESS}
    session = _session(tmp_path, monkeypatch, contents, [])
    rows = list(ops.run_webapps(session, types.SimpleNamespace(), lambda m: None).rows)
    assert ("WordPress", "6.4.2", "/blog") in {(r["application"], r["version"], r["folder"]) for r in rows}, rows


def test_each_application_is_linked_to_its_requests_in_the_access_logs(tmp_path, monkeypatch):
    """The MCP server's round r1215: the applications found were not linked to the access log's requests. Each row's
    URL comes from the configuration; a request counts for the longest URL beginning its path, from rotated and
    gzipped logs too; a usual root no configuration names gets no URL, never a guessed one."""
    import gzip

    access = (b'10.0.0.5 - - [05/Oct/2019:13:17:48 +0200] "GET /jabc/?q=user HTTP/1.1" 200 512 "-" "curl"\n'
              b'10.0.0.6 - - [06/Oct/2019:09:00:00 +0000] "POST /jabc/index.php HTTP/1.1" 200 10\n'
              b'10.0.0.5 - - [04/Oct/2019:23:59:59 +0000] "GET /wiki/Main_Page HTTP/1.1" 200 10\n'
              b'10.0.0.7 - - [04/Oct/2019:10:00:00 +0000] "GET /jabcd0cs/ HTTP/1.1" 200 10\n'
              b'not a request line\n')
    older = gzip.compress(b'10.0.0.9 - - [01/Oct/2019:08:00:00 +0000] "GET /jabc/node/1 HTTP/1.1" 200 10\n')
    contents = {
        "/etc/apache2/sites-enabled/000-default.conf": APACHE_SITE,
        "/etc/apache2/conf-enabled/wiki.conf": ALIAS,
        "/var/www/html/jabc/includes/bootstrap.inc": DRUPAL,
        "/var/www/html/jabcd0cs/version.php": ODM,
        "/opt/wiki/includes/Defines.php": MEDIAWIKI,
        "/srv/www/blog/wp-includes/version.php": WORDPRESS,       # a usual root no configuration names
        "/var/log/apache2/access.log": access,
        "/var/log/apache2/access.log.2.gz": older,
    }
    session = _session(tmp_path, monkeypatch, contents)
    rows = {r["folder"]: r for r in ops.run_webapps(session, types.SimpleNamespace(), lambda m: None).rows}
    drupal = rows["/var/www/html/jabc"]
    assert drupal["url"] == "/jabc"
    assert (drupal["requests"], drupal["clients"]) == (3, 3)                       # the gzipped one counted too
    assert (drupal["first_request"], drupal["last_request"]) == ("2019-10-01T08:00:00Z", "2019-10-06T09:00:00Z")
    odm = rows["/var/www/html/jabcd0cs"]                     # /jabcd0cs is not under /jabc: the longest URL wins
    assert (odm["url"], odm["requests"], odm["first_request"]) == ("/jabcd0cs", 1, "2019-10-04T10:00:00Z")
    wiki = rows["/opt/wiki"]                                                        # an Alias: its first word
    assert (wiki["url"], wiki["requests"]) == ("/wiki", 1)
    blog = rows["/srv/www/blog"]
    assert (blog["url"], blog["requests"]) == (None, None)                          # no URL guessed


def test_with_no_access_log_the_requests_are_unknown_not_zero(tmp_path, monkeypatch):
    contents = {"/etc/apache2/sites-enabled/000-default.conf": APACHE_SITE,
                "/var/www/html/jabc/includes/bootstrap.inc": DRUPAL}
    result = ops.run_webapps(_session(tmp_path, monkeypatch, contents), types.SimpleNamespace(), lambda m: None)
    drupal = next(r for r in result.rows if r["folder"] == "/var/www/html/jabc")
    assert drupal["url"] == "/jabc" and drupal["requests"] is None
    assert any(n.startswith("no access log in /var/log/apache2") for n in result.notes)


def test_an_access_log_is_read_no_further_than_the_budget(tmp_path, monkeypatch):
    """The commit security review of 74041888: the whole log was joined before the byte limit cut it. The stream is
    now left once the budget is read, and a note says the rest was not counted."""
    line = b'10.0.0.5 - - [05/Oct/2019:13:17:48 +0000] "GET /jabc/ HTTP/1.1" 200 5\n'
    contents = {"/etc/apache2/sites-enabled/000-default.conf": APACHE_SITE,
                "/var/www/html/jabc/includes/bootstrap.inc": DRUPAL, "/var/log/apache2/access.log": b""}
    session = _session(tmp_path, monkeypatch, contents)
    pulled = []

    def stream(volume, disk, row, **_):
        if row["path"] != "/var/log/apache2/access.log":
            yield contents[row["path"]]
            return
        for _ in range(1000):          # 1000 chunks of 100 lines on offer; the budget holds 3 lines
            pulled.append(1)
            yield line * 100
    monkeypatch.setattr(files, "stream", stream)
    monkeypatch.setattr(webapps, "MAX_ACCESS_BYTES", len(line) * 3)
    result = ops.run_webapps(session, types.SimpleNamespace(), lambda m: None)
    drupal = next(r for r in result.rows if r["folder"] == "/var/www/html/jabc")
    assert drupal["requests"] == 3 and len(pulled) == 1
    assert any("read to the" in n and "rest not counted" in n for n in result.notes)
