"""crypto-inventory (cdexp/cryptoinv.py; docs/design/pqc-audit.md, the owner's decisions of 2026-12-11) on a Linux
volume built here: certificates made by the cryptography library (RSA 2048, RSA 1024, an SHA-1 signature, ECDSA
P-384) in a bundle and alone, an Ed25519 private key (only its type given), SSH host and user keys, authorized_keys,
and sshd_config's algorithm lines, post-quantum key exchange among them. Each row's class is the fixed table's."""

import io
import base64
import datetime as dt
import struct
import types
from pathlib import Path

import pytest
from workcount import Bytes
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from cdexp import cryptoinv, files, ops
from cdexp.index import Index

WHEN = 1_570_274_000 * 1_000_000_000


def _cert(key, name: str, digest=hashes.SHA256()) -> bytes:
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=365))
            .sign(key, digest))
    return cert.public_bytes(serialization.Encoding.PEM)


def _ssh_rsa(bits: int) -> str:
    n = (1 << (bits - 1)) | 1
    body = b"".join(struct.pack(">I", len(x)) + x for x in (b"ssh-rsa", b"\x01\x00\x01",
                                                             b"\0" + n.to_bytes(bits // 8, "big")))
    return base64.b64encode(body).decode()


@pytest.fixture(scope="module")
def contents():
    rsa2048 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa1024 = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    p384 = ec.generate_private_key(ec.SECP384R1())
    edkey = ed25519.Ed25519PrivateKey.generate()
    ed_pub = edkey.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    return {
        "/etc/ssl/certs/bundle.pem": _cert(rsa2048, "good root") + _cert(p384, "ec root"),
        "/etc/ssl/certs/old.crt": _cert(rsa1024, "short key"),
        # cryptography no longer signs with SHA-1: OpenSSL made this one (openssl req -x509 -sha1), its key thrown away
        "/etc/pki/tls/certs/sha1.pem": (Path(__file__).parent / "fixtures" / "crypto" / "sha1-signed.pem").read_bytes(),
        "/etc/ssl/private/server.key": edkey.private_bytes(serialization.Encoding.PEM,
                                                           serialization.PrivateFormat.PKCS8,
                                                           serialization.NoEncryption()),
        "/etc/ssh/ssh_host_rsa_key.pub": f"ssh-rsa {_ssh_rsa(3072)} root@host\n".encode(),
        "/etc/ssh/ssh_host_ed25519_key.pub": ed_pub + b" root@host\n",
        "/etc/ssh/sshd_config": b"# comment\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,"
                                b"curve25519-sha256\nCiphers aes256-gcm@openssh.com,3des-cbc\n",
        "/etc/passwd": b"root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n",
        "/home/alice/.ssh/id_rsa.pub": f"ssh-rsa {_ssh_rsa(1024)} alice@laptop\n".encode(),
        "/home/alice/.ssh/authorized_keys": ed_pub + b" alice@phone\n",
        "/etc/nginx/sites-enabled/default": b"server {\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.2 TLSv1.3;  # old\n"
                                            b"  ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:!aNULL:HIGH';\n"
                                            b"  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n}\n",
        "/etc/apache2/sites-enabled/site.conf": b"<VirtualHost *:443>\n SSLEngine on\n SSLProtocol all -SSLv3 +TLSv1.1\n"
                                                b" SSLCipherSuite HIGH:!aNULL\n SSLCertificateFile /etc/ssl/certs/x.pem\n"
                                                b"</VirtualHost>\n",
    }


def _volume(tmp_path, monkeypatch, contents, links=None):
    links = links or {}
    dirs = {"/"}
    for path in list(contents) + list(links):
        parts = path.split("/")
        dirs.update("/".join(parts[:n]) for n in range(2, len(parts)))
    rows = []
    for d in sorted(dirs):
        parent = None if d == "/" else d.rsplit("/", 1)[0] or "/"
        rows.append((d, parent, d.rsplit("/", 1)[-1], "dir", 0, len(rows) + 2, 0, WHEN, WHEN, WHEN, WHEN, None, None,
                     None))
    for path, data in contents.items():
        rows.append((path, path.rsplit("/", 1)[0], path.rsplit("/", 1)[-1], "file", len(data), len(rows) + 2, 0,
                     WHEN, WHEN, WHEN, WHEN, None, None, None))
    for path, target in links.items():
        rows.append((path, path.rsplit("/", 1)[0], path.rsplit("/", 1)[-1], "symlink", len(target), len(rows) + 2, 0,
                     WHEN, WHEN, WHEN, WHEN, None, None, target))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    ix.db.row_factory = __import__("sqlite3").Row
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    return ix


def test_every_item_is_found_and_classed_by_the_table(tmp_path, monkeypatch, contents):
    ix = _volume(tmp_path, monkeypatch, contents)
    rows, notes = cryptoinv.find(None, None, ix)
    by = {(r["source"].split(":")[0], r["algorithm"]): r for r in rows}
    assert by[("/etc/ssl/certs/bundle.pem", "RSA")]["class"] == "quantum-vulnerable"
    assert by[("/etc/ssl/certs/bundle.pem", "EC secp384r1")]["size"] == 384
    assert by[("/etc/ssl/certs/old.crt", "RSA")]["class"] == "broken now"           # 1024 bits
    sha1 = by[("/etc/pki/tls/certs/sha1.pem", "RSA")]
    assert sha1["class"] == "broken now" and "SHA1: broken now" in sha1["note"]
    key = by[("/etc/ssl/private/server.key", "Ed25519")]
    assert key["kind"] == "private-key" and "only its type" in key["note"]
    assert all(b"PRIVATE" not in str(r).encode() and "BEGIN" not in str(r) for r in rows)   # never the key
    assert by[("/etc/ssh/ssh_host_rsa_key.pub", "ssh-rsa")]["size"] == 3072
    assert by[("/home/alice/.ssh/id_rsa.pub", "ssh-rsa")]["class"] == "broken now"   # 1024 bits
    assert by[("/home/alice/.ssh/authorized_keys", "ssh-ed25519")]["kind"] == "ssh-authorized-key"
    kex = {r["algorithm"]: r["class"] for r in rows if r["kind"].startswith("ssh-config")}
    assert kex == {"mlkem768x25519-sha256": "post-quantum hybrid",
                   "sntrup761x25519-sha512@openssh.com": "post-quantum hybrid",
                   "curve25519-sha256": "quantum-vulnerable", "aes256-gcm@openssh.com": "symmetric",
                   "3des-cbc": "broken now"}


def test_ssh_keys_of_windows_and_macos(tmp_path, monkeypatch):
    """Our audit of 2027-01-01: the guide promised them on each system, and only Linux' folders were looked in."""
    key = f"ssh-rsa {_ssh_rsa(2048)} a comment\n".encode()
    rows, _ = cryptoinv.find(None, None, _volume(tmp_path, monkeypatch, {
        "/Users/ann/.ssh/authorized_keys": b"# mine\n" + key, "/Users/ann/.ssh/id_rsa.pub": key,
        "/PROGRAMDATA/ssh/administrators_authorized_keys": key, "/PROGRAMDATA/ssh/ssh_host_rsa_key.pub": key,
        "/PROGRAMDATA/ssh/sshd_config": b"Ciphers aes256-ctr\n", "/Windows/System32/config/systemprofile/.ssh/authorized_keys": key,
        "/Windows.old/Users/bob/.ssh/authorized_keys": key, "/private/var/root/.ssh/authorized_keys": key,
        "/home/kim/.ssh/authorized_keys": key}))
    found = {(r["kind"], r["source"], r["detail"]) for r in rows if r["kind"].startswith("ssh-") and "key" in r["kind"]}
    assert {f[:2] for f in found} == {
        ("ssh-authorized-key", "/Users/ann/.ssh/authorized_keys:2"), ("ssh-user-key", "/Users/ann/.ssh/id_rsa.pub"),
        ("ssh-authorized-key", "/PROGRAMDATA/ssh/administrators_authorized_keys:1"), ("ssh-host-key", "/PROGRAMDATA/ssh/ssh_host_rsa_key.pub"),
        ("ssh-authorized-key", "/Windows/System32/config/systemprofile/.ssh/authorized_keys:1"),
        ("ssh-authorized-key", "/Windows.old/Users/bob/.ssh/authorized_keys:1"),
        ("ssh-authorized-key", "/private/var/root/.ssh/authorized_keys:1"), ("ssh-authorized-key", "/home/kim/.ssh/authorized_keys:1")}
    said = {source: note or "" for _, source, note in found}
    for source, user in (("/Users/ann/.ssh/authorized_keys:2", "ann"), ("/home/kim/.ssh/authorized_keys:1", "kim"),
                         ("/PROGRAMDATA/ssh/administrators_authorized_keys:1", "every administrator"),
                         ("/Windows/System32/config/systemprofile/.ssh/authorized_keys:1", "SYSTEM")):
        assert f"user {user}" in said[source]
    assert any(r["source"].startswith("/PROGRAMDATA/ssh/sshd_config") for r in rows)


def test_ssh_file_names_in_any_case_where_the_system_opens_them_so(tmp_path, monkeypatch):
    """The commit security review of 5ae080cb: Windows opens Authorized_Keys as well, and the list passed it by."""
    key = f"ssh-rsa {_ssh_rsa(2048)}\n".encode()
    rows, _ = cryptoinv.find(None, None, _volume(tmp_path, monkeypatch, {
        "/Users/ann/.ssh/Authorized_Keys": key, "/ProgramData/ssh/Administrators_Authorized_Keys": key, "/ProgramData/ssh/SSHD_CONFIG": b"Ciphers aes256-ctr\n",
        "/ProgramData/ssh/SSH_HOST_RSA_KEY.PUB": key, "/ProgramData/ssh/SSHD_CONFIG.D/A.CONF": b"MACs hmac-sha1\n", "/home/kim/.ssh/Authorized_Keys": key}))
    assert {r["source"].split(":")[0] for r in rows} == {
        "/Users/ann/.ssh/Authorized_Keys", "/ProgramData/ssh/Administrators_Authorized_Keys", "/ProgramData/ssh/SSHD_CONFIG",
        "/ProgramData/ssh/SSH_HOST_RSA_KEY.PUB", "/ProgramData/ssh/SSHD_CONFIG.D/A.CONF"}       # not Linux': its sshd opens the exact name


def test_a_planted_passwd_changes_nothing_of_a_windows_account(tmp_path, monkeypatch):
    """The commit security review of d7042abf: an /etc/passwd with /Users/ann in it had her key file compared as on Linux."""
    key = f"ssh-rsa {_ssh_rsa(2048)}\n".encode()
    rows, _ = cryptoinv.find(None, None, _volume(tmp_path, monkeypatch, {
        "/Users/ann/.ssh/Authorized_Keys": key, "/etc/passwd": b"kim:x:1000:1000::/Users/ann:/bin/sh\n"}))
    assert [(r["source"], r["detail"]) for r in rows if r["kind"] == "ssh-authorized-key"] == [("/Users/ann/.ssh/Authorized_Keys:1", "user ann")]


@pytest.mark.parametrize("home", ["/users/ann", "/Users/ANN/", "//Users/ann"])
def test_nor_does_one_that_writes_the_folder_in_another_way(tmp_path, monkeypatch, home):
    """The engineering review of 2027-01-01: in other letters, the key had a second row, with the planted file's user."""
    key = f"ssh-rsa {_ssh_rsa(2048)}\n".encode()
    rows, _ = cryptoinv.find(None, None, _volume(tmp_path, monkeypatch, {
        "/Users/ann/.ssh/authorized_keys": key, "/Users/ann/work/.ssh/authorized_keys": key,
        "/etc/passwd": f"kim:x:1000:1000::{home}:/bin/sh\nsvc:x:1001:1001::/Users/ann/work:/bin/sh\n".encode()}))
    assert sorted((r["source"], r["detail"]) for r in rows if r["kind"] == "ssh-authorized-key") == [
        ("/Users/ann/.ssh/authorized_keys:1", "user ann"), ("/Users/ann/work/.ssh/authorized_keys:1", "user svc")]


def test_two_folders_whose_names_differ_in_case_alone_are_both_given(tmp_path, monkeypatch):
    """The commit security review of 72563ad6: on a case-sensitive volume the second is a folder of its own, and was left out."""
    key = f"ssh-rsa {_ssh_rsa(2048)}\n".encode()
    rows, _ = cryptoinv.find(None, None, _volume(tmp_path, monkeypatch, {
        "/Users/ann/.ssh/authorized_keys": key, "/users/ann/.ssh/authorized_keys": key, "/etc/passwd": b"kim:x:1000:1000::/users/ann:/bin/sh\n"}))
    assert sorted((r["source"], r["detail"]) for r in rows if r["kind"] == "ssh-authorized-key") == [
        ("/Users/ann/.ssh/authorized_keys:1", "user ann"), ("/users/ann/.ssh/authorized_keys:1", "user kim")]


@pytest.mark.parametrize("folders", [["/home/ann"], ["/srv/ann"], ["/Users/ann"], ["/Users/ANN", "/Users/ann"]])
def test_keys_are_told_of_the_account_whose_folder_they_are_in(tmp_path, monkeypatch, folders):
    """The commit security review of ee70b728: a line of /etc/passwd with the folder in other letters, before the account's own, or an
    empty folder whose name differs in case alone, took the account's keys for its own."""
    key = f"ssh-rsa {_ssh_rsa(2048)}\n".encode()
    passwd = f"kim:x:1000:1000::{folders[-1].upper()}:/bin/sh\nann:x:1001:1001::{folders[-1]}:/bin/sh\n".encode()
    rows, _ = cryptoinv.find(None, None, _volume(tmp_path, monkeypatch, {
        f"{folders[-1]}/.ssh/authorized_keys": key, "/etc/passwd": passwd, **{f"{folder}/note.txt": b"x" for folder in folders[:-1]}}))
    assert [(r["source"], r["detail"]) for r in rows if r["kind"] == "ssh-authorized-key"] == [
        (f"{folders[-1]}/.ssh/authorized_keys:1", "user ann")]


def test_a_folder_that_passwd_has_in_other_letters_alone_is_read_and_said(tmp_path, monkeypatch):
    """Linux finds no such folder, macOS may: its keys are given, and that the account is not sure."""
    key = f"ssh-rsa {_ssh_rsa(2048)}\n".encode()
    rows, _ = cryptoinv.find(None, None, _volume(tmp_path, monkeypatch, {
        "/srv/ann/.ssh/authorized_keys": key, "/etc/passwd": b"ann:x:1001:1001::/srv/ANN:/bin/sh\n"}))
    assert [(r["source"], r["detail"]) for r in rows if r["kind"] == "ssh-authorized-key"] == [
        ("/srv/ann/.ssh/authorized_keys:1", "user ann, perhaps: /etc/passwd has this folder in other letters")]


def test_the_table_itself():
    c = cryptoinv.classify
    assert c("RSA", 4096) == "quantum-vulnerable" and c("RSA", 1024) == "broken now" and c("DSA", 2048) == "broken now"
    assert c("ML-DSA-87") == "post-quantum" and c("X25519MLKEM768") == "post-quantum hybrid"
    assert c("RSA", 4096, signature_hash="sha1") == "broken now" and c("Ed25519") == "quantum-vulnerable"
    assert c("hmac-sha2-256") == "symmetric" and c("something new") == "unknown"


def test_the_analysis_counts_by_class(tmp_path, monkeypatch, contents):
    ix = _volume(tmp_path, monkeypatch, contents)
    session = types.SimpleNamespace(index=ix, volume=None, disk=None)
    result = ops.run_crypto_inventory(session, types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    assert result.summary["rows"] == len(rows) and result.summary["broken_now"] >= 4
    assert result.summary["post_quantum_hybrid"] == 3          # sshd's two, nginx's X25519MLKEM768
    assert any("fixed table of 2026-12-11" in n for n in result.notes)


def test_pem_blocks_are_read_in_one_pass_and_a_hostile_file_costs_little(monkeypatch):
    """The commit review of 5e44bcd9: a backtracking PEM pattern took quadratic time on a file of BEGIN lines with no
    END. The blocks are now found in one pass; such a file reads at once and yields nothing."""

    two = b"x-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nREVG\n-----END PRIVATE KEY-----"
    assert [(label, body.strip()) for label, body in cryptoinv.pem_blocks(two)] == [("CERTIFICATE", b"QUJD"),
                                                                                     ("PRIVATE KEY", b"REVG")]
    # the passes over the file are counted, not the seconds: the ENDs are all found in one, not once for each BEGIN;
    # and the bytes searched or copied some other way
    class Passes:
        def __init__(self, pattern):
            self.pattern, self.made = pattern, 0

        def finditer(self, *args):
            self.made += 1
            assert self.made <= self.most, "the file is searched again for each block"
            return self.pattern.finditer(*args)

    ends, begins = Passes(cryptoinv.END), Passes(cryptoinv.BEGIN)
    monkeypatch.setattr(cryptoinv, "END", ends)
    monkeypatch.setattr(cryptoinv, "BEGIN", begins)

    def read(data, problems=None):
        ends.made, begins.made, ends.most, begins.most = 0, 0, 1, 2
        found = cryptoinv.pem_blocks(Bytes(data, times=2), problems)
        assert (ends.made, begins.made) == (1, 2)
        return found

    hostile = b"-----BEGIN CERTIFICATE-----\n" * 140_000              # about 4 MB, no END anywhere
    assert read(hostile) == []
    # the review of a3d83301: an unterminated block first must not hide the real ones after it; it is said
    problems: list = []
    hidden = b"-----BEGIN RSA PRIVATE KEY-----\nno end here\n" + two
    assert [label for label, _ in read(hidden, problems)] == ["CERTIFICATE", "PRIVATE KEY"]
    assert problems == ["a PEM RSA PRIVATE KEY block at byte 0 has no END within 1048576 bytes: skipped"]
    many = b"-----BEGIN X-----\n" * 50_000 + two        # many unterminated, then real ones: linear, and all read
    found = read(many, problems := [])
    assert [label for label, _ in found] == ["CERTIFICATE", "PRIVATE KEY"]
    monkeypatch.undo()                  # the passes are counted up to here
    assert problems[-1] == "50000 PEM blocks with no END in all: skipped"
    # the review of a48009d2: an unterminated BEGIN of the same label just before a real block swallowed it
    swallowed = b"-----BEGIN CERTIFICATE-----\ngarbage\n" + two
    problems = []
    assert [label for label, _ in cryptoinv.pem_blocks(swallowed, problems)] == ["CERTIFICATE", "PRIVATE KEY"]
    assert problems == ["a PEM CERTIFICATE block at byte 0 has no END within 1048576 bytes: skipped"]


def test_tls_server_settings_are_read_and_an_unset_group_is_said(tmp_path, monkeypatch, contents):
    ix = _volume(tmp_path, monkeypatch, contents)
    rows, notes = cryptoinv.find(None, None, ix)
    nginx = {r["algorithm"]: r["class"] for r in rows if r["source"].startswith("/etc/nginx")}
    assert nginx == {"TLSv1": "broken now", "ECDHE-RSA-AES128-GCM-SHA256": "quantum-vulnerable",
                     "DES-CBC3-SHA": "broken now", "HIGH": "unknown", "X25519MLKEM768": "post-quantum hybrid",
                     "X25519": "quantum-vulnerable", "secp256r1": "quantum-vulnerable"}
    apache = {r["algorithm"]: (r["class"], r["note"]) for r in rows if r["source"].startswith("/etc/apache2")}
    # `all -SSLv3 +TLSv1.1`: all brings TLS 1.0 and 1.1 (old, listed), -SSLv3 removes SSLv3 (not listed)
    assert apache["TLSv1"] == ("broken now", "an old protocol, enabled by `all`")
    assert apache["TLSv1.1"][0] == "broken now" and not any("sslv3" in a.lower() for a in apache)
    # the review of 597ce37b: suites with no key-exchange prefix use RSA's, and weak keywords are not skipped
    c = cryptoinv.suite_class
    assert c("AES256-SHA") == ("quantum-vulnerable", "RSA key exchange: no forward secrecy")
    assert c("TLS_AES_256_GCM_SHA384")[0] == "symmetric" and c("ADH-AES128-SHA")[0] == "broken now"
    from types import SimpleNamespace
    inv = cryptoinv.Inventory(SimpleNamespace())
    cryptoinv._tls_file(inv, "/x.conf", "ssl_ciphers RC4:EXPORT:!MD5:DEFAULT:ALL;\nSSLProtocol TLSv1.2 -TLSv1.2 +SSLv3\n")
    got = {(r["algorithm"], r["class"]) for r in inv.rows}
    assert {("RC4", "broken now"), ("EXPORT", "broken now"), ("DEFAULT", "unknown"), ("ALL", "broken now"),
            ("SSLv3", "broken now")} <= got
    assert not any(a == "MD5" for a, _ in got) and not any(a == "TLSv1.2" for a, _ in got)
    assert apache["OpenSSL's defaults"][0] == "unknown" and "no key-exchange group is named" in apache[
        "OpenSSL's defaults"][1]


def test_linked_and_included_configurations_are_read(tmp_path, monkeypatch):
    """The commit review of 83cc37f8: Debian enables a site by a link in sites-enabled, and a configuration can
    include files from anywhere; neither was read. Now a link is read through (its rows say which link enables
    them), each include's files are read (a glob too), and a link or include that leads nowhere is said."""
    contents = {
        "/etc/nginx/nginx.conf": b"http {\n  include /opt/tls/*.conf;\n  include /etc/nginx/missing.conf;\n}\n",
        "/etc/nginx/sites-available/real": b"server { ssl_protocols TLSv1.1 TLSv1.3; }\n",
        "/opt/tls/extra.conf": b"ssl_ciphers RC4-SHA:ECDHE-RSA-AES256-GCM-SHA384;\nssl_ecdh_curve X25519;\n",
    }
    links = {"/etc/nginx/sites-enabled/real": "../sites-available/real",
             "/etc/nginx/sites-enabled/gone": "/etc/nginx/sites-available/gone"}
    ix = _volume(tmp_path, monkeypatch, contents, links)
    rows, notes = cryptoinv.find(None, None, ix)
    tls = {(r["source"].split(":")[0], r["algorithm"]): r for r in rows if r["kind"].startswith("tls-config")}
    old = tls[("/etc/nginx/sites-available/real", "TLSv1.1")]
    assert old["class"] == "broken now" and "enabled by the link /etc/nginx/sites-enabled/real" in old["note"]
    assert tls[("/opt/tls/extra.conf", "RC4-SHA")]["class"] == "broken now"           # read through the include
    assert sum(1 for k in tls if k[1] == "TLSv1.1") == 1                               # read once, not twice
    assert any("sites-enabled/gone" in n and "not a file on this volume" in n for n in notes)
    assert any("include /etc/nginx/missing.conf: not on this volume" in n for n in notes)


def test_includes_are_bounded_and_an_included_file_is_read_whatever_its_name(tmp_path, monkeypatch):
    """The review of ad30e1e6: the include queue could grow past its cap (a file naming the same includes many
    times, files including each other), a file an include named was skipped by its name (.pem, .html), and the depth
    limit dropped includes unsaid. Now each target is queued once, the patterns of a file read once, an included file
    read whatever its name, and the depth limit said."""
    chain = {f"/opt/c{i}.conf": f"include /opt/c{i + 1}.conf;\n".encode() for i in range(7)}      # outside the walk
    contents = {
        "/etc/nginx/nginx.conf": b"include /etc/nginx/loop.conf;\n" * 5000 + b"include /srv/tls.html;\n",
        "/etc/nginx/loop.conf": b"include /etc/nginx/nginx.conf;\ninclude /opt/c0.conf;\n",
        "/srv/tls.html": b"ssl_protocols TLSv1;\n",
        "/opt/c7.conf": b"ssl_protocols TLSv1.1;\n", **chain,
    }
    ix = _volume(tmp_path, monkeypatch, contents)
    rows, notes = cryptoinv.find(None, None, ix)
    assert any(r["source"].startswith("/srv/tls.html") and r["algorithm"] == "TLSv1" for r in rows)
    assert any("not followed: four levels of includes deep" in n for n in notes)


def test_an_included_file_in_the_walked_folder_is_read_and_the_cap_drops_no_walked_file(tmp_path, monkeypatch):
    """The review of 692e2b04: a file inside /etc/nginx named like a certificate (.pem) was queued by the walk with
    its name filter, and an include naming it did not lift that, so it was skipped; and the include cap cleared the
    queue, dropping walked files unread. Now an include marks its file wherever it was queued, and the cap stops
    only the following of includes."""
    contents = {"/etc/nginx/a.conf": b"include /etc/nginx/tls-settings.pem;\n",
                "/etc/nginx/tls-settings.pem": b"ssl_protocols TLSv1;\n",
                "/etc/nginx/z.conf": b"ssl_protocols TLSv1.1;\n"}
    ix = _volume(tmp_path, monkeypatch, contents)
    rows, _notes = cryptoinv.find(None, None, ix)
    assert any(r["source"].startswith("/etc/nginx/tls-settings.pem") and r["algorithm"] == "TLSv1" for r in rows)
    monkeypatch.setattr(cryptoinv, "MAX_INCLUDES", 0)
    rows, notes = cryptoinv.find(None, None, ix)
    assert any(r["source"].startswith("/etc/nginx/z.conf") and r["algorithm"] == "TLSv1.1" for r in rows)
    assert any("includes followed: those after not followed" in n for n in notes)


def test_an_included_file_read_before_its_include_is_brought_back(tmp_path, monkeypatch):
    """The review of 83b74f29: a .pem file that sorts before the file including it was dequeued first, passed over
    by its name, and never read when the include came. It is now remembered and queued again by the include."""
    contents = {"/etc/nginx/a-settings.pem": b"ssl_protocols TLSv1;\n",
                "/etc/nginx/z.conf": b"include /etc/nginx/a-settings.pem;\n"}
    ix = _volume(tmp_path, monkeypatch, contents)
    rows, _notes = cryptoinv.find(None, None, ix)
    assert "TLSv1" in [r["algorithm"] for r in rows if r["source"].startswith("/etc/nginx/a-settings.pem")]


def test_disk_encryption_from_each_volumes_own_header(tmp_path, monkeypatch):
    """Disk encryption (the owner's decision of 2026-12-11: all five sources). The LUKS2 fixture (make-luks.sh:
    aes-xts-plain64, a 512-bit key, PBKDF2-SHA256 at 1,000 iterations) read from its header, no key needed; BitLocker
    by its FVEK type (dissect's map; a stand-in, as no BitLocker image is among the fixtures); ZFS by its suite once
    unlocked, and said to be unread while locked."""
    import gzip
    from types import SimpleNamespace

    from dissect.fve.bde import c_bde

    from cdexp import disk
    from cdexp.zfs import crypt

    image = tmp_path / "l2.img"
    image.write_bytes(gzip.decompress((Path(__file__).parent / "fixtures" / "luks2.img.gz").read_bytes()))
    d = disk.open_source(str(image))
    try:
        inv = cryptoinv.Inventory(SimpleNamespace())
        cryptoinv.disk_encryption(inv, d)
    finally:
        d.close()
    rows = {r["source"]: r for r in inv.rows}
    assert rows["volume 0"]["algorithm"] == "LUKS aes-xts-plain64" and rows["volume 0"]["size"] == 512
    assert rows["volume 0"]["class"] == "symmetric" and rows["volume 0"]["note"] is None        # AES-256: no note
    assert rows["volume 0 key slot 0"]["detail"] == "iterations 1000"
    # a 256-bit XTS key is two AES-128 keys: the Grover note (the fixture's 512 bits are two AES-256 keys: none)
    inv = cryptoinv.Inventory(SimpleNamespace())
    monkeypatch.setattr("dissect.fve.luks.LUKS", lambda raw: SimpleNamespace(
        cipher_name=None, find_segment=lambda n: SimpleNamespace(encryption="aes-xts-plain64"),
        keyslots={0: SimpleNamespace(key_size=32, kdf=None)}))
    cryptoinv._luks(inv, "volume 9", io.BytesIO())
    assert inv.rows[0]["size"] == 256 and "Grover" in inv.rows[0]["note"]
    inv = cryptoinv.Inventory(SimpleNamespace())
    monkeypatch.setattr("dissect.fve.bde.BDE", lambda raw: SimpleNamespace(
        information=SimpleNamespace(fvek_type=c_bde.FVE_KEY_TYPE.AES_128_DIFFUSER)))
    cryptoinv._bitlocker(inv, "volume 1", None)
    row = inv.rows[0]
    assert row["algorithm"] == "BitLocker aes-cbc-128-elephant" and row["size"] == 128
    assert "Grover" in row["note"] and "Elephant diffuser" in row["note"]
    gcm = next(n for n, (name, _) in crypt.SUITES.items() if name == "aes-256-gcm")
    cryptoinv._zfs(inv, "volume 0:zfs5", SimpleNamespace(fs=SimpleNamespace(key=SimpleNamespace(suite=gcm))))
    cryptoinv._zfs(inv, "volume 0:zfs6", SimpleNamespace(fs=SimpleNamespace(key=None)))
    assert inv.rows[1]["algorithm"] == "ZFS aes-256-gcm" and inv.rows[1]["size"] == 256
    assert inv.rows[2]["class"] == "unknown" and "locked" in inv.rows[2]["note"]


def _blob(der: bytes) -> bytes:
    """A Windows store's serialized certificate: properties (id, 1, length, data), the certificate id 32."""
    other = struct.pack("<III", 20, 1, 20) + bytes(20)                       # a key identifier property first
    return other + struct.pack("<III", 32, 1, len(der)) + der


def test_windows_certificate_stores_machine_user_and_files(tmp_path, monkeypatch):
    """The last of the five sources (the owner's decision of 2026-12-11): the machine's stores in SOFTWARE, each
    user's in NTUSER.DAT, and a user's store files, each certificate's store named; an unreadable blob is said."""
    import sys
    from datetime import datetime
    from types import SimpleNamespace

    sys.path.insert(0, str(Path(__file__).parent / "blackbox"))
    from bb_builders import make_hive

    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    der_root = x509.load_pem_x509_certificate(_cert(root_key, "machine root")).public_bytes(serialization.Encoding.DER)
    sha1 = x509.load_pem_x509_certificate((Path(__file__).parent / "fixtures" / "crypto" / "sha1-signed.pem")
                                          .read_bytes()).public_bytes(serialization.Encoding.DER)
    p384 = ec.generate_private_key(ec.SECP384R1())
    der_user = x509.load_pem_x509_certificate(_cert(p384, "user cert")).public_bytes(serialization.Encoding.DER)
    t = datetime(2026, 1, 1)

    def store(certs: dict) -> dict:
        return {"time": t, "values": [], "subkeys": {"Certificates": {"time": t, "values": [], "subkeys": {
            thumb: {"time": t, "values": [("Blob", 3, blob)], "subkeys": {}} for thumb, blob in certs.items()}}}}

    software = make_hive(tmp_path / "SOFTWARE", {"Microsoft": {"time": t, "values": [], "subkeys": {
        "SystemCertificates": {"time": t, "values": [], "subkeys": {
            "ROOT": store({"AA11": _blob(der_root)}), "Disallowed": store({"BB22": _blob(sha1), "CC33": b"junk"})}},
        "Cryptography": {"time": t, "values": [], "subkeys": {"Services": {"time": t, "values": [], "subkeys": {
            "NTDS": {"time": t, "values": [], "subkeys": {"SystemCertificates": {"time": t, "values": [], "subkeys": {
                "My": store({"FF66": _blob(der_root)})}}}}}}}}}}},
        root_name="ROOT").read_bytes()
    ntuser = make_hive(tmp_path / "NTUSER.DAT", {"Software": {"time": t, "values": [], "subkeys": {
        "Microsoft": {"time": t, "values": [], "subkeys": {"SystemCertificates": {"time": t, "values": [],
                                                                                  "subkeys": {"My": store({"DD44": _blob(der_user)})}}}},
        "Policies": {"time": t, "values": [], "subkeys": {"Microsoft": {"time": t, "values": [], "subkeys": {
            "SystemCertificates": {"time": t, "values": [], "subkeys": {"Root": store({"AB77": _blob(der_user)})}}}}}}}}}).read_bytes()
    contents = {"/Windows/System32/config/SOFTWARE": software, "/Users/bob/NTUSER.DAT": ntuser, "/Windows/System32/config/DEFAULT": ntuser,
                "/Users/bob/AppData/Roaming/Microsoft/SystemCertificates/My/Certificates/EE55": _blob(der_user)}
    ix = _volume(tmp_path, monkeypatch, contents)
    rows, notes = cryptoinv.find(None, None, ix)
    certs = [r for r in rows if r["kind"] == "certificate"]
    by = {r["source"].replace(chr(92), "/").rsplit("/", 1)[-1]: r for r in certs}
    assert by["AA11"]["algorithm"] == "RSA" and by["AA11"]["detail"].startswith("store ROOT; subject CN=machine root")
    assert by["BB22"]["class"] == "broken now" and by["BB22"]["detail"].startswith("store Disallowed")
    assert by["CC33"]["class"] == "unknown" and "serialized certificate not read" in by["CC33"]["note"]
    assert by["DD44"]["algorithm"] == "EC secp384r1" and by["DD44"]["detail"].startswith("store My")
    assert by["EE55"]["source"].endswith("/My/Certificates/EE55") and by["EE55"]["detail"].startswith("store My")
    # a service's own store, an account's from Group Policy, and SYSTEM's own hive (the Windows audit of 2027-01-01)
    assert "Services" in by["FF66"]["source"] and by["FF66"]["detail"].startswith("store My")
    assert sorted(r["source"].split("/")[-1][:7] for r in certs if r["source"].endswith(("DD44", "AB77"))) == ["DEFAULT"] * 2 + ["NTUSER."] * 2
    assert cryptoinv.store_certificate(struct.pack("<III", 20, 1, 999)) is None       # a length past its end
    # the review of 8e89aa43: the per-hive cap ends the whole walk, said once (two stores, a cap of one)
    monkeypatch.setattr(cryptoinv, "MAX_STORE_CERTS", 1)
    rows, notes = cryptoinv.find(None, None, ix)
    assert sum("SOFTWARE: more than 1 certificates" in n for n in notes) == 1
    # and a row the inventory's own cap leaves out names no store on the row before it
    monkeypatch.setattr(cryptoinv, "MAX_STORE_CERTS", 20_000)
    inv = cryptoinv.Inventory(SimpleNamespace())
    inv.add("x", "certificate", "RSA", 2048, detail="the row before")
    monkeypatch.setattr(cryptoinv, "MAX_ROWS", 1)
    cryptoinv._store_entry(inv, "y", "Disallowed", _blob(der_root))
    assert inv.rows == [{"source": "x", "kind": "certificate", "algorithm": "RSA", "size": 2048,
                         "class": "quantum-vulnerable", "detail": "the row before", "note": None}]


def test_each_cipher_directive_is_read_by_its_own_syntax():
    """The engineering review's D-216 (2026-12-15): the first word of a cipher value was dropped wherever it held a
    space, so a quoted space-separated list lost its first suite (often the broken one); Apache's SSLOpenSSLConfCmd
    CipherString was not read; and any ssl_conf_command but Groups was read as suites."""
    from types import SimpleNamespace

    def found(text):
        inv = cryptoinv.Inventory(SimpleNamespace())
        cryptoinv._tls_file(inv, "/x.conf", text)
        return {r["algorithm"] for r in inv.rows if r["kind"].startswith("tls-config")}

    assert "RC4-SHA" in found('ssl_ciphers "RC4-SHA DES-CBC3-SHA";\n')                       # quoted, spaced
    assert "RC4-SHA" in found('SSLCipherSuite "RC4-SHA DES-CBC3-SHA"\n')
    assert "TLS_AES_128_GCM_SHA256" in found("SSLCipherSuite TLSv1.3 TLS_AES_128_GCM_SHA256\n")
    assert "TLSv1.3" not in found("SSLCipherSuite TLSv1.3 TLS_AES_128_GCM_SHA256\n")        # the protocol, dropped
    assert "RC4-SHA" in found('SSLOpenSSLConfCmd CipherString "RC4-SHA:ECDHE-RSA-AES128-GCM-SHA256"\n')
    assert "ServerPreference" not in found("ssl_conf_command Options ServerPreference;\n")   # not a cipher list


def test_an_empty_conf_command_value_is_skipped():
    """The engineering review's verdict on D-216 (2026-12-15): an empty quoted value (`ssl_conf_command "";`,
    `SSLOpenSSLConfCmd "";`) reached value.split(None, 1)[0] with nothing to split: IndexError, ending the file's read."""
    from types import SimpleNamespace

    for line in ('ssl_conf_command "";\n', 'SSLOpenSSLConfCmd ""\n', "ssl_ciphers '';\n", 'ssl_conf_command " ";\n',
                 "SSLOpenSSLConfCmd '\t'\n"):
        inv = cryptoinv.Inventory(SimpleNamespace())
        cryptoinv._tls_file(inv, "/x.conf", line + "ssl_ciphers RC4-SHA;\n")
        assert "RC4-SHA" in {r["algorithm"] for r in inv.rows}          # the next line still read
