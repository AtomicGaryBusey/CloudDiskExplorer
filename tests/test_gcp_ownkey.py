"""A reader VM's own private key (gcp.MAKE_KEY), and how this computer gets the certificate of it (gcp._published_certificate):
by Google's API and never by the tunnel. Google is a stand-in (test_gcp_made's); openssl and bash are real where they are."""

import base64
import os
import shutil
import ssl
import subprocess
import sys

import pytest

import gcpserver
from cdexp import gcp, gcp_reader, gcptls
from test_gcp_made import PROJECT, ZONE, cloud  # noqa: F401 (a fixture)

VM = "cdexp-snap-vm"


def _good(vm=VM, **changes) -> str:
    return gcpserver.as_published(gcpserver.make_certificate(vm, 8, **changes)[0])


@pytest.mark.skipif(sys.platform == "win32" or not shutil.which("openssl") or not shutil.which("bash"),
                    reason="the reader's start script needs bash and openssl, as on its VM")
def test_the_key_that_a_reader_makes_serves_and_its_certificate_is_taken(tmp_path):
    (tmp_path / "google-evidence").write_bytes(b"evidence" * 64)
    keys = tmp_path / "keys"

    def make():
        subprocess.run(["bash", "-c", "set -euo pipefail\n" + gcp.MAKE_KEY], check=True, timeout=60, stdin=subprocess.DEVNULL,
                       env={**os.environ, "KEYS": str(keys), "NAME": gcptls.name_of(VM), "DAYS": "2"})
        return (keys / "published").read_text(encoding="ascii")

    text = make()
    assert "\n" not in text and "PRIVATE" not in text
    certificate = gcptls.published(text, VM)
    assert ssl.PEM_cert_to_DER_cert(certificate) == base64.b64decode(text)
    assert os.stat(keys).st_mode & 0o777 == 0o700 and os.stat(keys / "key").st_mode & 0o777 == 0o600
    assert make() == text               # the script ran again on the same VM: the key that is trusted is still its own
    client, client_key = gcptls.make_client(8)
    (tmp_path / "client").write_text(client, encoding="ascii")
    tls = gcp_reader.tls_context(str(keys / "certificate"), str(keys / "key"), str(tmp_path / "client"))
    token = "t" * 43
    server = gcp_reader.make_server(str(tmp_path), 0, token, tls, host="127.0.0.1")
    import threading

    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        auth = gcp.ReaderAuth(gcptls.Reader(PROJECT, ZONE, VM, "1", token, certificate, client + client_key))
        url, headers = f"https://127.0.0.1:{server.server_address[1]}/disk/evidence", {"Range": "bytes=0-7"}
        nonce = auth.sign("GET", url, headers)
        with auth.session() as session:
            answer = session.get(url, headers=headers, timeout=10)
        auth.check(nonce, answer)
        assert answer.content == b"evidence"
    finally:
        gcpserver.stop(server)


def test_the_start_script_makes_the_key_and_gives_google_the_certificate_only():
    script = gcp.startup_script(VM, 30)
    assert gcp.MAKE_KEY in script and f"NAME={VM}.reader.cdexp.invalid DAYS=3\n" in script
    sent = [line for line in script.splitlines() if "-X PUT" in line]
    assert len(sent) == 1 and "@/run/cdexp-own/published" in sent[0] and '"$I/guest-attributes/cdexp/certificate"' in sent[0]
    assert script.index("systemd-run") < script.index("-X PUT")         # what is published is served
    # in memory only: a VM that starts again, perhaps from the evidence, cannot pass for the reader
    assert "\nKEYS=/run/cdexp-own " in script and "/var/lib" not in script and "kernel.panic=0" in script


def _changed():
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID

    return {
        "not-base64": ("***", "not a reader's certificate"), "no-certificate": (base64.b64encode(b"x" * 300).decode(), "not a reader's"),
        "empty": ("", "not a reader's"), "long": ("A" * 5000, "too long"),
        "another-reader": (_good("cdexp-other-vm"), "another name"),
        "two-names": (_good(name=[gcptls.name_of(VM), "x.invalid"]), "another name"),
        "another-curve": (_good(curve=ec.SECP384R1()), "another kind"), "an-authority": (_good(ca=True), "another use"),
        "a-client": (_good(use=ExtendedKeyUsageOID.CLIENT_AUTH), "another use"),
        "another-signer": (_good(signer=ec.generate_private_key(ec.SECP256R1())), "signature"),
        "ended": (gcpserver.as_published(gcpserver.make_certificate(VM, -1)[0]), "it ended at"),
    }


CHANGED = _changed()


@pytest.mark.parametrize("which", CHANGED)
def test_a_certificate_that_no_reader_makes_is_refused(which):
    text, why = CHANGED[which]
    with pytest.raises(ValueError, match=why) as caught:
        gcptls.published(text, VM)
    assert not isinstance(caught.value, gcptls.NotYet)
    assert gcptls.published(_good() + "\n", VM).startswith("-----BEGIN CERTIFICATE-----")


def _left(cloud) -> list:           # noqa: F811
    return [t["kind"] for t in cloud.things if t["kind"] != "firewall-rules"]


def test_nothing_of_a_start_stays_in_the_temporary_folder(cloud, monkeypatch, tmp_path):         # noqa: F811
    """The folder with the token went, and the empty one around it stayed: 977 of them on one machine (the Linux engineer)."""
    import tempfile

    (tmp_path / "t").mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "t"))
    cloud.published = _good
    assert gcp.start_reader("snap", ZONE, PROJECT, "token")["vm"]
    assert list((tmp_path / "t").iterdir()) == []


def test_it_is_waited_for(cloud):   # noqa: F811
    """There is none until the VM has started; and this computer's clock can be a little behind Google's."""
    given, text = [], []

    def published(vm):
        text[:] = text or [_good(vm)]
        given.append(vm)
        return [gcp.GcpError("The resource 'cdexp/certificate' of type 'Guest Attribute' was not found."), [],
                _good(vm, begins=0.05), text[0]][len(given) - 1]
    cloud.published, said = published, []
    made = gcp.start_reader("snap", ZONE, PROJECT, "token", said.append)
    assert len(given) == 4 and made["certificate"] == gcptls.published(text[0], made["vm"])
    assert sum("make its key" in s for s in said) == 1


@pytest.mark.parametrize("answer, why", [
    (lambda vm: gcp.GcpError("Required 'compute.instances.getGuestAttributes' permission"), "cannot be read .*disableGuestAttributesAccess"),
    (lambda vm: _good("cdexp-other-vm"), "is not used: it is for another name"),
    (lambda vm: [{"namespace": "cdexp", "key": "certificate", "value": _good(vm)}] * 2, "not understood"),
    (lambda vm: [{"namespace": "other", "key": "certificate", "value": _good(vm)}], "not understood"),
    (lambda vm: [{"namespace": "cdexp", "key": "certificate", "value": None}], "not understood"),
    (lambda vm: {"value": _good(vm)}, "not understood"),
], ids=["no-permission", "another-reader", "two", "another-place", "no-value", "another-form"])
def test_a_reader_whose_certificate_is_not_had_is_deleted(cloud, answer, why):      # noqa: F811
    cloud.published = answer
    with pytest.raises(gcp.GcpError, match=why):
        gcp.start_reader("snap", ZONE, PROJECT, "token")
    assert _left(cloud) == [] and len(cloud.deleted) == 1          # the VM: no disk was made for it yet


@pytest.mark.parametrize("answer, why", [(lambda vm: [], "in 0 s: it has published none"),
                                         (lambda vm: _good(vm, begins=2), "in 0 s: it begins at .* set the clock right")])
def test_it_is_not_waited_for_without_end(cloud, monkeypatch, answer, why):         # noqa: F811
    monkeypatch.setattr(gcp, "CERTIFICATE_WAIT", 0.05)
    monkeypatch.setattr(gcp, "CERTIFICATE_AGAIN", 0.02)
    cloud.published = answer
    with pytest.raises(gcp.GcpError, match=why):
        gcp.start_reader("snap", ZONE, PROJECT, "token")
    assert _left(cloud) == []


def test_a_look_that_hangs_is_stopped_and_done_again_within_the_wait(cloud, monkeypatch):         # noqa: F811
    """One look could take gcloud's half hour (Codex)."""
    real, given = gcp.gcloud, []

    def gcloud(*args, timeout=None, **options):
        if "get-guest-attributes" in args or (given and args[1:3] == ("instances", "list")):
            given.append(timeout)
            if len(given) == 1:
                raise gcp.NoAnswer("gave no answer")
        return real(*args, timeout=timeout, **options)
    monkeypatch.setattr(gcp, "gcloud", gcloud)
    monkeypatch.setattr(gcp, "CERTIFICATE_WAIT", 40.0)
    monkeypatch.setattr(gcp, "CERTIFICATE_AGAIN", 0.02)
    cloud.published = _good
    assert gcp.start_reader("snap", ZONE, PROJECT, "token")["certificate"]
    assert len(given) >= 3 and all(0 < each <= 40 for each in given[:2]) and given[2] == gcp.CERTIFICATE_CALL


def test_looks_that_all_hang_end_with_the_wait(cloud, monkeypatch):         # noqa: F811
    real = gcp.gcloud

    def never(*args, timeout=None, **options):
        if "get-guest-attributes" in args:
            raise gcp.NoAnswer("gave no answer")
        return real(*args, timeout=timeout, **options)
    monkeypatch.setattr(gcp, "gcloud", never)
    monkeypatch.setattr(gcp, "CERTIFICATE_WAIT", 0.05)
    with pytest.raises(gcp.GcpError, match="in 0 s: gave no answer"):
        gcp.start_reader("snap", ZONE, PROJECT, "token")


def test_a_call_has_the_time_it_is_given(monkeypatch):
    import subprocess

    from cdexp import winpath

    given = []

    def run(command, **options):
        given.append(options["timeout"])
        raise subprocess.TimeoutExpired(command, options["timeout"])
    monkeypatch.setattr(winpath, "cli_command", lambda name: ["gcloud"])
    monkeypatch.setattr(gcp.subprocess, "run", run)
    with pytest.raises(gcp.NoAnswer, match="no answer in 7 seconds"):
        gcp.gcloud("compute", "x", "list", timeout=7)
    with pytest.raises(gcp.NoAnswer, match="no answer in 30 minutes"):
        gcp.gcloud("compute", "x", "list")
    assert given == [7, gcp.CLI_TIMEOUT]


def test_one_who_stops_the_wait_leaves_no_vm(cloud):                                # noqa: F811
    def stopped(vm):
        raise KeyboardInterrupt
    cloud.published = stopped
    with pytest.raises(KeyboardInterrupt):
        gcp.start_reader("snap", ZONE, PROJECT, "token")
    assert _left(cloud) == []


def test_a_certificate_of_a_vm_put_in_the_readers_place_is_not_used(cloud):         # noqa: F811
    """Guest attributes are asked for by the VM's name."""
    others = []

    def published(vm):
        cloud.things.remove(next(t for t in cloud.things if t["name"] == vm))
        others.append(cloud.add("instances", vm, ZONE))
        return _good(vm)
    cloud.published = published
    with pytest.raises(gcp.GcpError, match="not shown to be of the reader VM .* made here"):
        gcp.start_reader("snap", ZONE, PROJECT, "token")
    assert others[0] in cloud.things and others[0]["id"] not in cloud.deleted
