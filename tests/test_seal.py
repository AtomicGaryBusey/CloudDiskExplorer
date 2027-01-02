"""Evidence seals (cdexp/seal.py; docs/design/evidence-seal-*.md, the owner's decisions of 2026-12-11): a key pair of
ML-DSA-87 and Ed25519 in a passphrase-encrypted file; a seal of an export manifest, a custody record or the case
record, both signatures over one canonical statement; verified offline against fingerprints given apart from it.
Each way a seal can fail is tried: a changed subject, a changed statement, a stripped or swapped signature, an
untrusted key, a seal moved beside another file, a wrong passphrase."""

import base64
import json
import shutil

import pytest

from cdexp import case, cli, seal

PASS = "correct horse battery"


def run(capsys, *argv):
    cli.main(list(map(str, argv)))
    return capsys.readouterr()


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


@pytest.fixture
def exported(env, capsys, fat_image):
    run(capsys, "add", "t", fat_image)
    run(capsys, "cp", "t", "/", "-r", "-o", env / "out")
    made = seal.make_key(env / "config", PASS)
    return env / "out" / "cdexp-manifest.csv", made["fingerprints"]


def test_a_manifest_sealed_verifies_and_every_change_fails_it(exported, env):
    manifest, trusted = exported
    path = seal.seal(env / "config", manifest, PASS)
    assert path.name == "cdexp-manifest.csv.seal.json"
    result = seal.verify(path, trusted)
    assert result["ok"], result["checks"]
    body = result["statement"]
    assert body["kind"] == "export-manifest" and body["subject"]["name"] == "cdexp-manifest.csv"
    assert body["counts"]["rows"] > 0 and len(body["subject"]["sha384"]) == 96
    assert body["clock"] == "this computer's clock: not attested" and body["signers"] == trusted
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert len(base64.b64decode(saved["signatures"]["ml-dsa-87"])) == 4627

    def broken(change) -> list:
        data = json.loads(path.read_text(encoding="utf-8"))
        change(data)
        other = path.with_name("x")
        other.mkdir(exist_ok=True)
        shutil.copy(manifest, other / manifest.name)
        (other / path.name).write_text(json.dumps(data), encoding="utf-8")
        return [w for w, held, _ in seal.verify(other / path.name, trusted)["checks"] if not held]

    assert broken(lambda d: d["statement"]["counts"].update(rows=1)) == [
        "the ML-DSA-87 signature holds", "the Ed25519 signature holds"]
    assert broken(lambda d: d["signatures"].update({"ml-dsa-87": ""})) == ["the ML-DSA-87 signature holds"]
    assert broken(lambda d: d["signatures"].pop("ed25519")) == ["the Ed25519 signature holds"]
    other_key = seal.fingerprint("ed25519", bytes(32))
    assert "both keys are trusted" in [w for w, held, _ in seal.verify(path, [trusted[0], other_key])["checks"]
                                       if not held]
    with manifest.open("a", encoding="utf-8") as f:            # the subject changed after sealing
        f.write("one more row\n")
    result = seal.verify(path, trusted)
    failed = [w for w, held, _ in result["checks"] if not held]
    assert failed == ["the subject's size, SHA-256 and SHA-384 are as sealed"] and result["ok"] is False


def test_a_seal_beside_another_file_or_for_a_path_fails(exported, env):
    manifest, trusted = exported
    path = seal.seal(env / "config", manifest, PASS)
    moved = path.with_name("other.csv.seal.json")
    path.rename(moved)
    assert "its subject is the file beside it" in [w for w, h, _ in seal.verify(moved, trusted)["checks"] if not h]


def test_the_key_needs_its_passphrase_and_neither_key_nor_seal_is_replaced(exported, env):
    manifest, trusted = exported
    with pytest.raises(seal.SealError, match="does not open the seal key"):
        seal.seal(env / "config", manifest, "wrong passphrase!")
    with pytest.raises(seal.SealError, match="a seal key is never replaced"):
        seal.make_key(env / "config", PASS)
    with pytest.raises(seal.SealError, match="at least 12 characters"):
        seal.make_key(env / "config2", "short")
    first = seal.seal(env / "config", manifest, PASS)
    again = seal.seal(env / "config", manifest, PASS)     # a later seal of the same file: a new name, never over one
    assert first.name == "cdexp-manifest.csv.seal.json" and again.name.startswith("cdexp-manifest.csv.seal-2")
    assert seal.verify(again, trusted)["ok"] and first.exists()
    key = json.loads((env / "config" / seal.KEY_FILE).read_text(encoding="utf-8"))
    assert PASS not in json.dumps(key) and "secret" in key and seal.read_public(env / "config")["fingerprints"] == trusted
    key["public"]["ed25519"] = base64.b64encode(bytes(32)).decode()   # a swapped public key: the AEAD's header fails
    (env / "config" / seal.KEY_FILE).write_text(json.dumps(key), encoding="utf-8")
    with pytest.raises(seal.SealError, match="does not open the seal key"):
        seal.seal(env / "config", manifest, PASS)


def test_the_case_record_is_sealed_at_a_checkpoint_and_a_stranger_file_is_refused(env):
    seal.make_key(env / "config", PASS)
    folder = env / "case"
    folder.mkdir()
    case.append(folder, {"event": "test", "at": None}, stamp="at")
    record = folder / case.RECORD
    path = seal.seal(env / "config", record, PASS)
    body = seal.verify(path, seal.read_public(env / "config")["fingerprints"])["statement"]
    assert body["kind"] == "case-checkpoint" and body["counts"]["lines"] == 1
    assert body["counts"]["last_hash"] == case.verify(folder)["last_hash"]
    stranger = env / "notes.txt"
    stranger.write_text("hello", encoding="utf-8")
    with pytest.raises(seal.SealError, match="not an export manifest, a custody record or the case record"):
        seal.seal(env / "config", stranger, PASS)


def test_the_cli_seals_and_verifies_with_the_passphrase_on_standard_input(exported, env, capsys, monkeypatch):
    import io

    manifest, trusted = exported
    monkeypatch.setattr("sys.stdin", io.StringIO(PASS + "\n"))
    out = run(capsys, "seal", "file", manifest, "--passphrase-stdin").out
    assert out.strip().endswith("cdexp-manifest.csv.seal.json")
    said = run(capsys, "seal", "verify", out.strip(), "--trust", ",".join(trusted)).out
    assert said.splitlines()[-1] == "the seal holds" and "NOT" not in said
    with pytest.raises(SystemExit) as stop:
        cli.main(["seal", "verify", out.strip(), "--trust", trusted[0]])
    assert stop.value.code == 1 and "the seal does NOT hold" in capsys.readouterr().out
    assert run(capsys, "seal", "fingerprints").out.split() == trusted


def test_seal_on_cp_asks_first_and_seals_the_manifest_and_case_close_seals_the_record(env, capsys, monkeypatch,
                                                                                       fat_image):
    """--seal on cp (and collect, preserve) and case close: the passphrase asked for and checked before the work, the
    file sealed when it is written. A wrong passphrase stops cp before anything is exported."""
    import io

    trusted = seal.make_key(env / "config", PASS)["fingerprints"]
    run(capsys, "add", "t", fat_image)
    monkeypatch.setattr("sys.stdin", io.StringIO("not the passphrase\n"))
    with pytest.raises(SystemExit, match="does not open the seal key"):
        cli.main(["cp", "t", "/", "-r", "-o", str(env / "wrong"), "--seal", "--passphrase-stdin"])
    assert not (env / "wrong").exists()
    monkeypatch.setattr("sys.stdin", io.StringIO(PASS + "\n"))
    out = run(capsys, "cp", "t", "/", "-r", "-o", env / "out", "--seal", "--passphrase-stdin").out
    sealed = env / "out" / "cdexp-manifest.csv.seal.json"
    assert f"sealed    {sealed}" in out and seal.verify(sealed, trusted)["ok"]
    run(capsys, "case", "open", env / "case")
    monkeypatch.setattr("sys.stdin", io.StringIO(PASS + "\n"))
    run(capsys, "case", "close", "--seal", "--passphrase-stdin")
    result = seal.verify(env / "case" / (case.RECORD + seal.SUFFIX), trusted)
    assert result["ok"] and result["statement"]["kind"] == "case-checkpoint"


def test_a_file_in_the_seals_place_stops_sealing_and_an_export_never_takes_a_seals_name(exported, env, tmp_path):
    """The commit review of 871375ec: a file from the evidence named cdexp-manifest.csv.seal.json, exported to the
    folder's top, took the seal's name, and the seal stepped round it to a time-stamped one. Now an export renames
    such a file, and sealing stops when the seal's place holds anything but an earlier seal of this key."""
    from cdexp import files

    manifest, trusted = exported
    squat = manifest.with_name(manifest.name + seal.SUFFIX)
    squat.write_text('{"statement": {"signers": ["someone else"]}}', encoding="utf-8")
    with pytest.raises(seal.SealError, match="is not an earlier seal by this key"):
        seal.seal(env / "config", manifest, PASS)
    squat.write_text("not json at all", encoding="utf-8")
    with pytest.raises(seal.SealError, match="is not an earlier seal by this key"):
        seal.seal(env / "config", manifest, PASS)
    squat.unlink()
    seal.seal(env / "config", manifest, PASS)                       # this key's own: a later seal steps round it
    assert seal.seal(env / "config", manifest, PASS).name.startswith("cdexp-manifest.csv.seal-")
    out = tmp_path / "fresh"
    out.mkdir()
    why: list = []
    for name in ("cdexp-manifest.csv.seal.json", "CDEXP-MANIFEST.CSV.SEAL-20261211T000000Z.json"):
        placed = files.safe_destination(out, {"path": "/" + name, "deleted": 0, "ref": 7}, set(), why=why)
        assert placed.name != name and not files.SEAL_NAME.fullmatch(placed.name)
    assert any("is the name of the manifest's seal" in w for w in why)
    deeper = files.safe_destination(out, {"path": "/sub/cdexp-manifest.csv.seal.json", "deleted": 0, "ref": 8}, set())
    assert deeper.name == "cdexp-manifest.csv.seal.json"              # only the folder's top holds the seal
    under = files.safe_destination(out, {"path": "/cdexp-manifest.csv.seal.json/x.txt", "deleted": 0, "ref": 9}, set(),
                                   why=why)
    assert under.parent.name == "cdexp-manifest.csv.seal.json (folder)" and under.name == "x.txt"   # a folder too
    long = "cdexp-manifest.csv.seal-" + "a" * (255 - len("cdexp-manifest.csv.seal-.json")) + ".json"
    assert len(long) == 255 and files.SEAL_NAME.fullmatch(long)
    fitted = files.safe_destination(out, {"path": f"/{long}/y.txt", "deleted": 0, "ref": 10}, set()).parent.name
    assert len(fitted.encode()) <= 255 and not files.SEAL_NAME.fullmatch(fitted) and fitted.endswith(" (folder)")


def test_a_timestamp_only_when_asked_from_a_named_service_and_checked_by_verify(exported, env, monkeypatch, capsys):
    """The owner's decisions (2026-12-11): no timestamp service by default, a timestamp only with --timestamp. A seal's
    timestamp covers its two signatures; verify checks it as tsp.verify_token does (OpenSSL's test TSA's reply). With
    no service named, or none answering, nothing is sealed."""
    from pathlib import Path

    from cryptography import x509

    from cdexp import tsp

    fixtures = Path(__file__).parent / "fixtures" / "tsa"
    manifest, trusted = exported
    assert seal.timestamp_service(env / "config") is None
    with pytest.raises(seal.SealError, match="no timestamp service is named"):
        seal.seal(env / "config", manifest, PASS, timestamp=True)
    with pytest.raises(seal.SealError, match="https://"):
        seal.set_timestamp_service(env / "config", "ftp://tsa.example")
    assert run(capsys, "seal", "tsa", "https://tsa.example/rfc3161").out.strip() == "https://tsa.example/rfc3161"

    def refused(url, digest):
        raise tsp.TspError("the timestamp service did not answer: ConnectionError")
    monkeypatch.setattr(tsp, "ask", refused)
    with pytest.raises(seal.SealError, match="no timestamp, so no seal"):
        seal.seal(env / "config", manifest, PASS, timestamp=True)
    assert not manifest.with_name(manifest.name + seal.SUFFIX).exists()
    request = (fixtures / "request.tsq").read_bytes()
    _, cs, ce, _ = tsp._tlv(request)
    kids = tsp._children(request, cs, ce)
    nonce = int.from_bytes(request[kids[2][1]:kids[2][2]], "big")
    digest = bytes.fromhex((fixtures / "digest.txt").read_text(encoding="utf-8").strip())
    asked: list = []
    monkeypatch.setattr(tsp, "ask", lambda url, d: asked.append((url, d)) or (
        tsp.token_of((fixtures / "reply-rsa.tsr").read_bytes()), nonce))
    path = seal.seal(env / "config", manifest, PASS, timestamp=True)
    sent = asked[0][1]
    assert asked[0][0] == "https://tsa.example/rfc3161" and sent == seal.timestamp_digest(
        json.loads(path.read_text(encoding="utf-8"))["signatures"]) and len(sent) == 48
    # the test TSA's token is for its own digest, not this seal's: verify says the timestamp's digest is not the seal's
    result = seal.verify(path, trusted)
    assert not result["ok"] and [w for w, h, _ in result["checks"] if h is False] == [
        "timestamp: its digest is the seal's (SHA-384)"]
    monkeypatch.setattr(seal, "timestamp_digest", lambda sigs: digest)     # as if the TSA had been asked for this one
    root = x509.load_pem_x509_certificate((fixtures / "ca.pem").read_bytes())
    result = seal.verify(path, trusted, [root])
    assert result["ok"], result["checks"]
    assert result["timestamp"]["authority"] == "CN=cdexp test TSA rsa" and result["timestamp"]["established"] is True
    # without roots the seal holds, but its time is only claimed: said so, not printed as established
    unrooted = seal.verify(path, trusted)
    assert unrooted["ok"] and unrooted["timestamp"]["established"] is False
    said = run(capsys, "seal", "verify", path, "--trust", ",".join(trusted)).out
    assert "timestamp NOT established" in said and "\ntimestamp 2" not in said
    assert run(capsys, "seal", "tsa", "--clear").out.strip().startswith("no timestamp service")


def test_a_statement_cannot_make_a_timestamp_look_established(exported, env, capsys):
    """The commit review of dc9598d8: verify's timestamp findings went into the statement it returned, so a seal
    whose statement carried timestamp_* fields printed an established timestamp it never had. The findings are now
    kept apart, and a statement with fields the format does not have fails its first check."""
    manifest, trusted = exported
    path = seal.seal(env / "config", manifest, PASS)
    result = seal.verify(path, trusted)
    assert result["timestamp"] == {"present": False, "established": False, "time": None, "authority": None}
    path.unlink()
    real = seal.statement          # a signer whose statement carries those fields: its signatures hold
    import cdexp.seal as module
    module.statement = lambda p: dict(real(p), timestamp_established=1, timestamp_time="2000-01-01T00:00:00Z")
    try:
        path = seal.seal(env / "config", manifest, PASS)
    finally:
        module.statement = real
    forged = seal.verify(path, trusted)
    held = {w: h for w, h, _ in forged["checks"]}
    assert held["the ML-DSA-87 signature holds"] and held["the Ed25519 signature holds"]
    assert not forged["ok"] and forged["timestamp"]["present"] is False
    assert "fields this format does not have" in forged["checks"][0][2]
    with pytest.raises(SystemExit):
        cli.main(["seal", "verify", str(path), "--trust", ",".join(trusted)])
    assert "timestamp 2000" not in capsys.readouterr().out


def test_timestamp_with_seal_on_cp_and_case_close(env, capsys, monkeypatch, fat_image):
    """The owner's decision (2026-12-12): --timestamp beside --seal on cp, collect, the preserve commands and case
    close, with seal file's rules. It needs --seal; with no service named the command stops before any work; the
    seal carries the timestamp; with none coming back nothing is sealed, and the work done is kept and said unsealed."""
    import io

    from cdexp import tsp

    seal.make_key(env / "config", PASS)
    run(capsys, "add", "t", fat_image)
    with pytest.raises(SystemExit, match="give it with --seal"):
        cli.main(["cp", "t", "/", "-r", "-o", str(env / "a"), "--timestamp"])
    with pytest.raises(SystemExit, match="no timestamp service is named"):
        cli.main(["cp", "t", "/", "-r", "-o", str(env / "a"), "--seal", "--timestamp", "--passphrase-stdin"])
    assert not (env / "a").exists()                                 # stopped before anything was exported
    run(capsys, "seal", "tsa", "https://tsa.example/rfc3161")
    asked: list = []
    monkeypatch.setattr(tsp, "ask", lambda url, digest: asked.append(url) or (b"token", 7))
    monkeypatch.setattr("sys.stdin", io.StringIO(PASS + "\n"))
    run(capsys, "cp", "t", "/", "-r", "-o", env / "b", "--seal", "--timestamp", "--passphrase-stdin")
    sealed = json.loads((env / "b" / ("cdexp-manifest.csv" + seal.SUFFIX)).read_text(encoding="utf-8"))
    assert asked == ["https://tsa.example/rfc3161"] and sealed["timestamp"]["nonce"] == "7"
    monkeypatch.setattr("sys.stdin", io.StringIO(PASS + "\n"))
    run(capsys, "cp", "t", "/", "-r", "-o", env / "c", "--seal", "--passphrase-stdin")
    assert "timestamp" not in json.loads((env / "c" / ("cdexp-manifest.csv" + seal.SUFFIX)).read_text(encoding="utf-8"))

    def refused(url, digest):
        raise tsp.TspError("the timestamp service did not answer: ConnectionError")
    monkeypatch.setattr(tsp, "ask", refused)
    monkeypatch.setattr("sys.stdin", io.StringIO(PASS + "\n"))
    with pytest.raises(SystemExit, match="is written but NOT sealed"):
        cli.main(["cp", "t", "/", "-r", "-o", str(env / "d"), "--seal", "--timestamp", "--passphrase-stdin"])
    assert (env / "d" / "cdexp-manifest.csv").exists()
    assert not (env / "d" / ("cdexp-manifest.csv" + seal.SUFFIX)).exists()
    monkeypatch.setattr(tsp, "ask", lambda url, digest: (b"token", 9))
    run(capsys, "case", "open", env / "case")
    monkeypatch.setattr("sys.stdin", io.StringIO(PASS + "\n"))
    run(capsys, "case", "close", "--seal", "--timestamp", "--passphrase-stdin")
    assert json.loads((env / "case" / (case.RECORD + seal.SUFFIX)).read_text(encoding="utf-8"))["timestamp"]["nonce"] == "9"


def test_a_crafted_seal_does_not_hold_and_never_raises(exported, env):
    """The engineering review's D-203 (2026-12-15): a seal file shaped otherwise raised (AttributeError for a list in
    the statement's or the keys' place, ValueError for a subject with no name, IndexError for a timestamp token cut
    short) where it should only fail to hold. Each now gives a verdict: ok False, the failed check named."""
    manifest, trusted = exported
    good = json.loads(seal.seal(env / "config", manifest, PASS).read_text(encoding="utf-8"))
    # a CMS SignedData well formed outside, its TSTInfo one field long: the outer parse passes, the TSTInfo's fields
    # are read past their end
    deep = bytes.fromhex("303306092a864886f70d010702a026302402010331003016060b2a864886f70d0109100104a0070405300302010131"
                         "053003020101")
    short = base64.b64encode(deep).decode()
    cases = {"statement": [1, 2], "public_keys": [], "signatures": "x",
             "subject": {**good["statement"], "subject": {}},
             "timestamp": {"token": short, "nonce": "1"}, "timestamp-list": [1],
             "public_keys-bad": {"ml-dsa-87": "not base64 at all!", "ed25519": 7}}
    for what, value in cases.items():
        crafted = dict(good)
        if what == "subject":
            crafted["statement"] = value
        elif what == "timestamp-list":
            crafted["timestamp"] = value
        elif what == "public_keys-bad":
            crafted["public_keys"] = value
        else:
            crafted[what] = value
        path = env / "out" / f"cdexp-manifest.csv.{what}.seal.json"
        path.write_text(json.dumps(crafted), encoding="utf-8")
        result = seal.verify(path, trusted)
        failed = [w for w, held, _ in result["checks"] if held is False]
        assert not result["ok"] and failed, (what, result["checks"])



def test_a_timestamp_token_cut_short_inside_is_a_failed_check():
    """D-203: tsp.verify_token read the TSTInfo's and signer info's fields outside its guard, so a token well formed
    outside raised IndexError. Now that is a check that fails."""
    from cdexp import tsp

    deep = bytes.fromhex("303306092a864886f70d010702a026302402010331003016060b2a864886f70d0109100104a0070405300302010131"
                         "053003020101")
    result = tsp.verify_token(deep, b"x" * 48, 1, None)
    assert result["ok"] is False and ("its TSTInfo and signer info parse", False) in [c[:2] for c in result["checks"]]
