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
    saved = json.loads(path.read_text())
    assert len(base64.b64decode(saved["signatures"]["ml-dsa-87"])) == 4627

    def broken(change) -> list:
        data = json.loads(path.read_text())
        change(data)
        other = path.with_name("x")
        other.mkdir(exist_ok=True)
        shutil.copy(manifest, other / manifest.name)
        (other / path.name).write_text(json.dumps(data))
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
    key = json.loads((env / "config" / seal.KEY_FILE).read_text())
    assert PASS not in json.dumps(key) and "secret" in key and seal.read_public(env / "config")["fingerprints"] == trusted
    key["public"]["ed25519"] = base64.b64encode(bytes(32)).decode()   # a swapped public key: the AEAD's header fails
    (env / "config" / seal.KEY_FILE).write_text(json.dumps(key))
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
    stranger.write_text("hello")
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
