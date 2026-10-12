"""NTFS metadata that the native NT API sets and Explorer never shows (undocumented.ntinternals.net).

tests/fixtures/ntfs-meta.img.gz is built by tests/fixtures/make-ntfs-meta.sh (ntfs-3g):
extended attributes (NtSetEaFile) on a file and a directory, an object ID with birth IDs
(FSCTL_SET_OBJECT_ID), hand-set 8.3 names (FileShortNameInformation), an owner
(NtSetSecurityObject), and file slack left by shrinking a file. ntfs-meta.json is the ground truth.
TxF, which ntfs-3g can't create, is checked on a synthetic MFT record.
"""

import csv
import gzip
import json
import random
import shutil
import struct
import threading
from pathlib import Path

import pytest

from cdexp import cli, mftfast, ntfsmeta

FIX = Path(__file__).parent / "fixtures"
TRUTH = json.loads((FIX / "ntfs-meta.json").read_text())


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    path = tmp_path_factory.mktemp("meta") / "ntfs-meta.img"
    with gzip.open(FIX / "ntfs-meta.img.gz") as src, open(path, "wb") as dst:
        shutil.copyfileobj(src, dst)
    return path


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def stat(capsys, image, path) -> str:
    cli.main(["stat", str(image), path])
    return capsys.readouterr().out


def test_extended_attributes_are_listed(env, image, capsys):
    for path, eas in TRUTH["ea"].items():
        out = stat(capsys, image, path)
        assert f"extended attributes  {len(eas)} in" in out
        for name in eas:
            assert f"EA {name}" in out
    assert "NEED_EA: MZ..payload hidden" in stat(capsys, image, "/ea.txt")


def test_extended_attributes_are_exported(env, image):
    out = env / "out"
    cli.main(["cp", str(image), "/", "-r", "-o", str(out)])
    for path, want in TRUTH["ea"].items():
        eas, problem = ntfsmeta.parse_eas((out / f"{path.lstrip('/')}[$EA]").read_bytes())
        assert problem is None
        assert {ea["name"]: ea["value"].hex() for ea in eas} == want
    with open(out / "cdexp-manifest.csv", newline="") as f:
        rows = {row["path"]: row for row in csv.DictReader(f)}
    assert "PAYLOAD.BIN" in rows["/ea.txt::$EA"]["notes"]
    out2 = env / "out2"
    cli.main(["cp", str(image), "/", "-r", "--no-streams", "-o", str(out2)])
    assert not list(out2.glob("*[$EA]"))


def test_object_and_birth_ids(env, image, capsys):
    out = stat(capsys, image, "/objid.txt")
    want = TRUTH["object_id"]["/objid.txt"]
    assert f"object id            {want['object_id']}" in out
    assert f"birth volume id      {want['birth_volume_id']}" in out
    assert f"on node {want['node']}" in out and "made 2024-06-15" in out


def test_short_names(env, image, capsys):
    for path, (short, generated) in TRUTH["short"].items():
        out = stat(capsys, image, path)
        assert f"8.3 short name       {short}" in out
        assert ("not derived from the long name" in out) == (not generated)


def test_owner(env, image, capsys):
    out = stat(capsys, image, "/owned.txt")
    assert f"owner                {TRUTH['owner']['/owned.txt']}" in out
    assert "group                S-1-5-32-545 (BUILTIN\\Users)" in out


def test_listing_markers_and_find_filters(env, image, capsys):
    cli.main(["ls", str(image), "/", "-l"])
    out = capsys.readouterr().out
    assert "ea.txt  [EA PAYLOAD.BIN]" in out and "eadir  [EA CONFIG]" in out and "invoice.pdf  [8.3 EVIL~1.EXE?]" in out
    expected = {"ea": {"/ea.txt", "/eadir"}, "unusual-ea": {"/ea.txt", "/eadir"}, "object-id": {"/objid.txt"},
                "odd-short-name": {"/invoice.pdf"},
                "short-name": {"/invoice.pdf", "/Long File Name.txt"}, "txf": set()}
    for name, paths in expected.items():
        cli.main(["find", str(image), "*", "--with", name])
        found = {line.split(None, 2)[2] for line in capsys.readouterr().out.splitlines()}
        assert found == paths, name


def test_file_slack(env, image, capfdbinary):
    cli.main(["cat", str(image), "/slack.bin", "--slack"])
    out = capfdbinary.readouterr()
    assert out.out == b"S" * (8192 - TRUTH["slack"]["/slack.bin"]["size"])
    with pytest.raises(SystemExit, match="resident"):
        cli.main(["cat", str(image), "/ea.txt", "--slack"])


def _ea(name: bytes, value: bytes, flags: int = 0, next_offset: int | None = None) -> bytes:
    body = struct.pack("<BBH", flags, len(name), len(value)) + name + b"\0" + value
    size = 4 + len(body)
    pad = (-size) % 4
    return struct.pack("<I", size + pad if next_offset is None else next_offset) + body + b"\0" * pad


def test_ea_parser_forms_and_hostile_input():
    disk_form = _ea(b"A", b"1") + _ea(b"B", b"22")
    api_form = _ea(b"A", b"1") + _ea(b"B", b"22", next_offset=0)
    for raw in (disk_form, api_form):
        eas, problem = ntfsmeta.parse_eas(raw)
        assert [(e["name"], e["value"]) for e in eas] == [("A", b"1"), ("B", b"22")] and problem is None
    eas, problem = ntfsmeta.parse_eas(disk_form[:-3])
    assert len(eas) == 1 and "past the end" in problem
    eas, problem = ntfsmeta.parse_eas(_ea(b"A", b"1", next_offset=2))
    assert "bad next-entry offset" in problem
    rng = random.Random(1)
    for _ in range(2000):  # never raises, never loops
        ntfsmeta.parse_eas(bytes(rng.randrange(256) for _ in range(rng.randrange(64))))


def test_generated_short_name_heuristic():
    g = ntfsmeta.generated_short_name
    assert g("Program Files", "PROGRA~1") and g("Long File Name.docx", "LONGFI~1.DOC")
    assert g("verylongname.txt", "VE12AB~5.TXT") and g("abc.txt", "ABC.TXT")
    assert g("Package_914_for_KB5006672~31bf3856ad364e35~amd64~~10.0.1.5.cat", "860CD1~1.CAT")
    assert g("copilot_overlay_strings_pt-PT.pak.DATA", "CO6EC5~1.PAK") and g("Analytics.DATA", "ANALYT~1")
    assert g("Ã¼nÃ¯cÃ¸dÃ©-å\x90\x8då‰\x8d.txt", "NCD-~1.TXT")
    assert g("0.status", "0F080~1.STA") and g("L.aharmon", "L4EBE~1.AHA") and g("2.html", "25922~1.HTM")
    assert not g("invoice.pdf", "EVIL~1.EXE") and not g("report.docx", "REPORT~1.EXE")


def _record(*attrs: bytes) -> bytes:
    """A 1024-byte MFT record holding `attrs`, with a valid update sequence array."""
    rec = bytearray(1024)
    body = b"".join(attrs) + b"\xff\xff\xff\xff"
    struct.pack_into("<4sHHQHHHHIIQH", rec, 0, b"FILE", 0x30, 3, 0, 1, 1, 0x38, 1, 0x38 + len(body), 1024, 0, 0)
    rec[0x38 : 0x38 + len(body)] = body
    struct.pack_into("<HHH", rec, 0x30, 1, 0, 0)
    rec[510:512] = rec[1022:1024] = b"\x01\x00"
    return bytes(rec)


def _resident(type_code: int, value: bytes, name: str = "") -> bytes:
    name_raw = name.encode("utf-16-le")
    value_offset = (24 + len(name_raw) + 7) & ~7
    length = (value_offset + len(value) + 7) & ~7
    head = struct.pack("<IIBBHHHIHBB", type_code, length, 0, len(name), 24, 0, 0, len(value), value_offset, 0, 0)
    return (head + name_raw).ljust(value_offset, b"\0") + value.ljust(length - value_offset, b"\0")


def test_txf_and_security_id_from_a_synthetic_record():
    si = struct.pack("<QQQQIIIIII", 0, 0, 0, 0, 0x20, 0, 0, 0, 0, 0x1234) + b"\0" * 16  # 72 bytes
    raw = _record(_resident(0x10, si), _resident(0x100, b"\0" * 56, "$TXF_DATA"))
    record = mftfast.parse_record(40, raw)
    assert record.txf and record.security_id == 0x1234
    assert record.ntfs_extra() == {"sec": 0x1234, "txf": True}


def test_gui_properties_show_ntfs_metadata(env, image):
    from test_gui import Client

    from cdexp.gui.server import make_server

    httpd, app = make_server(0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        client = Client(app.port, app.token)
        client.json("POST", "/api/disks", {"name": "m", "url": str(image)}, expect=201)
        label = next(v["label"] for v in client.json("GET", "/api/disks/m")["volumes"] if v["fs_type"] == "ntfs")
        base = f"/api/disks/m/volumes/{label}"
        job = client.json("POST", f"{base}/index", {}, expect=202)["job"]
        assert client.wait_job(job["id"])["status"] == "done"
        ea = client.json("GET", f"{base}/entry?path=/ea.txt")["ntfs"]
        assert [e["name"] for e in ea["eas"]] == list(TRUTH["ea"]["/ea.txt"])
        assert client.json("GET", f"{base}/entry?path=/invoice.pdf")["ntfs"]["short_name_generated"] is False
        objid = client.json("GET", f"{base}/entry?path=/objid.txt")["ntfs"]["object_id"]
        assert objid["birth_volume_id"]["guid"] == TRUTH["object_id"]["/objid.txt"]["birth_volume_id"]
        assert client.json("GET", f"{base}/entry?path=/eadir")["ntfs"]["eas"][0]["name"] == "CONFIG"
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.library.close()
