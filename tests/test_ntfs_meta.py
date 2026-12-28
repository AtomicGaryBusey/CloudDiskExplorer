"""NTFS metadata that the native NT API sets and Explorer never shows (undocumented.ntinternals.net).

tests/fixtures/ntfs-meta.img.gz is built by tests/fixtures/make-ntfs-meta.sh (ntfs-3g):
extended attributes (NtSetEaFile) on a file and a directory, an object ID with birth IDs
(FSCTL_SET_OBJECT_ID), hand-set 8.3 names (FileShortNameInformation), an owner
(NtSetSecurityObject), and file slack left by shrinking a file. ntfs-meta.json is the ground truth.
TxF, which ntfs-3g can't create, is checked on a synthetic MFT record.
"""

import csv
import gzip
import hashlib
import json
import random
import re
import struct
import threading
from pathlib import Path

import pytest

from cdexp import cli, mftfast, ntfsmeta
import fixturecopy
from test_gui import server  # noqa: F401 (fixture)

FIX = Path(__file__).parent / "fixtures"
TRUTH = json.loads((FIX / "ntfs-meta.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    path = tmp_path_factory.mktemp("meta") / "ntfs-meta.img"
    with gzip.open(FIX / "ntfs-meta.img.gz") as src, open(path, "wb") as dst:
        fixturecopy.copyfileobj(src, dst)
    return path


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


def stat(capsys, image, path) -> str:
    """`stat` output with the key column's padding collapsed to two spaces."""
    cli.main(["stat", str(image), path])
    return "\n".join(re.sub(r"^(\S.*?)  +", r"\1  ", line) for line in capsys.readouterr().out.splitlines())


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
    with open(out / "cdexp-manifest.csv", newline="", encoding="utf-8") as f:
        rows = {row["path"]: row for row in csv.DictReader(f)}
    assert "PAYLOAD.BIN" in rows["/ea.txt::$EA"]["notes"]
    out2 = env / "out2"
    cli.main(["cp", str(image), "/", "-r", "--no-streams", "-o", str(out2)])
    assert not [p for p in out2.iterdir() if p.name.endswith("[$EA]")]     # not glob: [$EA] is a character class


def test_object_and_birth_ids(env, image, capsys):
    out = stat(capsys, image, "/objid.txt")
    want = TRUTH["object_id"]["/objid.txt"]
    assert f"object id  {want['object_id']}" in out
    assert f"birth volume id  {want['birth_volume_id']}" in out
    assert f"on node {want['node']}" in out and "made 2024-06-15" in out


def test_short_names(env, image, capsys):
    for path, (short, generated) in TRUTH["short"].items():
        out = stat(capsys, image, path)
        assert f"8.3 short name  {short}" in out
        assert ("not derived from the long name" in out) == (not generated)


def test_owner(env, image, capsys):
    out = stat(capsys, image, "/owned.txt")
    assert f"owner  {TRUTH['owner']['/owned.txt']}" in out
    assert "group  S-1-5-32-545 (BUILTIN\\Users)" in out


def test_listing_markers_and_find_filters(env, image, capsys):
    cli.main(["ls", str(image), "/", "-l"])
    out = capsys.readouterr().out
    assert "ea.txt  [EA PAYLOAD.BIN]" in out and "eadir  [EA CONFIG]" in out and "invoice.pdf  [8.3 EVIL~1.EXE?]" in out
    expected = {"ea": {"/ea.txt", "/eadir"}, "unusual-ea": {"/ea.txt", "/eadir"}, "object-id": {"/objid.txt"},
                "odd-short-name": {"/invoice.pdf"}, "truncated-times": {"/stomped.txt"},
                "short-name": {"/invoice.pdf", "/Long File Name.txt"}, "txf": set()}
    for name, paths in expected.items():
        cli.main(["find", str(image), "*", "--with", name])
        found = {line.split(None, 2)[2] for line in capsys.readouterr().out.splitlines()}
        assert found == paths, name


def test_file_slack(env, image, capfdbinary):
    cli.main(["cat", str(image), "/slack.bin", "--slack"])
    out = capfdbinary.readouterr()
    assert out.out == b"S" * (8192 - TRUTH["slack"]["/slack.bin"]["size"])
    # The cdexp MCP server's 2026-10-21 list: 3,192 bytes came back while check-volume's RAM slack said 120, and
    # nothing said where the file ended or the sector did. The 5,000-byte file's slack, all of it the old "S"s:
    assert ("3192 bytes of file slack (3192 not zero), from the file's end at byte 5000 to its last cluster's end at "
            "8192: 120 to its last sector's end at 5120 (512-byte sectors; RAM slack, 120 not zero), then 3072 of "
            "the cluster (3072 not zero)") in out.err.decode()
    with pytest.raises(SystemExit, match="resident"):
        cli.main(["cat", str(image), "/ea.txt", "--slack"])


def test_the_slack_download_says_where_it_lies(server, image):
    """The GUI's API gives the same account beside the bytes, in an X-Cdexp-Slack header."""
    from test_gui import vol_url

    server.json("POST", "/api/disks", {"name": "m", "url": str(image)}, expect=201)
    label = server.json("GET", "/api/disks/m")["volumes"][0]["label"]
    job = server.json("POST", vol_url("m", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    response, raw = server.request("GET", vol_url("m", label, "download", path="/slack.bin", variant="slack"))
    assert response.status == 200 and raw == b"S" * 3192
    assert json.loads(response.getheader("X-Cdexp-Slack")) == {
        "file_end": 5000, "sector_size": 512, "sector_end": 5120, "cluster_end": 8192, "slack_bytes": 3192,
        "nonzero_count": 3192, "ram_slack_bytes": 120, "ram_slack_nonzero": 120, "read_whole": True}
    response, _ = server.request("GET", vol_url("m", label, "download", path="/slack.bin"))
    assert response.getheader("X-Cdexp-Slack") is None


def test_an_extended_attribute_and_excludes_over_the_api(server, image):
    """`cat --ea NAME` as the download variant ea (the name in stream), and find's exclude repeated."""
    from test_gui import vol_url

    server.json("POST", "/api/disks", {"name": "m", "url": str(image)}, expect=201)
    label = server.json("GET", "/api/disks/m")["volumes"][0]["label"]
    job = server.json("POST", vol_url("m", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    for path, eas in TRUTH["ea"].items():
        for name, value in eas.items():
            response, raw = server.request("GET", vol_url("m", label, "download", path=path, variant="ea",
                                                          stream=name.lower()))
            assert response.status == 200 and raw == bytes.fromhex(value), (path, name)
    response, _ = server.request("GET", vol_url("m", label, "download", path="/ea.txt", variant="ea", stream="NOPE"))
    assert response.status == 404
    response, _ = server.request("GET", vol_url("m", label, "download", path="/ea.txt", variant="ea"))
    assert response.status == 400
    every = {e["path"] for e in server.json("GET", vol_url("m", label, "find", pattern="*"))}
    left = {e["path"] for e in server.json("GET", vol_url("m", label, "find", pattern="*") + "&exclude=/ea*"
                                           + "&exclude=*slack*")}
    assert left == {p for p in every if not p.startswith("/ea") and "slack" not in p} and left != every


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
        # The cdexp MCP server's 2026-10-21 list: the 160-byte payload could be previewed, not hashed or read
        assert {e["name"]: e["value_hex"] for e in ea["eas"]} == TRUTH["ea"]["/ea.txt"]
        assert all(e["sha256"] == hashlib.sha256(bytes.fromhex(e["value_hex"])).hexdigest() for e in ea["eas"])
        assert client.json("GET", f"{base}/entry?path=/invoice.pdf")["ntfs"]["short_name_generated"] is False
        objid = client.json("GET", f"{base}/entry?path=/objid.txt")["ntfs"]["object_id"]
        assert objid["birth_volume_id"]["guid"] == TRUTH["object_id"]["/objid.txt"]["birth_volume_id"]
        assert client.json("GET", f"{base}/entry?path=/eadir")["ntfs"]["eas"][0]["name"] == "CONFIG"
    finally:
        httpd.shutdown()
        httpd.server_close()
        app.library.close()


def test_timestamps_full_precision_and_pattern(env, image, capsys):
    out = stat(capsys, image, "/stomped.txt")
    assert "created  2010-01-01T12:00:00.0000000Z  (whole second)" in out
    assert "$FILE_NAME accessed" in out and "$FILE_NAME changed" in out
    # SetFileTime-style forgery: B, M and A in the past; C ("changed") is set by the system to now.
    assert "time pattern  $FN.A = $FN.B = $FN.M = $SI.A = $SI.B = $SI.M < $FN.C = $SI.C" in out
    ordinary = stat(capsys, image, "/owned.txt")
    assert "(whole second)" not in ordinary and "time pattern" in ordinary


def test_timeline_has_all_file_name_times(env, image, tmp_path):
    body = tmp_path / "body.txt"
    cli.main(["timeline", str(image), "-o", str(body)])
    line = next(l for l in body.read_text(encoding="utf-8").splitlines() if "/stomped.txt ($FILE_NAME)" in l)
    fields = line.split("|")  # MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime
    assert fields[7] == fields[8] == fields[10] == "1262347200" and int(fields[9]) > 1262347200


def test_pattern_notation():
    from cdexp.timestamps import pattern, precision, truncated_si

    t = 1_600_000_000_000_000_000
    assert pattern((t,) * 4, (t,) * 4) == "$FN.A = $FN.B = $FN.C = $FN.M = $SI.A = $SI.B = $SI.C = $SI.M"
    # A copy (the paper's 4.2.5): $FN and $SI.B at the copy time, $SI.M and $SI.C inherited, $SI.A last.
    copy = pattern((t + 10**10, t, t, t + 10**10 + 5_000_000), (t + 10**10,) * 4)
    assert copy == "$SI.C = $SI.M < $FN.A = $FN.B = $FN.C = $FN.M = $SI.B < $SI.A"
    assert pattern((t, t + 1_000_000, None, None), (None,) * 4) == "$SI.B ≅ $SI.M"
    assert precision(t) == "whole second" and precision(t + 5_000_000) == "whole millisecond"
    assert precision(t + 1234500) is None and precision(None) is None
    assert truncated_si((t, t, t + 1234500, t)) and not truncated_si((t, t, t, t))
    assert not truncated_si((t + 100, t, t + 1234500, t))


def test_differing_8_3_file_name_times_are_kept():
    def file_name(parent, name, namespace, when):
        raw = name.encode("utf-16-le")
        return struct.pack("<QQQQQQQIIBB", parent | (1 << 48), when, when, when, when, 0, 0, 0x20, 0,
                           len(name), namespace) + raw
    si = struct.pack("<QQQQIIIIII", 0, 0, 0, 0, 0x20, 0, 0, 0, 0, 0) + b"\0" * 16
    long_t, short_t = 132_000_000_000_000_000, 131_000_000_000_000_000
    raw = _record(_resident(0x10, si), _resident(0x30, file_name(5, "Long Name.txt", 1, long_t)),
                  _resident(0x30, file_name(5, "LONGNA~1.TXT", 2, short_t)))
    record = mftfast.parse_record(41, raw)
    dos = record.ntfs_extra()["fn_dos"]
    assert dos == [mftfast.filetime_ns(short_t)] * 4



def test_one_extended_attribute_is_read_by_name(env, image, capfdbinary):
    """cat --ea NAME: the value alone, for hashing or identifying (the MCP server's 2026-10-21 list)."""
    for path, eas in TRUTH["ea"].items():
        for name, value in eas.items():
            cli.main(["cat", str(image), path, "--ea", name.lower()])       # NTFS's names ignore case
            out = capfdbinary.readouterr()
            assert out.out == bytes.fromhex(value), name
            assert f"{len(value) // 2} bytes, SHA-256 {hashlib.sha256(bytes.fromhex(value)).hexdigest()}" in out.err.decode()
    cli.main(["stat", str(image), "/ea.txt"])
    payload = bytes.fromhex(TRUTH["ea"]["/ea.txt"]["PAYLOAD.BIN"])
    assert f"(SHA-256 {hashlib.sha256(payload).hexdigest()})" in capfdbinary.readouterr().out.decode()
    with pytest.raises(SystemExit, match=r"no extended attribute 'NOPE' \(it has: PAYLOAD.BIN, \$LXUID\)"):
        cli.main(["cat", str(image), "/ea.txt", "--ea", "NOPE"])
    with pytest.raises(SystemExit, match="on its own"):
        cli.main(["cat", str(image), "/ea.txt", "--ea", "PAYLOAD.BIN", "--tail", "4"])
    with pytest.raises(SystemExit, match="no extended attribute"):
        cli.main(["cat", str(image), "/objid.txt", "--ea", "PAYLOAD.BIN"])


def test_all_the_filters_of_a_search_must_match(env, image, capsys):
    def found(*names):
        capsys.readouterr()
        cli.main(["find", str(image), "*", *[word for name in names for word in ("--with", name)]])
        return {line.split()[-1] for line in capsys.readouterr().out.splitlines()}
    assert found("ea") >= {"/ea.txt", "/eadir"} and "/objid.txt" in found("object-id")
    assert found("ea", "object-id") == found("ea") & found("object-id") != found("ea") | found("object-id")
    assert found("ea", "unusual-ea") == found("unusual-ea")


def test_a_nanosecond_time_past_a_millisecond_is_not_a_whole_one():
    """ext4, XFS, Btrfs, APFS and ZFS keep nanoseconds: 16 ns past a millisecond (a ZFS file's time) is not a whole
    millisecond, which counting NTFS's 100 ns ticks called it. NTFS's own times judge as before."""
    from cdexp import timestamps

    second = 1_765_021_768 * 1_000_000_000
    assert timestamps.precision(second + 150_000_016) is None
    assert timestamps.precision(second + 15) is None
    assert timestamps.precision(second + 150_000_000) == "whole millisecond"
    assert timestamps.precision(second) == "whole second"
    assert timestamps.precision(second + 1_234_500) is None             # an NTFS time: whole 100 ns ticks
