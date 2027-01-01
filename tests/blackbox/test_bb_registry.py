"""Registry hives (requirements reg-1, reg-2, reg-5; cli.md "reg").

No fixture holds a hive with documented contents, so the hive is written here (bb_builders.make_hive) from the
published regf format description and checked first with regipy, a parser independent of cdexp. It is placed in
a zip, which cdexp opens as volume 0 (cli.md "Archives"), at the path a SYSTEM hive has.
"""

import json
import struct
from datetime import datetime, timezone

import pytest

import bb_builders as b

HIVE_PATH = "/Windows/System32/config/SYSTEM"
# FILETIMEs with all seven decimal digits used: 2024-05-06T07:08:09.1234567Z and 2019-12-31T23:59:58.0000001Z
TEST_FT = b.filetime(datetime(2024, 5, 6, 7, 8, 9, tzinfo=timezone.utc)) + 1234567
OTHER_FT = b.filetime(datetime(2019, 12, 31, 23, 59, 58, tzinfo=timezone.utc)) + 1
VALUES = [
    ("Greeting", b.REG_SZ, b.utf16z("hello hive"), "hello hive"),
    ("Count", b.REG_DWORD, struct.pack("<I", 0x12345678), 0x12345678),
    ("Blob", b.REG_BINARY, bytes.fromhex("deadbeef00ff11"), "deadbeef00ff11"),
    ("Big", b.REG_QWORD, struct.pack("<Q", 0x0102030405060708), 0x0102030405060708),
    ("Multi", b.REG_MULTI_SZ, "one\0two\0\0".encode("utf-16-le"), ["one", "two"]),
    ("Where", b.REG_EXPAND_SZ, b.utf16z(r"%SystemRoot%\bb"), r"%SystemRoot%\bb"),
]
TYPE_NAMES = {b.REG_SZ: "REG_SZ", b.REG_DWORD: "REG_DWORD", b.REG_BINARY: "REG_BINARY", b.REG_QWORD: "REG_QWORD",
              b.REG_MULTI_SZ: "REG_MULTI_SZ", b.REG_EXPAND_SZ: "REG_EXPAND_SZ"}


def ns(ft: int) -> int:
    return (ft - b.EPOCH_AS_FILETIME) * 100


@pytest.fixture
def hive_zip(tmp_path):
    hive = b.make_hive(tmp_path / "SYSTEM", {
        "Test": {"time": TEST_FT, "values": [(n, t, d) for n, t, d, _ in VALUES],
                 "subkeys": {"Inner": {"time": OTHER_FT}}},
        "Other": {"time": OTHER_FT},
    })
    z = b.make_zip(tmp_path / "hive.zip", {HIVE_PATH.lstrip("/"): hive.read_bytes(),
                                           "notes/readme.txt": b"this is not a registry hive\n" * 50,
                                           "notes/empty.dat": b""})
    return hive, z


def test_the_test_hive_is_read_by_regipy(hive_zip):
    """reg-1: "The test hives are hives an independent parser reads": regipy reads the values written.
    (A check of this test set's own hive writer, so that the tests below rest on a valid hive.)"""
    from regipy.registry import RegistryHive
    h = RegistryHive(str(hive_zip[0]))
    key = h.get_key("\\Test")
    got = {v.name: v.value for v in key.iter_values()}
    for name, _, _, want in VALUES:
        assert got[name] == want


def test_reg_json_reads_values_types_and_time(cdexp, hive_zip):
    """reg-2: "each value's type and data and the key's written time as written". cli.md "reg": strings and
    numbers as they are, binary data as hex. The time is checked to the nanosecond the index form keeps
    (cli.md "Timestamps": nanoseconds since the epoch); FILETIME has 100 ns steps, so it converts exactly."""
    r = cdexp("reg", "--json", hive_zip[1], HIVE_PATH, "Test")
    assert r.returncode == 0, r
    doc = json.loads(r.out)
    vals = {v["name"]: v for v in doc["values"]}
    for name, vtype, _, want in VALUES:
        assert vals[name]["type"] == TYPE_NAMES[vtype]
        assert vals[name]["data"] == want, name
    assert [s["name"] for s in doc["subkeys"]] == ["Inner"]


def test_reg_json_written_time_is_exact(cdexp, hive_zip):
    """reg-2: "the key's written time as written". The key's FILETIME is 2024-05-06T07:08:09.1234567Z, i.e.
    1714979289123456700 ns since the epoch; the subkey's is 2019-12-31T23:59:58.0000001Z."""
    r = cdexp("reg", "--json", hive_zip[1], HIVE_PATH, "Test")
    assert r.returncode == 0, r
    doc = json.loads(r.out)
    assert int(doc["written"]) == ns(TEST_FT) == 1714979289123456700
    assert int(doc["subkeys"][0]["written"]) == ns(OTHER_FT)


def test_reg_text_output(cdexp, hive_zip):
    """reg-2 and cli.md "reg": the key's last-write time, its subkeys and values; strings and numbers as they
    are, binary as hex; times printed as YYYY-MM-DDTHH:MM:SSZ (cli.md "Timestamps")."""
    r = cdexp("reg", hive_zip[1], HIVE_PATH, "Test")
    assert r.returncode == 0, r
    out = r.out
    assert "2024-05-06T07:08:09" in out
    assert "Inner" in out
    assert "hello hive" in out
    assert "deadbeef00ff11" in out.lower()
    assert str(0x12345678) in out or "0x12345678" in out.lower()
    assert str(0x0102030405060708) in out or "0x102030405060708" in out.lower()
    for name, vtype, _, _ in VALUES:
        assert name in out and TYPE_NAMES[vtype] in out


def test_reg_key_names_ignore_case_and_take_slashes(cdexp, hive_zip):
    """cli.md "reg": KEY uses backslashes or slashes; a name is matched as Windows matches it, ignoring case.
    Without KEY, the root key is shown (listing both subkeys)."""
    a = cdexp("reg", "--json", hive_zip[1], HIVE_PATH, "Test\\Inner")
    c = cdexp("reg", "--json", hive_zip[1], HIVE_PATH, "tEST/inner")
    assert a.returncode == 0 and c.returncode == 0, (a, c)
    assert int(json.loads(a.out)["written"]) // 10**9 == int(json.loads(c.out)["written"]) // 10**9 \
        == ns(OTHER_FT) // 10**9
    root = cdexp("reg", "--json", hive_zip[1], HIVE_PATH)
    assert root.returncode == 0, root
    assert sorted(s["name"] for s in json.loads(root.out)["subkeys"]) == ["Other", "Test"]


def test_reg_missing_key_is_an_error(cdexp, hive_zip):
    """cli.md "Exit status": an expected error is a one-line message on stderr and status 1."""
    r = cdexp("reg", hive_zip[1], HIVE_PATH, "Test\\NoSuchKey")
    assert r.returncode == 1, r
    assert "Traceback" not in r.err


@pytest.mark.parametrize("path", ["/notes/readme.txt", "/notes/empty.dat"])
def test_not_a_hive_is_refused(cdexp, hive_zip, path):
    """reg-5: "Refuse what is not a hive": "an error, not an empty hive" (status 1, cli.md "Exit status")."""
    r = cdexp("reg", "--json", hive_zip[1], path)
    assert r.returncode == 1, r
    assert r.out.strip() == ""
    assert "Traceback" not in r.err


def test_damaged_hive_signature_is_refused(cdexp, tmp_path, hive_zip):
    """reg-5: a hive whose base block lost its signature is not read as an empty hive."""
    data = bytearray(hive_zip[0].read_bytes())
    data[0:4] = b"XXXX"
    z = b.make_zip(tmp_path / "bad.zip", {"SYSTEM": bytes(data)})
    r = cdexp("reg", "--json", z, "/SYSTEM")
    assert r.returncode == 1, r
    assert "Traceback" not in r.err


def test_case_duplicate_subkeys_are_marked(cdexp, tmp_path):
    """cli.md "reg": a crafted hive can hold two subkeys whose names differ only in case; each is then marked
    `(case duplicate)` (`case_duplicate` in --json), and a name given exactly opens that one."""
    t1 = b.filetime(datetime(2021, 1, 1, tzinfo=timezone.utc))
    t2 = b.filetime(datetime(2022, 2, 2, tzinfo=timezone.utc))
    hive = b.make_hive(tmp_path / "SYSTEM", {"Dup": {"time": t1}, "DUP": {"time": t2}})
    z = b.make_zip(tmp_path / "dup.zip", {"SYSTEM": hive.read_bytes()})
    r = cdexp("reg", "--json", z, "/SYSTEM")
    assert r.returncode == 0, r
    subs = json.loads(r.out)["subkeys"]
    assert sorted(s["name"] for s in subs) == ["DUP", "Dup"]
    assert all(s.get("case_duplicate") for s in subs), subs
    for name, t in (("Dup", t1), ("DUP", t2)):
        k = cdexp("reg", "--json", z, "/SYSTEM", name)
        assert k.returncode == 0, k
        assert int(json.loads(k.out)["written"]) // 10**9 == ns(t) // 10**9


def u16(s: str) -> bytes:
    return s.encode("utf-16-le")


def replay(cdexp, z, *extra):
    r = cdexp("reg", "--json", *extra, z, "/SYSTEM", "Test")
    assert r.returncode == 0, r
    doc = json.loads(r.out)
    return {v["name"]: v["data"] for v in doc["values"]}, doc


@pytest.fixture
def two_value_hive(tmp_path):
    return b.make_hive(tmp_path / "SYSTEM", {"Test": {"values": [
        ("A", b.REG_SZ, b.utf16z("value A0")), ("B", b.REG_SZ, b.utf16z("value B0"))]}}).read_bytes()


CHANGES = [(u16("value A0"), u16("value A1")), (u16("value B0"), u16("value B1"))]


def test_new_format_logs_replayed_in_sequence(cdexp, tmp_path, two_value_hive):
    """reg-3: "Replay new-format logs in sequence, each entry only if its hashes check". cli.md "Transaction
    logs": the new format from the hive's secondary sequence number on, entry by entry. The hive's sequence
    numbers are 10 and 9 (a write did not finish); SYSTEM.LOG1 holds entries 9 and 10, made here with Marvin32
    written from its description (bb_builders.marvin32)."""
    hive = b.set_hive_sequences(two_value_hive, 10, 9)
    z = b.make_zip(tmp_path / "n.zip", {"SYSTEM": hive, "SYSTEM.LOG1": b.new_format_log(two_value_hive, CHANGES, 9)})
    vals, doc = replay(cdexp, z)
    assert vals == {"A": "value A1", "B": "value B1"}
    assert doc["replay"]["applied"] == 2


@pytest.mark.parametrize("damaged,applied", [(0, 0), (1, 1)])
def test_a_damaged_log_entry_is_not_applied(cdexp, tmp_path, two_value_hive, damaged, applied):
    """reg-3: "a damaged entry ... is not applied, and the notes say why"; cli.md: each entry only if both of
    its Marvin32 hashes check, stopping at the first that does not follow."""
    hive = b.set_hive_sequences(two_value_hive, 10, 9)
    log = b.new_format_log(two_value_hive, CHANGES, 9, damage=damaged)
    z = b.make_zip(tmp_path / "n.zip", {"SYSTEM": hive, "SYSTEM.LOG1": log})
    vals, doc = replay(cdexp, z)
    want = {"A": "value A1" if applied >= 1 else "value A0", "B": "value B0"}
    assert vals == want
    assert doc["replay"]["applied"] == applied
    assert doc["replay"]["notes"], doc


def test_a_gap_in_the_log_stops_the_replay(cdexp, tmp_path, two_value_hive):
    """reg-3: "a ... gap is not applied, and the notes say why". Entries 9 and 11: entry 10 is missing."""
    hive = b.set_hive_sequences(two_value_hive, 10, 9)
    log = b.new_format_log(two_value_hive, CHANGES, 9, sequences=[9, 11])
    z = b.make_zip(tmp_path / "n.zip", {"SYSTEM": hive, "SYSTEM.LOG1": log})
    vals, doc = replay(cdexp, z)
    assert vals == {"A": "value A1", "B": "value B0"}
    assert doc["replay"]["applied"] == 1 and doc["replay"]["notes"]


def test_log_entries_that_do_not_follow_are_reported_not_applied(cdexp, tmp_path, two_value_hive):
    """cli.md "Transaction logs": log entries that do not continue the hive's sequence are reported, not applied;
    `--apply-unordered-logs` applies them anyway, from the first entry the logs hold, flagged
    (`"out_of_sequence": true`) with a note that names the gap. The hive's sequence numbers are 21 and 20; the
    log's entries are 25 and 26 (entries 20 to 24 are not there)."""
    hive = b.set_hive_sequences(two_value_hive, 21, 20)
    z = b.make_zip(tmp_path / "n.zip", {"SYSTEM": hive, "SYSTEM.LOG1": b.new_format_log(two_value_hive, CHANGES, 25)})
    before = z.read_bytes()
    vals, doc = replay(cdexp, z)
    assert vals == {"A": "value A0", "B": "value B0"}
    assert doc["replay"]["applied"] == 0 and doc["replay"]["notes"], doc
    assert doc["replay"]["out_of_sequence"] is False
    vals2, doc2 = replay(cdexp, z, "--apply-unordered-logs")
    assert vals2 == {"A": "value A1", "B": "value B1"}
    assert doc2["replay"]["out_of_sequence"] is True
    assert doc2["replay"]["notes"], doc2
    assert z.read_bytes() == before


def test_reg_without_logs_shows_the_hive_file_alone(cdexp, tmp_path, two_value_hive):
    """cli.md, `reg --without-logs`: no logs applied, and a note that names those left out."""
    hive = b.set_hive_sequences(two_value_hive, 10, 9)
    z = b.make_zip(tmp_path / "n.zip", {"SYSTEM": hive, "SYSTEM.LOG1": b.new_format_log(two_value_hive, CHANGES, 9)})
    assert replay(cdexp, z)[0] == {"A": "value A1", "B": "value B1"}
    vals, doc = replay(cdexp, z, "--without-logs")
    assert vals == {"A": "value A0", "B": "value B0"}
    assert doc["replay"]["applied"] == 0 and doc["replay"]["logs"] == [] and doc["replay"]["dirty"] is True
    assert any("SYSTEM.LOG1" in note and "as asked" in note for note in doc["replay"]["notes"])
    alone = b.make_zip(tmp_path / "a.zip", {"SYSTEM": two_value_hive})
    assert not any("as asked" in note for note in replay(cdexp, alone, "--without-logs")[1]["replay"]["notes"])


def test_log_entries_older_than_the_hive_are_not_applied(cdexp, tmp_path, two_value_hive):
    """cli.md "Transaction logs" (see documentation ambiguity A3 in README.md): entries 9 and 10 against a hive
    whose secondary sequence number is 20 are not applied. (Whether they are reported, and whether
    --apply-unordered-logs applies them, the documentation does not settle; it is not asserted.)"""
    hive = b.set_hive_sequences(two_value_hive, 21, 20)
    z = b.make_zip(tmp_path / "n.zip", {"SYSTEM": hive, "SYSTEM.LOG1": b.new_format_log(two_value_hive, CHANGES, 9)})
    vals, doc = replay(cdexp, z)
    assert vals == {"A": "value A0", "B": "value B0"}
    assert doc["replay"]["applied"] == 0


@pytest.mark.parametrize("dirty", [True, False])
def test_old_format_log_only_when_a_write_did_not_finish(cdexp, tmp_path, two_value_hive, dirty):
    """reg-4: "a clean hive ignores its log; a dirty one applies it". cli.md: the old format only when the
    hive's last write did not finish (its two sequence numbers differ). SYSTEM.LOG is an old-format log made here
    (bb_builders.old_format_log) changing A's data."""
    log = b.old_format_log(two_value_hive, u16("value A0"), u16("value A1"), 8)
    hive = b.set_hive_sequences(two_value_hive, 8, 7 if dirty else 8)
    z = b.make_zip(tmp_path / "o.zip", {"SYSTEM": hive, "SYSTEM.LOG": log})
    before = z.read_bytes()
    vals, doc = replay(cdexp, z)
    assert vals["A"] == ("value A1" if dirty else "value A0")
    assert doc["replay"]["applied"] == (1 if dirty else 0)
    assert z.read_bytes() == before          # nothing is written to the evidence
