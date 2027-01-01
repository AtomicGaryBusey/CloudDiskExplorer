"""Registry hives (cdexp/registry.py) and the Windows time zone (cdexp/timezone.py).

Hives come from tests/hivewriter.py. regipy, an independent reader, checks that they are well formed, so a test
does not only agree with the writer. The time zone values were taken from real Windows hives (NIST CFReDS's Hacking
Case, Windows XP, and Digital Corpora's NPS 2011 Drug Traffic image, Windows 7); see docs/research-log.md.
"""

import hashlib
import json
import struct
from pathlib import Path

import pytest

import hivewriter as hw
from cdexp import registry, timezone

FILETIME_2004 = 127374096027494704      # 2004-08-19 17:20:02.749 UTC, the Hacking Case key's last write


def _system(rules: dict, current: int = 1) -> hw.Key:
    root = hw.Key("CMI-CreateHive{2A7FB991-7BBE-4F9D-B91E-7CB51D4737F5}")
    root.key("Select").value("Current", hw.REG_DWORD, current).value("Default", hw.REG_DWORD, current)
    tz = root.key(f"ControlSet{current:03}").key("Control").key("TimeZoneInformation", FILETIME_2004)
    for name, (kind, data) in rules.items():
        tz.value(name, kind, data)
    return root


XP_CENTRAL = {   # the Hacking Case laptop's values, as Windows XP wrote them
    "Bias": (hw.REG_DWORD, 360), "StandardName": (hw.REG_SZ, "Central Standard Time"),
    "StandardBias": (hw.REG_DWORD, 0), "StandardStart": (hw.REG_BINARY, bytes.fromhex("00000a00050002000000000000000000")),
    "DaylightName": (hw.REG_SZ, "Central Daylight Time"), "DaylightBias": (hw.REG_DWORD, -60),
    "DaylightStart": (hw.REG_BINARY, bytes.fromhex("00000400010002000000000000000000")),
    "ActiveTimeBias": (hw.REG_DWORD, 300)}


def test_the_writer_makes_hives_regipy_reads(tmp_path):
    from regipy.registry import RegistryHive

    path = tmp_path / "SYSTEM"
    path.write_bytes(hw.hive(_system(XP_CENTRAL)))
    key = RegistryHive(str(path)).get_key("\\ControlSet001\\Control\\TimeZoneInformation")
    assert {v.name: v.value for v in key.iter_values()}["StandardName"] == "Central Standard Time"


def test_key_json_reads_values_and_times():
    hive, report = registry.open_hive(hw.hive(_system(XP_CENTRAL)))
    key = registry.key_json(hive, "ControlSet001/Control/TimeZoneInformation")
    values = {v["name"]: v for v in key["values"]}
    assert values["Bias"] == {"name": "Bias", "type": "REG_DWORD", "data": 360}
    assert values["StandardStart"]["type"] == "REG_BINARY" and values["StandardStart"]["data"].startswith("00000a00")
    assert key["written"] == (FILETIME_2004 - 116444736000000000) * 100     # exact: the FILETIME's 100 ns steps
    assert [s["name"] for s in registry.key_json(hive, "")["subkeys"]] == ["ControlSet001", "Select"]
    assert not report.dirty and report.applied == 0
    with pytest.raises(KeyError):
        registry.key_json(hive, "ControlSet002")


def test_transition_rules_are_time_fields_not_systemtime():
    """TimeZoneInformation's dates put the weekday last (TIME_FIELDS); the TZI value's put it third (SYSTEMTIME).
    Both describe the US rules before 2007 here."""
    assert timezone.transition_rule(bytes.fromhex("00000400010002000000000000000000")) == "the first Sunday of April at 02:00"
    assert timezone.transition_rule(bytes.fromhex("00000400000001000200000000000000"), "systemtime") == \
        "the first Sunday of April at 02:00"
    friday = struct.pack("<8H", 0, 3, 5, 2, 0, 0, 0, 5)       # TIME_FIELDS: the last Friday of March at 02:00
    assert timezone.transition_rule(friday) == "the last Friday of March at 02:00"
    assert timezone.transition_rule(bytes(16)) is None
    assert timezone.transition_rule(struct.pack("<8H", 2011, 4, 1, 2, 0, 0, 0, 0)) == "2011-04-01 02:00 (that year only)"
    assert timezone.transition_rule(struct.pack("<8H", 0, 13, 1, 2, 0, 0, 0, 0)).startswith("invalid")


def test_utc_offsets():
    assert [timezone.utc_offset(m) for m in (0, -360, 330, -210, 765)] == \
        ["UTC", "UTC-06:00", "UTC+05:30", "UTC-03:30", "UTC+12:45"]


def _windows(files, monkeypatch, tmp_path, fs_type="ntfs", history=False):
    """timezone.find over a real index of `files` ({path: contents}) on a volume of `fs_type`."""
    from types import SimpleNamespace

    from cdexp.index import Index

    index = Index(tmp_path / f"tz-{len(list(tmp_path.iterdir()))}.sqlite")
    blank = (None,) * 7
    rows, dirs = [], {"/"}
    for path in files:
        parts = path.split("/")
        for i in range(2, len(parts)):
            dirs.add("/".join(parts[:i]))
    for d in sorted(dirs):
        parent = d.rsplit("/", 1)[0] or "/" if d != "/" else None
        rows.append((d, parent, d.rsplit("/", 1)[-1], "dir", 0, len(rows) + 5, 0, *blank))
    for path, data in files.items():
        rows.append((path, path.rsplit("/", 1)[0], path.rsplit("/", 1)[-1], "file", len(data), len(rows) + 5, 0,
                     *blank))
    index._insert(rows)
    index._finish({"fs_type": fs_type})
    index.db.row_factory = __import__("sqlite3").Row
    monkeypatch.setattr(timezone.files, "stream", lambda vol, disk, row: iter([files[row["path"]]]))
    return timezone.find(SimpleNamespace(fs_type=fs_type), None, index, history=history)


def test_windows_time_zone_from_the_system_hive(monkeypatch, tmp_path):
    found, = _windows({"/WINDOWS/system32/config/system": hw.hive(_system(XP_CENTRAL))}, monkeypatch, tmp_path)
    assert found["name"] == "Central Standard Time" and found["key"] == "ControlSet001\\Control\\TimeZoneInformation"
    assert (found["standard_offset"], found["daylight_offset"], found["active_offset"]) == (-360, -300, -300)
    assert found["daylight_starts"] == "the first Sunday of April at 02:00"
    assert found["standard_starts"] == "the last Sunday of October at 02:00"
    assert found["artifact"] == "/WINDOWS/system32/config/system" and found["logs"] == []


def test_windows_follows_select_current(monkeypatch, tmp_path):
    rules = {**XP_CENTRAL, "Bias": (hw.REG_DWORD, -330), "TimeZoneKeyName": (hw.REG_SZ, "India Standard Time")}
    found, = _windows({"/Windows/System32/config/SYSTEM": hw.hive(_system(rules, current=2))}, monkeypatch, tmp_path)
    assert found["control_set"] == 2 and found["name"] == "India Standard Time" and found["standard_offset"] == 330


def _dirty(primary: bytes, change: bytes, to: bytes) -> tuple[bytes, int, bytes]:
    """(the hive with `change` replaced by `to` in its bins, the 512-byte page that changed, that page)."""
    bins = bytearray(primary[registry.BASE_BLOCK:])
    at = bytes(bins).index(change)
    bins[at:at + len(to)] = to
    page = at // 512
    return bytes(bins), page, bytes(bins[page * 512:(page + 1) * 512])


def test_new_format_logs_are_replayed_in_sequence_with_hashes_checked():
    """Windows 8.1 and later: a hive that looks clean can lag behind its log; entries from its secondary sequence
    number on are applied, each only if its hashes check."""
    primary = hw.hive(_system(XP_CENTRAL), 7, 7)
    newer, page, data = _dirty(primary, "Central Standard".encode("utf-16-le"), "Eastern Standard".encode("utf-16-le"))
    bins_size = len(newer)
    log1 = hw.new_log(5, [[(0, primary[4096:4608])], [(0, primary[4096:4608])]], bins_size)   # 5, 6: old, skipped
    log2 = hw.new_log(7, [[(page * 512, data)]], bins_size)
    hive, report = registry.open_hive(primary, [log1, log2])
    assert report.format == "new" and report.applied == 1 and report.sequence == (7, 7)
    assert {v.name: v.value for v in hive.open("ControlSet001\\Control\\TimeZoneInformation").values()}[
        "StandardName"] == "Eastern Standard Time"
    _, report = registry.open_hive(primary, [hw.new_log(7, [[(page * 512, data)]], bins_size, damage=7)])
    assert report.applied == 0 and any("hash does not match" in n for n in report.notes)
    _, report = registry.open_hive(primary, [hw.new_log(8, [[(page * 512, data)]], bins_size)])
    assert report.applied == 0 and any("do not follow" in n for n in report.notes)   # entry 7 is missing
    assert any("--apply-unordered-logs" in n for n in report.notes) and not report.out_of_sequence
    # Asked for (the cdexp MCP server's round 16): applied from the first entry the logs hold, flagged
    hive, report = registry.open_hive(primary, [hw.new_log(8, [[(page * 512, data)]], bins_size)], True)
    assert report.applied == 1 and report.out_of_sequence and report.sequence == (8, 8)
    assert any(n.startswith("applied out of sequence, as asked") and "unverified" in n for n in report.notes)
    assert {v.name: v.value for v in hive.open("ControlSet001\\Control\\TimeZoneInformation").values()}[
        "StandardName"] == "Eastern Standard Time"
    # an entry that writes past the end that it gives itself is not applied, nor what is after it
    _, report = registry.open_hive(primary, [hw.new_log(7, [[(page * 512, data)], [(0, primary[4096:4608]), (bins_size - 512, bytes(1024))]], bins_size)])
    assert report.applied == 1 and report.sequence == (7, 7) and any("log entry 8 writes past the hive's end" in n for n in report.notes)
    # never entries older than the hive's own (they are in it already)
    _, report = registry.open_hive(primary, [hw.new_log(5, [[(page * 512, data)]], bins_size)], True)
    assert report.applied == 0 and not report.out_of_sequence


def _windows_hive(case: str) -> tuple[bytes, list[bytes], dict]:
    """(hive, [its logs], what Windows shows) of tests/fixtures/registry-dirty-win11.tar.xz."""
    import tarfile

    with tarfile.open(Path(__file__).parent / "fixtures" / "registry-dirty-win11.tar.xz") as tar:
        hive, *logs = [tar.extractfile(f"{case}/HIVE{end}").read() for end in ("", ".LOG1", ".LOG2")]
        return hive, logs, json.loads(tar.extractfile(f"{case}/windows.json").read())


@pytest.mark.parametrize("case, applied, unordered", [("ordered", 1, False), ("unordered-newer", 2, True), ("unordered-nothing-newer", 0, False)])
def test_a_hive_is_shown_as_windows_shows_it(case, applied, unordered):
    """Hives and logs read from the clusters while Windows 11 had them loaded. In `unordered-newer` the newest key is only in log
    entries that do not follow the hive's number: until 2026-12-31 it was left out."""
    primary, logs, windows = _windows_hive(case)
    hive, report = registry.open_hive(primary, logs)
    assert (report.applied, report.out_of_sequence, report.dirty) == (applied, unordered, True)

    def walk(key, path=""):
        yield {"path": path, "last_write_filetime": key.cell.LastWriteTime, "class": key.class_name or "",
               "values": [{"name": v.name, "type": v.type, "size": len(v.data), "sha256": hashlib.sha256(v.data).hexdigest()} for v in key.values()]}
        for sub in key.subkeys():
            yield from walk(sub, (path + "\\" if path else "") + sub.name)
    found = {k["path"]: k for k in walk(hive.root())}
    wanted = {k["path"]: k for k in windows["keys"]}
    for keys in found, wanted:
        for key in keys.values():
            key["values"].sort(key=lambda v: v["name"])
    assert found == wanted
    if unordered:
        text, = report.warnings
        assert "because they are newer than the hive" in text           # the MCP server reads these words
        assert "entries 2 to 3 do not follow" in text and "23:25:04 UTC" in text and "23:25:01 UTC" in text and "do not have entry 1:" in text


def test_log_entries_that_do_not_follow_are_not_applied_unless_shown_to_be_newer():
    """A hive that is newer than its logs would be rolled back. Its newest key can be on a page that the logs do not have, and is
    then still there after it: only a key that is newer than all of the hive's shows that the logs are the newer ones."""
    primary, logs, _windows = _windows_hive("unordered-newer")
    (entry2,), (entry3,) = ([bytes(log[512:512 + struct.unpack_from("<I", log, 516)[0]])] for log in sorted(logs, key=lambda log: log[524]))
    head = logs[0][:512]
    assert registry.open_hive(primary, [head + entry2 + entry3])[1].applied == 2       # both in one log

    def applied(hive=primary, *entries):
        return registry.open_hive(hive, [head + b"".join(entries or (entry2, entry3))])[1]

    newest, logged = registry._newest_key(primary), registry._newest_key(registry.open_hive(primary, logs)[0].fh.getvalue())
    for time, want in (newest, 2), (logged - 1, 2), (logged, 0), (logged + 10**9, 0):       # as a hive written later than its logs has it
        hive = bytearray(primary) + bytes(4096)                                             # on a page of its own, which no log has
        place = len(hive) - 4096
        hive[place:place + 32] = struct.pack("<4sII20x", b"hbin", place - 4096, 4096)
        root = 4096 + struct.unpack_from("<I", hive, 36)[0]
        listed = 4096 + struct.unpack_from("<I", hive, root + 4 + 28)[0]
        first = 4096 + struct.unpack_from("<I", hive, listed + 8)[0]
        cell = bytearray(hive[first:first + 96])
        struct.pack_into("<Q", cell, 8, time)
        struct.pack_into("<I", cell, 4 + 20, 0)
        assert cell[4:6] == b"nk"
        hive[place + 32:place + 128] = cell
        struct.pack_into("<I", hive, listed + 8, place + 32 - 4096)
        struct.pack_into("<I", hive, 40, len(hive) - 4096)
        report = registry.replay(bytes(hive), [head + entry2 + entry3])[1]
        assert report.applied == want, (time, newest, logged)
        struct.pack_into("<I", hive, listed + 8, 0x7FFFFFF8)                                # a list that is damaged: the newest key can be lost
        assert registry.replay(bytes(hive), [head + entry2 + entry3])[1].applied == 0
        assert want or any("do not follow" in note for note in report.notes) and "newest changes are missing" in report.warnings[0]
    # a gap: only the run that ends with the newest entry is used; and an entry with a bad hash ends a log
    def numbered(entry, number):
        body = bytearray(entry)
        struct.pack_into("<I", body, 12, number)
        struct.pack_into("<Q", body, 24, registry.marvin32(bytes(body[40:])))
        struct.pack_into("<Q", body, 32, registry.marvin32(bytes(body[:32])))
        return bytes(body)
    assert numbered(entry3, 3) == entry3
    report = applied(primary, numbered(entry3, 9), numbered(entry2, 4))         # 4 is what an earlier round left in the log
    assert report.applied == 1 and report.sequence == (9, 9) and "entries 9 to 9" in report.warnings[0]
    assert applied(primary, entry3[:-1] + bytes([entry3[-1] ^ 1])).applied == 0
    clean = bytearray(primary)
    struct.pack_into("<I", clean, 8, 2)                                        # Windows would not look at the logs
    assert applied(bytes(clean), numbered(entry3, 9)).applied == 0


def _windows_turns() -> dict:
    import tarfile

    with tarfile.open(Path(__file__).parent / "fixtures" / "registry-turns-win11.tar.xz") as tar:
        cases = json.loads(tar.extractfile("windows.json").read())["cases"]
        return {name: (case, [tar.extractfile(f"{name}/HIVE{end}").read() for end in ("", ".LOG1", ".LOG2")]) for name, case in cases.items()}


@pytest.mark.parametrize("name, both", _windows_turns().items())
def test_logs_that_were_started_again_are_shown_as_windows_shows_them_or_the_difference_is_said(name, both):
    """Hives that Windows 11 wrote, each with two logs made from the pages that it changed, and what it showed of them. Where it shows older
    contents (c7), or newer ones after a gap in place of those that follow (c3), cdexp says so, and shows the same when asked."""
    case, (primary, *logs) = both

    def shown(asked: bool):
        hive, report = registry.open_hive(primary, logs, asked)
        found = {key.name: {v.name: v.value for v in key.values()}["N"] for key in hive.root().subkeys()}
        return [found[f"K{k}"] for k in range(4)], " ".join(report.warnings)
    values, said = shown(False)
    if name[:2] not in ("c3", "c7"):
        assert values == case["windows"]
        return
    assert values == ([12, 9, 10, 11] if name[:2] == "c3" else case["hive_alone"]) != case["windows"]
    assert ("in a test Windows 11 showed those" if name[:2] == "c3" else "showed the older contents") in said
    assert shown(True)[0] == case["windows"]


def _turns(number: int, sequence: int = 0) -> bytes:
    """A hive of four keys, each on a page of its own, after `number` changes: change N is to key K(N % 4) and its time."""
    root = hw.Key("ROOT", 1)
    for k in range(4):
        last = max((n for n in range(number + 1) if n % 4 == k), default=0)
        root.key(f"K{k}", 10**17 + last * 10**7).value("N", hw.REG_DWORD, last).value("filler", hw.REG_BINARY, bytes([k + 1]) * 5000)
    return hw.hive(root, sequence + 1, sequence)


def _change(number: int) -> list[tuple[int, bytes]]:
    """The pages that change `number` changed."""
    old, new = _turns(number - 1)[4096:], _turns(number)[4096:]
    return [(at, new[at:at + 512]) for at in range(0, len(new), 512) if old[at:at + 512] != new[at:at + 512]]


@pytest.mark.parametrize("flushed, first, second, want, applied", [
    (14, (10, 12), (15, 16), 16, 2),        # the hive has changes 10 to 14 already: 10 to 12 again would roll it back
    (12, (10, 12), (15, 16), 16, 2),        # it has 10 to 12, and nothing shows 13 and 14: the newer ones are still applied
    (9, (10, 12), (15, 16), 12, 3),         # it lacks 10: its own entries, in their order, and no more after the gap
    (16, (10, 12), (15, 16), 16, None),     # it has all of them
    (18, (10, 12), (15, 16), 18, None),     # it is newer than all of them
    (9, (10, 12), (13, 16), 16, 7)])
def test_an_old_entry_that_follows_the_hive_does_not_keep_the_newer_ones_out(flushed, first, second, want, applied):
    """Windows 11 writes pages to the hive and leaves its number (10 is the next here), then uses a log again from its start.
    The entries that the number leads to can then still be in the other log: they are old, and the newest are after a gap."""
    primary = _turns(flushed, 10)
    size = len(primary) - 4096
    logs = [hw.new_log(a, [_change(n) for n in range(a, b + 1)], size) for a, b in (first, second)]
    for given in logs, logs[::-1]:
        hive, report = registry.open_hive(primary, given)
        found = {key.name: {v.name: v.value for v in key.values()}["N"] for key in hive.root().subkeys()}
        good = {f"K{k}": max((n for n in range(want + 1) if n % 4 == k), default=0) for k in range(4)}
        if (flushed, want) == (12, 16):
            good["K2"], good["K1"] = 10, 9          # changes 13 and 14 are nowhere
        assert found == good, report
        assert report.applied == (applied or 0)
        text = " ".join(report.warnings)
        assert ("--apply-unordered-logs" in text) == (applied != 7)
        other, asked = registry.open_hive(primary, given, True)                 # and the ones left out can be applied all the same
        values = {key.name: {v.name: v.value for v in key.values()}["N"] for key in other.root().subkeys()}
        said = " ".join(asked.warnings)
        if applied == 3:                                                        # the last run alone, as Windows 11 shows this very case
            assert values == {"K0": 16, "K1": 9, "K2": 6, "K3": 15} and asked.applied == 2 and asked.sequence == (16, 16) and asked.out_of_sequence
            assert "changes of entries 15 to 16, which do not follow" in said and "in place of the changes of entries 10 to 12" in said
            assert report.warnings == [n for n in report.notes if "entries 15 to 16 were not applied: entry 13 is missing" in n] and "Windows 11 showed those" in text
        else:
            assert asked.applied == (7 if applied == 7 else 3) and asked.sequence[1] == (16 if applied == 7 else 12)
            assert asked.out_of_sequence == (applied != 7) == ("as older than the hive" in said and "entries 10 to 12 follow" in said)
        if want == 16 and applied == 2:
            assert report.sequence == (16, 16) and report.out_of_sequence
            assert "entries 15 to 16 do not follow" in text and "number (10)" in text and "because they are newer than the hive" in text
            assert "Entries 10 to 12 follow the number" in text and "do not have entries 13 to 14:" in text and "Windows applies such entries too" in text
        elif applied is None:
            assert report.sequence == (11, 10) and "None of its logs' entries 10 to 16 is applied" in text and "entries 10 to 12, which" in text and "3 key(s) back" in text and len(report.warnings) == 1
        else:
            assert report.sequence == (want, want) and not report.out_of_sequence


@pytest.mark.parametrize("asked", [False, True])
def test_logs_that_are_older_than_a_hive_they_do_not_follow_are_said_to_be_older(asked):
    """Entries 11 and 12 alone, and a hive that has 18 changes: the warning said that the hive's newest changes were missing. Windows 11
    applies them and shows the older contents (measured)."""
    primary = _turns(18, 10)
    size = len(primary) - 4096
    logs = [hw.new_log(n, [_change(n)], size) for n in (11, 12)]
    for given in logs, logs[::-1]:
        hive, report = registry.open_hive(primary, given, asked)
        found = {key.name: {v.name: v.value for v in key.values()}["N"] for key in hive.root().subkeys()}
        if asked:
            assert found == {"K0": 12, "K1": 17, "K2": 18, "K3": 11}
            continue
        assert found == {"K0": 16, "K1": 17, "K2": 18, "K3": 15} and report.applied == 0
        warning, = report.warnings
        assert "entries 11 to 12 is applied" in warning and "Windows 11 applied such entries in a test, and showed the older contents" in warning
        assert "the time of 2 key(s) back and of none forward" in warning and "newest changes are missing" not in warning


def test_a_later_entry_that_is_no_newer_is_not_called_newer():
    """After a gap, an entry that gives a key the time that it has already: the words for newer changes are not for it."""
    def made(time, text):
        root = hw.Key("ROOT", 1)
        root.key("K", time).value("N", hw.REG_SZ, text)
        return hw.hive(root, 11, 10)
    primary = made(10**17, "the hive's")
    size = len(primary) - 4096
    first, later = _pages(primary, made(10**17 + 5, "the log's ")), _pages(primary, made(10**17 + 5, "the later "))
    report = registry.open_hive(primary, [hw.new_log(10, [first], size), hw.new_log(15, [later], size)])[1]
    assert report.applied == 1 and "entry 11 is missing" in " ".join(report.notes) and "Changes newer" not in " ".join(report.warnings + report.notes)


def test_a_key_with_a_time_of_the_future_keeps_no_entry_out():
    """Anyone can set a key's time. Entries that follow the hive and make a key newer are applied, whatever another key's time is."""
    primary = bytearray(_turns(9, 10))
    at = primary.index(struct.pack("<Q", 10**17 + 9 * 10**7))                   # K1's, which change 10, 11 and 12 leave as it is
    struct.pack_into("<Q", primary, at, 2 * 10**17)
    size = len(primary) - 4096
    report = registry.open_hive(bytes(primary), [hw.new_log(10, [_change(n) for n in (10, 11, 12)], size), hw.new_log(15, [_change(15)], size)])[1]
    assert report.applied == 3 and report.sequence == (12, 12)
    warning, = report.warnings                                                  # another key's: what entry 15 changes is newer
    assert "Changes newer than what is shown here are in entry 15:" in warning


@pytest.mark.parametrize("later, shown", [(-1, "the hive's"), (0, "the log's"), (1, "the log's")])
def test_contents_of_the_hive_and_of_an_entry_that_follows_it_by_the_time_of_their_key(later, shown):
    """An entry that follows the hive, a gap, and an older entry after it. With an earlier time of the key the hive's contents stay. With
    the same time nothing tells which is newer: the entry follows the hive's number, and is applied, as Windows does it."""
    def made(time, text):
        root = hw.Key("ROOT", 1)
        root.key("K", time).value("N", hw.REG_SZ, text)
        return hw.hive(root, 11, 10)
    primary = made(10**17, "the hive's")
    size = len(primary) - 4096
    entry, old = _pages(primary, made(10**17 + later, "the log's ")), _pages(primary, made(10**17 - 5, "much older"))
    hive, report = registry.open_hive(primary, [hw.new_log(10, [entry], size), hw.new_log(15, [old], size)])
    key, = hive.root().subkeys()
    assert [v.value.strip("\0 ") for v in key.values()] == [shown]
    assert report.applied == (later >= 0) and ("as older than the hive" in " ".join(report.warnings)) == (later < 0)


def _pages(old: bytes, new: bytes) -> list[tuple[int, bytes]]:
    """The pages of two hives of one size that differ, as the second has them."""
    return [(at - 4096, new[at:at + 512]) for at in range(4096, len(new), 512) if old[at:at + 512] != new[at:at + 512]]


@pytest.mark.parametrize("parent, applied", [(10**17, 1), (3 * 10**17, 0)])
def test_a_key_that_only_an_entry_has_is_new_or_was_deleted_since(parent, applied):
    """New if it was written after the key it is in was: the entry is applied then, whatever times it sets back. Else it is a key
    that was deleted since, and the note says that it is not shown."""
    def made(with_key: bool, other: int) -> bytes:
        root = hw.Key("ROOT", parent)
        root.key("A", other)
        if with_key:
            root.key("MADE", 2 * 10**17)
        return hw.hive(root, 11, 10)
    primary, newer = made(False, 10**17 + 5), made(True, 10**17)
    primary = primary.ljust(len(newer), b"\0")
    size = len(newer) - 4096
    hive, report = registry.replay(primary, [hw.new_log(10, [_pages(primary, newer)], size), hw.new_log(15, [[(0, primary[4096:4608])]], size)])
    assert report.applied == applied, report
    if not applied:
        assert bytes(hive) == primary and "1 key(s) that the hive does not have" in " ".join(report.warnings)
        assert "the time of 1 key(s) back" in " ".join(report.warnings)


def test_two_hives_with_no_key_in_common_are_not_compared(monkeypatch):
    """There is nothing to tell old from new by: the entries are used in their order."""
    primary = _turns(12, 10)
    size = len(primary) - 4096
    answers = iter([{32: (5, 0)}, {64: (5, 0)}, None])
    monkeypatch.setattr(registry, "_key_times", lambda data: next(answers))
    assert registry.replay(primary, [hw.new_log(10, [_change(10)], size), hw.new_log(15, [_change(15)], size)])[1].applied == 1


def test_entries_that_the_hive_has_are_used_where_the_later_ones_are_no_newer():
    """Its own entries bring the hive's newest key again, and the ones after the gap an older one: nothing is rolled back."""
    primary = _turns(12, 10)
    size = len(primary) - 4096
    report = registry.open_hive(primary, [hw.new_log(10, [_change(n) for n in (10, 11, 12)], size), hw.new_log(15, [_change(8)], size)])[1]
    assert report.applied == 3 and report.sequence == (12, 12) and not report.warnings and not report.out_of_sequence
    assert "entry 13 is missing" in " ".join(report.notes)


def test_the_times_of_keys_are_read_of_any_bytes():
    import random

    primary, logs, _windows = _windows_hive("unordered-newer")
    root, = struct.unpack_from("<I", primary, 36)
    listed, = struct.unpack_from("<I", primary, 4096 + root + 4 + 28)
    assert registry._newest_key(primary)
    twice = bytearray(primary)                      # a list that names one key two times: the other one is lost
    assert twice[4096 + listed + 4:4096 + listed + 6] == b"lf" and struct.unpack_from("<H", twice, 4096 + listed + 6)[0] == 1
    struct.pack_into("<H", twice, 4096 + listed + 6, 2)
    twice[4096 + listed + 16:4096 + listed + 20] = twice[4096 + listed + 8:4096 + listed + 12]
    struct.pack_into("<i", twice, 4096 + listed, -24)
    struct.pack_into("<I", twice, 4096 + root + 4 + 20, 2)
    assert registry._newest_key(twice) is None
    itself = bytearray(primary)                     # a key that is its own list
    struct.pack_into("<I", itself, 4096 + root + 4 + 28, root)
    assert registry._newest_key(itself) is None
    chance = random.Random(7)
    for _ in range(400):
        data = bytearray(primary)
        for _ in range(chance.randrange(1, 30)):
            data[chance.randrange(36, len(data))] = chance.choice((0, 1, 8, 32, 255, chance.randrange(256)))
        data = data[:chance.randrange(4096, len(data) + 1)] if chance.random() < .3 else data
        registry._newest_key(data)
        if data[:4] == b"regf":
            registry.replay(bytes(data), logs)
    assert registry._filetime_text(2**64 - 1).startswith("at a time out of range")


def test_a_dirty_hive_that_has_all_its_logs_hold_is_not_said_to_lack_it():
    """A new hive of Windows 11 had sequence numbers 2 and 1 and the entries 2 to 5, all of them in the hive. The warning
    said that its newest changes were missing; the entry 1 that is not in the logs is all that is not known."""
    primary = hw.hive(_system(XP_CENTRAL), 2, 1)
    newer, page, data = _dirty(primary, "Central Standard".encode("utf-16-le"), "Eastern Standard".encode("utf-16-le"))
    size, same = len(newer), (0, primary[4096:4608])
    older = (page * 512, data)
    now = (page * 512, primary[4096 + page * 512:4096 + (page + 1) * 512])

    def said(*entries, hive=primary, first=2, sizes=size):
        _, report = registry.open_hive(hive, [hw.new_log(first, list(entries), sizes)])
        assert report.dirty and not report.applied and len(report.warnings) == 1
        return report.warnings[0], report.notes

    text, notes = said([same], [older], [now])                   # changed and changed back: the last one counts
    assert "already has all that its logs' entries 2 to 4 hold" in text and "do not have entry 1:" in text and "missing" not in text
    assert not any("do not follow" in n for n in notes)
    assert "entries 1 to 3: whether" in said([same], first=4)[0]
    for entries in ([same], [now], [older]), ([older],):         # something in them is not in the hive
        text, notes = said(*entries)
        assert "newest changes are missing" in text and any("do not follow" in n for n in notes)
    # an entry made when the hive was larger, and what the file still has after its bins
    log = hw.new_log(2, [[same, (size, b"x" * 512)]], size + 4096) + hw.new_log(3, [[same]], size)[512:]
    _, report = registry.open_hive(primary + bytes(4096), [log])
    assert "entries 2 to 3 hold" in report.warnings[0]
    assert "newest changes are missing" in said([same], sizes=size - 4096)[0]       # the hive's size would change


def test_old_format_log_is_used_only_when_a_write_did_not_finish():
    primary = hw.hive(_system(XP_CENTRAL), 180, 180)
    newer, page, data = _dirty(primary, "Central Standard".encode("utf-16-le"), "Eastern Standard".encode("utf-16-le"))
    log = hw.old_log(181, {page: data}, len(newer))
    _, report = registry.open_hive(primary, [log])
    assert report.applied == 0 and not report.dirty            # clean: the log is older history
    dirty = hw.base_block(181, 180, *struct.unpack_from("<II", primary, 36)) + primary[registry.BASE_BLOCK:]
    hive, report = registry.open_hive(dirty, [log])
    assert report.dirty and report.format == "old" and report.applied == 1 and report.sequence == (181, 181)
    assert {v.name: v.value for v in hive.open("ControlSet001\\Control\\TimeZoneInformation").values()}[
        "StandardName"] == "Eastern Standard Time"


def test_old_format_pages_follow_the_dirty_vector_padded_to_512_bytes():
    """In a hive over 2 MB the vector is longer than 508 bytes, and the pages start after it (regipy assumes 1024)."""
    big = hw.Key("ROOT")
    for i in range(700):
        big.key(f"k{i:04}").value("v", hw.REG_BINARY, bytes([i % 251]) * 4000)
    primary = hw.hive(big, 2, 1)
    assert len(primary) - registry.BASE_BLOCK > 2_200_000
    newer, page, data = _dirty(primary, bytes([7]) * 4000, bytes([8]) * 4000)
    hive, report = registry.open_hive(primary, [hw.old_log(2, {page: data}, len(newer))])
    assert report.applied == 1 and hive.open("k0007").value("v").value[:4] == bytes([8]) * 4


def test_marvin32_matches_published_vectors():
    seed = 0x004FB61A001BDBCC
    for data, want in (("af", 0x48E73FC77D75DDC1), ("e70f", 0xB5F6E1FC485DBFF8), ("37f495", 0xF0B07C789B8CF7E8),
                       ("8642dc59", 0x7008F2E87E9CF556), ("153fb79826", 0xE6C08C6DA2AFA997),
                       ("0932e6246c47", 0x6F04BF1A5EA24060), ("ab427ea8d10fc7", 0xE11847E4F0678C41)):
        assert registry.marvin32(bytes.fromhex(data), seed) == want


def test_not_a_hive():
    with pytest.raises(registry.HiveError):
        registry.open_hive(b"MZ" + bytes(5000))


def test_exfat_utc_offset_field():
    """exFAT's UtcOffset: the high bit says it is recorded; seven signed bits of 15 minutes, east of UTC."""
    from cdexp.exfat import utc_offset_minutes

    assert utc_offset_minutes(0x70) is None                 # OffsetValid clear
    assert utc_offset_minutes(0x80 | 0x70) == -240          # UTC-04:00 (EDT), as the exFAT specification has it
    assert utc_offset_minutes(0x80 | 0x1C) == 420           # +07:00: what macOS 27 wrote for a Mac at UTC-07:00
    assert utc_offset_minutes(0x80 | 0x16) == 330           # UTC+05:30
    assert utc_offset_minutes(0x80 | 0x40) == -960          # the most negative, UTC-16:00


class _DiskStandIn:
    """A DiskState in the tests: a new one for each image opened under a name, as the library makes."""
    disk = None


def test_gui_routes_for_the_time_zone_and_a_registry_key(tmp_path, monkeypatch):
    """GET .../timezone and .../registry, over an index whose SYSTEM hive the hive writer made."""
    import threading
    from types import SimpleNamespace

    from cdexp.gui import server as gui_server
    from cdexp.gui.state import SharedIndex
    from cdexp.index import Index

    hive = hw.hive(_system({**XP_CENTRAL, "TimeZoneKeyName": (hw.REG_SZ, "Central Standard Time")}))
    contents = {"/Windows/System32/config/SYSTEM": hive}
    index = Index(tmp_path / "i.sqlite")
    blank = (None,) * 7
    index._insert([("/", None, "", "dir", 0, 5, 0, *blank),
                   ("/Windows/System32/config/SYSTEM", "/Windows/System32/config", "SYSTEM", "file", len(hive), 40, 0,
                    *blank)])
    index._finish({"fs_type": "ntfs"})
    index.db.close()
    shared = SharedIndex(tmp_path / "i.sqlite")
    reads = []

    def stream(volume, disk, row, **_):
        reads.append(row["path"])
        return iter([contents[row["path"]]])

    monkeypatch.setattr(gui_server.files, "stream", stream)
    monkeypatch.setattr("cdexp.timezone.files.stream", stream)
    state = SimpleNamespace(fs_lock=threading.RLock(), index_lock=threading.Lock(), require_index=lambda: shared,
                            open_volume=lambda: SimpleNamespace(fs_type="ntfs"), disk_state=_DiskStandIn())
    app = gui_server.App.__new__(gui_server.App)
    app.volume = lambda name, label: state
    app._hives, app.lock = {}, threading.Lock()
    found = app.timezone("d", "0")["found"]
    assert found[0]["name"] == "Central Standard Time" and found[0]["active_offset"] == -300
    key = app.registry_key("d", "0", {"hive": "/windows/system32/config/system", "key": "Select"})
    assert {v["name"]: v["data"] for v in key["values"]}["Current"] == 1 and key["hive"] == "/Windows/System32/config/SYSTEM"
    app.registry_key("d", "0", {"hive": "/Windows/System32/config/SYSTEM", "key": ""})
    assert reads.count("/Windows/System32/config/SYSTEM") == 2          # once for timezone, once for /registry
    with pytest.raises(gui_server.ApiError) as missing:
        app.registry_key("d", "0", {"hive": "/Windows/System32/config/SYSTEM", "key": "NoSuchKey"})
    assert missing.value.code == "no_key"
    with pytest.raises(gui_server.ApiError):
        app.registry_key("d", "0", {"hive": ""})
    key = app.registry_key("d", "0", {"hive": "/Windows/System32/config/SYSTEM", "segments": '["Select"]'})
    assert key["segments"] == ["Select"] and {v["name"] for v in key["values"]} >= {"Current"}
    assert app.registry_key("d", "0", {"hive": "/Windows/System32/config/SYSTEM", "key": "select"})["notes"] == []
    # clock_corrected=1: the key's times against the clock changes the volume's logs hold, beside those as recorded
    from cdexp import cli, ops

    change = {"large": True, "wrong_since": "2004-08-19T17:00:00Z", "old_time": "2004-08-19T18:00:00Z",
              "jump_seconds": -3600.0, "logged_again": 0, "record": 7, "log": "System"}
    monkeypatch.setattr(ops, "run_clock_changes", lambda *a: SimpleNamespace(rows=[change], summary={}))
    known = ops.clock_known(SimpleNamespace(volume=SimpleNamespace(fs_type="ntfs")))
    state.clock = lambda: (known, ["a note"])
    query = {"hive": "/Windows/System32/config/SYSTEM", "key": "ControlSet001/Control/TimeZoneInformation"}
    plain, key = app.registry_key("d", "0", query), app.registry_key("d", "0", {**query, "clock_corrected": "1"})
    assert key["written"] == plain["written"] and "written_corrected" not in plain and "clock_notes" not in plain
    assert key["written_corrected"] == key["written"] - 3600 * 10**9 == cli._when("2004-08-19T16:20:02.7494704Z")
    assert key["written_estimated"] is None and key["clock_notes"] == ["a note", ops.REGISTRY_ELSEWHERE]
    assert "written_corrected" not in app.registry_key("d", "0", query)         # the parsed hive kept is not marked
    with pytest.raises(gui_server.ApiError) as bad:
        app.registry_key("d", "0", {"hive": "/Windows/System32/config/SYSTEM", "segments": "Select"})
    assert bad.value.code == "bad_request"
    # The engineering review's D-807 (2026-12-15): the name "d" re-pointed at another image (a new DiskState) with a
    # hive at the same path and ref: the cache served the old image's hive. Now it is parsed from the new one.
    contents["/Windows/System32/config/SYSTEM"] = hw.hive(_system(XP_CENTRAL, current=2))
    before = reads.count("/Windows/System32/config/SYSTEM")
    state.disk_state = _DiskStandIn()
    key = app.registry_key("d", "0", {"hive": "/Windows/System32/config/SYSTEM", "key": "Select"})
    assert {v["name"]: v["data"] for v in key["values"]}["Current"] == 2
    assert reads.count("/Windows/System32/config/SYSTEM") == before + 1
    app.registry_key("d", "0", {"hive": "/Windows/System32/config/SYSTEM", "key": "Select"})     # the same: cached
    assert reads.count("/Windows/System32/config/SYSTEM") == before + 1

    assert "timezone" in gui_server.FEATURES and "registry" in gui_server.FEATURES and "registry-segments" in \
        gui_server.FEATURES and "registry-case-duplicates" in gui_server.FEATURES


def test_the_registry_route_shows_a_hive_without_its_logs(tmp_path, monkeypatch):
    """without_logs=1: the hive file alone, its logs named and not read; kept apart from the same hive with them."""
    import threading
    from types import SimpleNamespace

    from cdexp.gui import server as gui_server
    from cdexp.gui.state import SharedIndex
    from cdexp.index import Index

    primary = hw.hive(_system(XP_CENTRAL), 7, 7)
    newer, page, data = _dirty(primary, "Central Standard".encode("utf-16-le"), "Eastern Standard".encode("utf-16-le"))
    folder, path = "/Windows/System32/config", "/Windows/System32/config/SYSTEM"
    contents = {path: primary, path + ".LOG1": hw.new_log(7, [[(page * 512, data)]], len(newer))}
    index = Index(tmp_path / "i.sqlite")
    blank = (None,) * 7
    index._insert([("/", None, "", "dir", 0, 5, 0, *blank),
                   *[(p, folder, p.rsplit("/", 1)[1], "file", len(c), 40 + n, 0, *blank) for n, (p, c) in enumerate(contents.items())]])
    index._finish({"fs_type": "ntfs"})
    index.db.close()
    shared, reads = SharedIndex(tmp_path / "i.sqlite"), []
    monkeypatch.setattr(gui_server.files, "stream", lambda volume, disk, row, **_: reads.append(row["path"]) or iter([contents[row["path"]]]))
    state = SimpleNamespace(fs_lock=threading.RLock(), index_lock=threading.Lock(), require_index=lambda: shared,
                            open_volume=lambda: SimpleNamespace(fs_type="ntfs"), disk_state=_DiskStandIn())
    app = gui_server.App.__new__(gui_server.App)
    app.volume = lambda name, label: state
    app._hives, app.lock = {}, threading.Lock()

    def shown(**more):
        key = app.registry_key("d", "0", {"hive": path, "key": "ControlSet001/Control/TimeZoneInformation", **more})
        return {v["name"]: v["data"] for v in key["values"]}["StandardName"], key["replay"]
    for _ in range(2):                                  # the second time each from the cache
        name, replay = shown(without_logs="1")
        assert name == "Central Standard Time" and replay["applied"] == 0
        assert [n for n in replay["notes"] if "as asked" in n and path + ".LOG1 (ref 41)" in n]
        assert (path + ".LOG1" in reads) == bool(_)     # not read for it
        name, replay = shown()
        assert name == "Eastern Standard Time" and replay["applied"] == 1 and not any("as asked" in n for n in replay["notes"])
    with pytest.raises(gui_server.ApiError) as both:
        shown(without_logs="1", out_of_sequence="1")
    assert both.value.status == 400
    assert "registry-without-logs" in gui_server.FEATURES


def test_timezone_text_escapes_what_the_evidence_says():
    from cdexp.cli import timezone_lines

    finding = {"source": "Windows registry", "artifact": "/Windows/System32/config/SYSTEM", "logs": [],
               "name": "Evil\x1b]0;owned\x07 Time", "standard_name": "x\x1b[31m", "daylight_name": None,
               "standard_offset": -300, "daylight_offset": None, "active_offset": -300, "daylight_starts": None,
               "standard_starts": None, "written": 0, "key": "ControlSet001\\Control\\TimeZoneInformation",
               "replay": {"dirty": False, "format": None, "applied": 0, "notes": ["note\x1b[2J"]}, "notes": []}
    text = "\n".join(timezone_lines(finding))
    assert "\x1b" not in text and "\x07" not in text and "UTC-05:00" in text


def test_a_log_cannot_make_the_replay_allocate_more_than_the_hive_and_logs_hold():
    """A crafted log claiming a hive bins area near 2 GiB is refused before anything is allocated."""

    primary = hw.hive(_system(XP_CENTRAL), 7, 6)
    huge = (1 << 31) - 8192
    _, report = registry.open_hive(primary, [hw.new_log(6, [[(0, primary[4096:4608])]], huge)])
    assert report.applied == 0 and any("impossible hive size" in n for n in report.notes)
    _, report = registry.open_hive(primary, [hw.old_log(7, {0: primary[4096:4608]}, huge)])
    assert report.applied == 0 and any("impossible hive size" in n for n in report.notes)


def test_every_system_hive_on_any_file_system(monkeypatch, tmp_path):
    """A collection (KAPE's C/Windows/...), an archive's members, and Windows.old beside the current Windows: each
    hive is a finding, whatever the volume's file system (the cdexp MCP server found a tar was skipped)."""
    india = {**XP_CENTRAL, "Bias": (hw.REG_DWORD, -330), "TimeZoneKeyName": (hw.REG_SZ, "India Standard Time")}
    files = {"/Windows/System32/config/SYSTEM": hw.hive(_system(india)),
             "/Windows.old/WINDOWS/system32/config/system": hw.hive(_system(XP_CENTRAL)),
             "/Windows/System32/config/SYSTEM.bak": b"not a hive", "/notes/system": b"not a hive either"}
    found = _windows(files, monkeypatch, tmp_path)
    assert [(f["artifact"], f["name"]) for f in found] == [
        ("/Windows/System32/config/SYSTEM", "India Standard Time"),
        ("/Windows.old/WINDOWS/system32/config/system", "Central Standard Time")]
    kape = {"/C/Windows/System32/config/SYSTEM": hw.hive(_system(XP_CENTRAL))}
    for fs_type in ("archive", "ext", "fat"):
        found = [f for f in _windows(kape, monkeypatch, tmp_path, fs_type) if f["source"] == "Windows registry"]
        assert [f["name"] for f in found] == ["Central Standard Time"], fs_type


def test_decoy_and_damaged_hives_cannot_hide_the_real_one(monkeypatch, tmp_path):
    """Files a user can plant at .../System32/config/SYSTEM (shorter paths, damaged, more than the cap) neither push
    Windows' own hive out of the report nor stop it being read (automated security review)."""
    files = {f"/u{i:02}/System32/config/SYSTEM": b"regf" + bytes(5000) for i in range(timezone.MAX_HIVES + 4)}
    files["/Windows/System32/config/SYSTEM"] = hw.hive(_system(XP_CENTRAL))
    found = _windows(files, monkeypatch, tmp_path)
    assert found[0]["artifact"] == "/Windows/System32/config/SYSTEM" and found[0]["location"] == "system"
    assert found[0]["name"] == "Central Standard Time"
    planted = [f for f in found[1:] if f["artifact"]]
    assert len(planted) == timezone.MAX_HIVES - 1 and all(f["location"] == "elsewhere" and f["error"] for f in planted)
    assert found[-1]["artifact"] is None and "only the first" in found[-1]["error"]
    from cdexp.cli import timezone_lines

    assert any(line.startswith("error:") for line in timezone_lines(planted[0]))


def test_a_hive_that_breaks_the_parser_mid_walk_is_one_error(monkeypatch, tmp_path):
    """Any exception reading one hive (a crafted hive can make the parser raise struct.error, IndexError, ...) becomes
    that hive's error; Windows' own hive is still read."""
    import struct as _struct

    files = {"/Windows/System32/config/SYSTEM": hw.hive(_system(XP_CENTRAL)),
             "/x/System32/config/SYSTEM": hw.hive(_system(XP_CENTRAL))}
    original = timezone.windows

    def windows(volume, disk, index, row, **options):
        if row["path"].startswith("/x/"):
            raise _struct.error("unpack requires a buffer of 4 bytes")
        return original(volume, disk, index, row, **options)

    monkeypatch.setattr(timezone, "windows", windows)
    found = _windows(files, monkeypatch, tmp_path)
    assert found[0]["name"] == "Central Standard Time"
    assert found[1]["artifact"] == "/x/System32/config/SYSTEM"
    assert found[1]["error"] == "the hive cannot be read: error: unpack requires a buffer of 4 bytes"


def test_a_key_whose_name_holds_a_slash_is_read_by_segments():
    """The cdexp MCP server's round 16: Java preferences' keys (an upper-case letter written "/" and the letter, as
    "/I/P/Scan") could not be named by a path."""
    root = hw.Key("ROOT")
    prefs = root.key("Software").key("JavaSoft").key("Prefs").key("/I/P/Scan")
    prefs.value("last/I/P", hw.REG_SZ, "192.0.2.0")
    hive, _ = registry.open_hive(hw.hive(root))
    key = registry.key_json(hive, "", segments=["Software", "JavaSoft", "Prefs", "/I/P/Scan"])
    assert key["segments"] == ["Software", "JavaSoft", "Prefs", "/I/P/Scan"]
    assert [v["name"] for v in key["values"]] == ["last/I/P"]
    with pytest.raises(KeyError):
        registry.key_json(hive, "Software/JavaSoft/Prefs//I/P/Scan")          # the path form splits the name
    with pytest.raises(KeyError):
        registry.key_json(hive, "", segments=["Software", "Nope"])


def test_java_preferences_are_also_given_as_the_program_wrote_them():
    """The MCP server's eval round r1205 (item 10): an agent could not match feeder.ipRange against the stored name,
    feeder.ip/Range. Under JavaSoft\\Prefs each name, and each text value, is also given decoded (java_name,
    java_data); name and data stay as the hive stores them, and a key elsewhere is untouched."""
    root = hw.Key("ROOT")
    software = root.key("Software")
    node = software.key("JavaSoft").key("Prefs").key("ipscan")
    node.key("/Sub/Node")
    node.value("feeder.ip/Range", hw.REG_SZ, "192.0.2.1 - 192.0.2.254 /Range /C:\\x")
    node.value("ports", hw.REG_SZ, "80,443,8080")
    node.value("/!abc", hw.REG_SZ, "x")
    other = software.key("Other")
    other.value("a/B", hw.REG_SZ, "/C")
    hive, _ = registry.open_hive(hw.hive(root))
    key = registry.key_json(hive, "Software\\JavaSoft\\Prefs\\ipscan")
    values = {v["name"]: v for v in key["values"]}
    assert values["feeder.ip/Range"]["java_name"] == "feeder.ipRange"
    assert values["feeder.ip/Range"]["data"] == "192.0.2.1 - 192.0.2.254 /Range /C:\\x"          # as stored
    assert values["feeder.ip/Range"]["java_data"] == "192.0.2.1 - 192.0.2.254 Range C:/x"
    assert "java_name" not in values["ports"] and "java_data" not in values["ports"]             # nothing to decode
    assert "java_name" not in values["/!abc"]
    assert key["subkeys"][0]["java_name"] == "SubNode"
    assert any(n.startswith("a Java program's preferences") and "1 name(s) in Java's second encoding" in n
               for n in key["notes"])
    plain = registry.key_json(hive, "Software\\Other")
    assert "java_name" not in plain["values"][0] and not any("Java" in n for n in plain["notes"])


def test_the_reg_command_prints_java_names_beside_the_stored_ones(monkeypatch, capsys):
    """The plain listing, not only --json, says what a Java program called a preference and what it held."""
    from types import SimpleNamespace

    from cdexp import cli, files

    root = hw.Key("ROOT")
    node = root.key("Software").key("JavaSoft").key("Prefs").key("ipscan")
    node.key("/Sub/Node")
    node.value("feeder.ip/Range", hw.REG_SZ, "/Range 192.0.2.1")
    node.value("ports", hw.REG_SZ, "80,443")
    raw = hw.hive(root)

    class Session:
        volume = disk = None
        case_insensitive = False
        index = SimpleNamespace(lookup_all=lambda path, case_insensitive=False: [])     # no logs

        def __init__(self, args):
            pass

        def entry(self, path):
            return {"kind": "file", "size": len(raw), "path": path, "deleted": 0, "ref": 5}

        def close(self):
            pass

    monkeypatch.setattr(cli, "Session", Session)
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: [raw])
    cli.cmd_reg(SimpleNamespace(hive="/NTUSER.DAT", key="Software\\JavaSoft\\Prefs\\ipscan", segments=None,
                                json=False, apply_unordered_logs=False))
    out = capsys.readouterr().out.splitlines()
    assert any(line.rstrip().endswith("/Sub/Node\\  (Java name: SubNode)") for line in out)
    assert any("feeder.ip/Range = /Range 192.0.2.1  (Java name: feeder.ipRange)  (Java value: Range 192.0.2.1)"
               in line for line in out)
    assert any(line.rstrip().endswith("ports = 80,443") for line in out)          # nothing to decode: nothing added


def test_the_reg_and_stat_commands_parse():
    """Adding --segment dropped the line that began the stat command, so stat's PATH landed on reg and every reg call
    failed ("the following arguments are required: path"), as the cdexp MCP server found."""
    from cdexp import cli

    args = cli.build_parser().parse_args(["reg", "disk", "/Users/x/NTUSER.DAT", "--segment", "Software",
                                          "--segment", "/I/P/Scan"])
    assert (args.func, args.key, args.segments) == (cli.cmd_reg, "", ["Software", "/I/P/Scan"])
    assert cli.build_parser().parse_args(["reg", "disk", "/SYSTEM", "Select"]).key == "Select"
    assert cli.build_parser().parse_args(["stat", "disk", "/x"]).func == cli.cmd_stat


def _rewritten(hive: bytes, name: str, new: str) -> bytes:
    """`hive` with the string value `name` rewritten in place as Windows does with a shorter one: the new text and
    its terminator over the start of the same data cell, the value's length cut; the old tail stays in the cell."""
    import struct

    data = bytearray(hive)
    vk = data.find(b"vk" + struct.pack("<H", len(name)))
    while vk >= 0 and data[vk + 20:vk + 20 + len(name)] != name.encode():
        vk = data.find(b"vk" + struct.pack("<H", len(name)), vk + 1)
    where = struct.unpack_from("<I", data, vk + 8)[0]
    text = (new + "\0").encode("utf-16-le")
    data[4096 + where + 4:4096 + where + 4 + len(text)] = text
    struct.pack_into("<I", data, vk + 4, len(text))
    return bytes(data)


def _zones(*names) -> bytes:
    """A SOFTWARE hive whose Time Zones list holds `names` as (key name, Bias, DaylightBias, daylight?)."""
    import struct

    root = hw.Key("CMI-CreateHive{199DAFC2-6F16-4946-BF90-5A3FC3A60902}")
    zones = root.key("Microsoft").key("Windows NT").key("CurrentVersion").key("Time Zones")
    for name, bias, daylight in names:
        tzi = struct.pack("<iii", bias, 0, -60) + bytes(16) + (struct.pack("<8H", 0, 3, 0, 2, 2, 0, 0, 0) if daylight
                                                              else bytes(16))
        zones.key(name).value("TZI", hw.REG_BINARY, tzi).value("Std", hw.REG_SZ, name)
    return hw.hive(root)


def test_an_earlier_zone_left_in_the_value_s_cell(monkeypatch, tmp_path):
    """The cdexp MCP server's round 25: the Africa DFIR 2021 Windows 10 image says UTC, and its agent could only infer
    from logs that it had been UTC-7. TimeZoneKeyName's data cell still ends "fic Standard Time": "UTC" was written
    over "Pacific Standard Time"; of the machine's own zones, one of that length ends so."""
    system = _rewritten(hw.hive(_system({**XP_CENTRAL, "Bias": (hw.REG_DWORD, 0),
                                          "TimeZoneKeyName": (hw.REG_SZ, "Pacific Standard Time")})),
                        "TimeZoneKeyName", "UTC")
    software = _zones(("Pacific Standard Time", 480, True), ("West Pacific Standard Time", -600, False),
                      ("UTC", 0, False))
    found, = _windows({"/Windows/System32/config/SYSTEM": system, "/Windows/System32/config/SOFTWARE": software},
                      monkeypatch, tmp_path)
    assert found["name"] == "UTC"
    (earlier,) = found["earlier"]
    assert (earlier["value"], earlier["remains"], earlier["covered"]) == ("TimeZoneKeyName", "fic Standard Time", 4)
    assert earlier["candidates"] == [{"name": "Pacific Standard Time", "standard_offset": -480,
                                      "daylight_offset": -420}]          # West Pacific is longer: it does not fit
    alone, = _windows({"/Windows/System32/config/SYSTEM": system}, monkeypatch, tmp_path)
    assert alone["earlier"][0]["candidates"] == [] and not alone["earlier"][0]["zones_read"]
    plain, = _windows({"/WINDOWS/system32/config/system": hw.hive(_system(XP_CENTRAL))}, monkeypatch, tmp_path)
    assert plain["earlier"] == []                                       # a value that fills its cell: nothing earlier



def test_the_system_logs_uptime_events_date_the_change(monkeypatch, tmp_path):
    """The cdexp MCP server's round 27, item 4: `earlier` said what the zone had been, not when it changed. The System
    log's daily uptime events (EventLog 6013) name the zone in force: the last naming Pacific and the first naming
    UTC bound the change. Runs follow record numbers, not the logged times, as the clock may have jumped."""
    import datetime

    from cdexp import evtx

    def uptime(record, day, text):
        return evtx.Record(record=record, time_created=datetime.datetime(2021, 4, day, 12, tzinfo=datetime.timezone.utc),
                           event_id=6013, level=4, provider="EventLog", channel="System", computer=None, user_sid=None,
                           data={"Data": ["", "", "", "", "866", "60", text]}, chunk=0)
    records = [uptime(10, 20, "480 Pacific Standard Time"), uptime(11, 21, "480 Pacific Standard Time"),
               uptime(12, 19, "0 UTC"),                     # logged "earlier", by a clock set back: order by record
               uptime(13, 25, "0 UTC")]
    monkeypatch.setattr(evtx, "read", lambda data, problems: iter(records))
    system = _rewritten(hw.hive(_system({**XP_CENTRAL, "Bias": (hw.REG_DWORD, 0),
                                          "TimeZoneKeyName": (hw.REG_SZ, "Pacific Standard Time")})),
                        "TimeZoneKeyName", "UTC")
    software = _zones(("Pacific Standard Time", 480, True), ("UTC", 0, False))
    hives = {"/Windows/System32/config/SYSTEM": system, "/Windows/System32/config/SOFTWARE": software,
             "/Windows/System32/winevt/Logs/System.evtx": b"(the System log)"}
    found, = _windows(hives, monkeypatch, tmp_path, history=True)
    assert [(r["zone"], r["offset"], r["events"]) for r in found["history"]] == [
        ("Pacific Standard Time", -480, 2), ("UTC", 0, 2)]
    # Round 28: the Pacific run was logged on 04-21, later than the UTC run's first record (04-19) written after it
    assert found["history"][0]["out_of_order"] == 12 and "out_of_order" not in found["history"][1]
    change = found["earlier"][0]["changed"]
    assert (change["from"], change["to"], change["last_record"], change["first_record_after"]) == (
        "Pacific Standard Time", "UTC", 11, 12)
    plain, = _windows(hives, monkeypatch, tmp_path)                 # the zone of record does not read the log
    assert "history" not in plain and "changed" not in plain["earlier"][0]


def test_keys_whose_names_differ_only_in_case_are_each_read_and_flagged():
    """The cdexp MCP server's round 12 adversarial review: `reg` opened keys through dissect.regf's subkey(), which
    caches by the lower-cased name, so a crafted hive with both Run and RUN showed Run's values under RUN too. Each
    is now opened by its own name, the pair is flagged case_duplicate, and a name only another case matches says
    which it opened."""
    root = hw.Key("ROOT")
    cv = root.key("Software").key("Microsoft").key("Windows").key("CurrentVersion")
    cv.key("Run").value("OneDrive", hw.REG_SZ, "onedrive.exe")
    cv.key("RUN").value("Updater", hw.REG_SZ, "evil.exe")
    cv.key("Explorer")
    hive, _ = registry.open_hive(hw.hive(root))
    base = "Software\\Microsoft\\Windows\\CurrentVersion\\"
    run = registry.key_json(hive, base + "Run")
    upper = registry.key_json(hive, base + "RUN")
    assert [v["name"] for v in run["values"]] == ["OneDrive"] and [v["name"] for v in upper["values"]] == ["Updater"]
    assert run["notes"] and "this is the first, 'Run', as Windows opens it" in run["notes"][0]
    # reg opens the one named exactly, and says what Windows itself opens (checked on Windows 11: the first)
    assert "named exactly 'RUN'; Windows opens the first, 'Run'" in upper["notes"][0]
    listing = registry.key_json(hive, base)
    assert {s["name"]: s.get("case_duplicate") for s in listing["subkeys"]} == {"Run": True, "RUN": True,
                                                                              "Explorer": None}
    assert any("differ only in case" in n for n in listing["notes"])
    lower = registry.key_json(hive, base + "run")      # neither exactly: the first, said so
    assert [v["name"] for v in lower["values"]] == ["OneDrive"] and "give the name exactly" in lower["notes"][0]
    assert registry.key_json(hive, base + "explorer")["notes"] == []    # one match in another case: as Windows
    assert registry.key_json(hive, "", segments=["Software", "Microsoft", "Windows", "CurrentVersion", "RUN"]
                             )["values"][0]["data"] == "evil.exe"


def test_a_key_listed_under_a_wrong_name_hint_still_opens():
    """dissect.regf's lf lookup compares the list's four-character hint first: a key whose hint is wrong (crafted
    or damaged) was listed under its parent but could not be opened by name."""
    root = hw.Key("ROOT")
    software = root.key("Software")
    software.list_kind = "lf"
    hidden = software.key("Hidden")
    hidden.hint = b"XXXX"
    hidden.value("Payload", hw.REG_SZ, "evil.exe")
    software.key("Other")
    hive, _ = registry.open_hive(hw.hive(root))
    assert [s["name"] for s in registry.key_json(hive, "Software")["subkeys"]] == ["Hidden", "Other"]
    assert registry.key_json(hive, "Software\\Hidden")["values"][0]["data"] == "evil.exe"
    assert registry.key_json(hive, "Software\\Other")["notes"] == []


def test_the_analyses_open_keys_as_reg_does(monkeypatch, tmp_path):
    """After a826212 `reg` found keys from the subkeys themselves; the analyses still went through dissect.regf's
    hive.open(). A crafted SYSTEM hive whose real TimeZoneInformation key has a wrong lf name hint, beside a decoy
    TIMEZONEINFORMATION after it, made the time zone come from the decoy. Now the first in the list is opened, as
    Windows opens it, and the decoy named."""
    root = _system(XP_CENTRAL)
    control = root.subkeys[1].subkeys[0]                       # ControlSet001\Control
    control.list_kind = "lf"
    control.subkeys[0].hint = b"XXXX"                          # TimeZoneInformation, hidden from regf's lookup
    decoy = control.key("TIMEZONEINFORMATION")
    for name, (kind, data) in {**XP_CENTRAL, "Bias": (hw.REG_DWORD, -540),
                               "StandardName": (hw.REG_SZ, "Tokyo Standard Time")}.items():
        decoy.value(name, kind, data)
    found, = _windows({"/Windows/System32/config/SYSTEM": hw.hive(root)}, monkeypatch, tmp_path)
    assert found["name"] == "Central Standard Time" and found["standard_offset"] == -360
    assert any("TIMEZONEINFORMATION" in n and "this is the first, 'TimeZoneInformation', as Windows opens it" in n
               for n in found["notes"])
    import io

    from dissect.regf import regf

    hive = regf.RegistryHive(io.BytesIO(hw.hive(root)))
    assert hive.open("ControlSet001\\Control\\TimeZoneInformation").name == "TIMEZONEINFORMATION"   # regf's own


def test_opening_many_subkeys_of_one_key_reads_its_list_once(monkeypatch):
    """The commit security review of 1f32e0b: each lookup looked through all of a key's subkeys, so a loop opening
    each of N subkeys (network's interfaces, usb's devices, shellbags' slots) did N * N work on a crafted hive."""
    from dissect.regf import regf

    root = hw.Key("ROOT")
    big = root.key("Software").key("Big")
    for i in range(3000):
        big.key(f"K{i:05}")
    hive, _ = registry.open_hive(hw.hive(root))
    calls = []
    real = regf.KeyNode.subkeys
    monkeypatch.setattr(regf.KeyNode, "subkeys", lambda self: calls.append(self.name) or real(self))
    for i in range(3000):
        assert registry.open_path(hive, f"Software\\Big\\K{i:05}").name == f"K{i:05}"
    parent = registry.open_path(hive, "Software\\Big")
    for i in range(0, 3000, 7):
        assert registry.child(parent, f"k{i:05}").name == f"K{i:05}"      # in another case: one match, as Windows
    assert calls.count("Big") == 1 and len(calls) == 3                     # ROOT, Software and Big, once each


def test_a_lookup_note_is_kept_on_the_hive_when_the_caller_keeps_none():
    """The commit security review of 1f32e0b: open_path(notes=None) dropped the note on a name several subkeys
    have; each analysis now adds the hive's own list (lookup_notes) to what it reports."""
    root = hw.Key("ROOT")
    root.key("Run")
    root.key("RUN")
    hive, _ = registry.open_hive(hw.hive(root))
    registry.open_path(hive, "run")
    registry.open_path(hive, "run")
    noted = registry.lookup_notes(hive)
    assert len(noted) == 1 and "this is the first, 'Run', as Windows opens it" in noted[0]
    assert registry.add_lookup_notes([noted[0]], hive) == noted             # never twice


def test_the_kept_indexes_stay_within_a_budget_for_the_hive(monkeypatch):
    """The commit security reviews of 2264a9c and 0a6fe08: the kept indexes stay within a budget for the hive (a
    crafted hive's lists can name the same cells again and again), and past it a loop over one wide key still reads
    its subkey list once: the least recently used indexes are let go, never the one in use."""
    from dissect.regf import regf

    monkeypatch.setattr(registry, "MAX_INDEXED", 50)
    root = hw.Key("ROOT")
    for name in ("A", "B"):
        key = root.key(name)
        for i in range(40):
            key.key(f"K{i}")
    hive, _ = registry.open_hive(hw.hive(root))
    calls = []
    real = regf.KeyNode.subkeys
    monkeypatch.setattr(regf.KeyNode, "subkeys", lambda self: calls.append(self.name) or real(self))
    assert registry.open_path(hive, "A\\K3").name == "K3"
    b = registry.open_path(hive, "B")
    for i in range(40):                                                # the budget spent: B's index is kept
        assert registry.child(b, f"K{i}").name == f"K{i}"
    assert calls.count("B") == 1 and calls.count("A") == 1
    assert hive._cdexp_indexed <= 50 or len(hive._cdexp_index_cache) == 1
    assert any("least recently used" in n for n in registry.lookup_notes(hive))
    assert registry.open_path(hive, "A\\K39").name == "K39" and calls.count("A") == 2   # A's was let go: read again


def test_keys_with_no_subkeys_count_against_the_budget(monkeypatch):
    """The commit security review of 38defcf: a key with no subkeys cost nothing, so looking up many of them grew
    the cache without bound. Each kept index costs its subkeys and one more."""
    monkeypatch.setattr(registry, "MAX_INDEXED", 150)                # the root's 100 fit; the empty keys must not
    root = hw.Key("ROOT")
    for i in range(100):
        root.key(f"E{i}")
    hive, _ = registry.open_hive(hw.hive(root))
    for i in range(100):
        key = registry.open_path(hive, f"E{i}")
        try:
            registry.child(key, "nothing")
        except KeyError:
            pass
    assert len(hive._cdexp_index_cache) <= 50 and hive._cdexp_indexed <= 150


def test_values_whose_names_differ_only_in_case_are_read_as_windows_reads_them(monkeypatch, tmp_path):
    """Values whose names differ only in case (Windows writes none; a crafted hive can): Windows' search takes the
    first in the key's value list. The time zone took the last, as a plain dict does, and other readers the first,
    with nothing said. Every reader now takes the first and names the others."""
    rules = {"bias": (hw.REG_DWORD, -540), **XP_CENTRAL}        # a decoy first, the real Bias after it
    found, = _windows({"/Windows/System32/config/SYSTEM": hw.hive(_system(rules))}, monkeypatch, tmp_path)
    assert found["standard_offset"] == 540
    assert any("'bias', 'Bias'" in n and "the first, 'bias', is read, as Windows reads it" in n
               for n in found["notes"])
    root = hw.Key("ROOT")
    key = root.key("K").value("Path", hw.REG_SZ, "first").value("PATH", hw.REG_SZ, "second")
    key.value("Other", hw.REG_SZ, "x")
    hive, _ = registry.open_hive(hw.hive(root))
    values = registry.values(registry.open_path(hive, "K"))
    assert list(values) == ["Path", "Other"] and values["path"] == "first" and "OTHER" in values
    assert registry.value(registry.open_path(hive, "K"), "pAtH") == "first"
    assert any("'Path', 'PATH'" in n for n in registry.lookup_notes(hive))
    with pytest.raises(KeyError):
        registry.value(registry.open_path(hive, "K"), "missing")


def test_a_task_whose_value_names_are_in_another_case_is_read():
    """schedtasks compared value names exactly, so a TaskCache entry written as path or id (Windows reads them
    ignoring case) was missed."""
    from cdexp import schedtasks

    root = hw.Key("ROOT")
    cache = root.key("Microsoft").key("Windows NT").key("CurrentVersion").key("Schedule").key("TaskCache")
    cache.key("Tasks").key("{1234}").value("path", hw.REG_SZ, "\\Updater")
    cache.key("Tree").key("Updater").value("id", hw.REG_SZ, "{1234}")
    hive, _ = registry.open_hive(hw.hive(root))
    tasks, tree = schedtasks.registry_tasks(hive, [])
    assert tasks["\\updater"]["guid"] == "{1234}" and tree["\\updater"]["id"] == "{1234}"


def test_a_loop_asking_one_key_for_many_values_reads_it_once(monkeypatch):
    """The commit security review of a0143b3: registry.value() read all of a key's values each call, and Explorer's
    MRU lists asked one key for each of its slots, so a crafted list cost slots x values."""
    from cdexp import explorermru, hivecells

    root = hw.Key("ROOT")
    run = root.key("Software").key("Microsoft").key("Windows").key("CurrentVersion").key("Explorer").key("RunMRU")
    letters = "abcdefghijklmnopqrstuvwxyz"
    for c in letters:
        run.value(c, hw.REG_SZ, f"cmd {c}\\1")
    run.value("MRUList", hw.REG_SZ, letters)
    hive, _ = registry.open_hive(hw.hive(root))
    calls = []
    real = hivecells.KeyNode.values
    monkeypatch.setattr(hivecells.KeyNode, "values", lambda self: calls.append(self.name) or real(self))
    rows = [e for e in explorermru.entries(hive) if e["list"] == "RunMRU"]
    assert [r["text"] for r in rows[:2]] == ["cmd a", "cmd b"] and len(rows) == 26
    assert calls.count("RunMRU") <= 2
    key = registry.open_path(hive, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU")
    before = calls.count("RunMRU")
    assert [registry.value(key, c) for c in letters][0] == "cmd a\\1"
    assert calls.count("RunMRU") - before <= 1


def test_two_tasks_keys_naming_one_path_are_both_kept():
    """The engineering review's D-418: a second TaskCache\\Tasks key naming the same path replaced the first."""
    from cdexp import schedtasks

    root = hw.Key("ROOT")
    cache = root.key("Microsoft").key("Windows NT").key("CurrentVersion").key("Schedule").key("TaskCache")
    tasks_key = cache.key("Tasks")
    tasks_key.key("{AAAA}").value("Path", hw.REG_SZ, "\\Evil")
    tasks_key.key("{BBBB}").value("Path", hw.REG_SZ, "\\Evil")
    hive, _ = registry.open_hive(hw.hive(root))
    tasks, _ = schedtasks.registry_tasks(hive, [])
    first = tasks["\\evil"]
    assert {first["guid"], *(t["guid"] for t in first.get("others", []))} == {"{AAAA}", "{BBBB}"}


def test_a_deleted_hives_logs_are_its_own_deleted_ones_and_named(monkeypatch, capsys):
    """The engineering review's D-711 (2026-12-15): reg found a hive's logs by path, preferring the live entries, so a
    deleted hive given as @REF had the live hive's logs replayed onto it, and an old-format log's pages are applied
    with no sequence check. Logs are now taken in the hive's own state, one each (two such: none, said), and named."""
    import json as _json
    from types import SimpleNamespace

    from cdexp import cli, files

    root = hw.Key("ROOT")
    root.key("Software")
    raw = hw.hive(root)
    primary = {"kind": "file", "size": len(raw), "path": "/NTUSER.DAT", "deleted": 1, "ref": 90}
    logs = {"/NTUSER.DAT.LOG1": [{"kind": "file", "size": 10, "path": "/NTUSER.DAT.LOG1", "deleted": 0, "ref": 91},
                                 {"kind": "file", "size": 10, "path": "/NTUSER.DAT.LOG1", "deleted": 1, "ref": 92}],
            "/NTUSER.DAT.LOG2": [{"kind": "file", "size": 10, "path": "/NTUSER.DAT.LOG2", "deleted": 1, "ref": 93},
                                 {"kind": "file", "size": 10, "path": "/NTUSER.DAT.LOG2", "deleted": 1, "ref": 94}]}

    class Session:
        volume = disk = None
        case_insensitive = False
        index = SimpleNamespace(lookup_all=lambda path, case_insensitive=False: logs.get(path, []))

        def __init__(self, args):
            pass

        def entry(self, path):
            return primary

        def close(self):
            pass

    streamed, given = [], []
    original = registry.open_hive
    monkeypatch.setattr(cli, "Session", Session)
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: streamed.append(row["ref"]) or [raw])
    monkeypatch.setattr(registry, "open_hive", lambda p, l, unordered=False: (given.append(len(l)), original(p, []))[1])
    cli.cmd_reg(SimpleNamespace(hive="@90", key="", segments=None, json=True, apply_unordered_logs=False))
    out = _json.loads(capsys.readouterr().out)
    assert streamed == [90, 92] and given == [1]                        # the hive, and its own deleted .LOG1 only
    assert out["replay"]["logs"] == [{"path": "/NTUSER.DAT.LOG1", "ref": 92, "deleted": True}]
    assert any(".LOG2 files share this hive's path: none replayed" in n for n in out["replay"]["notes"])
    big = {"kind": "file", "size": 3 << 30, "path": "/NTUSER.DAT.LOG", "deleted": 1, "ref": 95}
    rows, notes = registry.log_entries(SimpleNamespace(lookup_all=lambda p, case_insensitive=True:
                                                       [big] if p.endswith(".LOG") else []), primary, True, 2 << 30)
    assert rows == [] and notes and "not replayed: larger than" in notes[0]       # left out, and said


def test_a_keys_times_are_clock_corrected(monkeypatch, capsys):
    """The MCP server's round r1225: registry times had no clock correction. Each key's time is judged by the clock
    changes; nothing else of the key changes; and the correction keeps the time's 100 ns."""
    from types import SimpleNamespace

    from cdexp import cli, ops

    # 2024-03-01T12:00:00.1234567Z, and two days later
    noon = cli._when("2024-03-01T12:00:00.1234567Z")
    assert noon % 10**9 == 123_456_700
    key = {"path": "A", "written": noon + 2 * 86400 * 10**9, "notes": [], "values": [], "subkeys": [
        {"name": "one", "written": noon}, {"name": "two", "written": noon + 2 * 86400 * 10**9},
        {"name": "none", "written": None}]}
    monkeypatch.setattr(registry, "open_hive", lambda *a: (None, registry.Replay(dirty=False)))
    monkeypatch.setattr(registry, "key_json", lambda *a, **k: json.loads(json.dumps(key)))
    monkeypatch.setattr(registry, "log_entries", lambda *a: ([], []))
    change = {"large": True, "wrong_since": "2024-03-01T06:00:00Z", "old_time": "2024-03-01T18:00:00Z",
              "jump_seconds": -3600.0, "logged_again": 0, "record": 7, "log": "System"}
    monkeypatch.setattr(ops, "run_clock_changes", lambda s, o, l: SimpleNamespace(rows=[change], summary={}))
    volume = SimpleNamespace(fs_type="ntfs")
    monkeypatch.setattr(cli, "Session", lambda args: SimpleNamespace(
        volume=volume, disk=None, index=None, case_insensitive=True, close=lambda: None,
        entry=lambda path: {"kind": "file", "size": 0, "path": path}))
    monkeypatch.setattr(cli.files, "stream", lambda *a: iter([b""]))

    def run(*options):
        args = cli.build_parser().parse_args(["reg", "disk", "/SOFTWARE", "A", *options])
        args.func(args)
        return capsys.readouterr()
    plain, given = json.loads(run("--json").out), json.loads(run("--json", "--clock-corrected").out)
    assert given.pop("clock_corrected") == {"corrected": 1, "not known": 2}
    one, two, none = given["subkeys"]
    assert one["written_corrected"] == noon - 3600 * 10**9 and one["clock_note"].startswith("written -3600 s")
    assert two["written_corrected"] is None and "clock here is not known" in two["clock_note"]
    assert none["written_corrected"] is None and none["clock_note"] is None
    for item in (given, *given["subkeys"]):
        del item["written_corrected"], item["clock_note"], item["written_estimated"]
    assert given == plain
    shown = run("--clock-corrected")
    assert "one\\  (corrected 2024-03-01T11:00:00.1234567Z: -3600 s (clock change, record 7))" in shown.out
    assert "two\\  (clock note 1)" in shown.out and "clock note 1: written: the clock here is not known" in shown.err
    assert "clock note 2" not in shown.err and "none\\\n" in shown.out
    assert "corrected" not in run().out
    volume.fs_type = "fat"
    with pytest.raises(SystemExit, match="NTFS"):
        run("--clock-corrected")


def test_a_key_time_no_calendar_holds_does_not_end_the_clock_correction(monkeypatch):
    """The commit security review of f3a56e49: a key time whose corrected value falls outside years 1 to 9999 (a
    crafted hive, clock change or both) ended `reg --clock-corrected`, and no key was shown."""
    from types import SimpleNamespace

    from cdexp import cli, ops

    first = cli._when("0001-01-01T00:30:00Z")
    change = {"large": True, "wrong_since": "0001-01-01T00:00:00Z", "old_time": "0001-01-01T06:00:00Z",
              "jump_seconds": -3600.0, "logged_again": 0, "record": 7, "log": "System"}
    monkeypatch.setattr(ops, "run_clock_changes", lambda s, o, l: SimpleNamespace(rows=[change], summary={}))
    session = SimpleNamespace(volume=SimpleNamespace(fs_type="ntfs"))
    key = {"written": first, "subkeys": [{"name": "far", "written": 10**21},
                                         {"name": "one", "written": first + 2 * 3600 * 10**9}]}
    cli._reg_clock(session, key)
    assert key["written_corrected"] is None and key["written"] == first
    assert key["clock_note"].startswith("written -3600 s") and key["clock_note"].endswith(
        "the corrected time is outside the years that can be read")
    far, one = key["subkeys"]
    assert far["written_corrected"] is None and ops.UNREAD_TIME in far["clock_note"]
    assert one["written_corrected"] == first + 3600 * 10**9 and "outside" not in one["clock_note"]


def test_values_under_a_budget_are_weighed_before_they_are_read(monkeypatch):
    """The commit security review of 9f5fff57: the budget was checked after a value had been read. What a value declares
    is compared first; a smaller one after it is still read; and a REG_MULTI_SZ is charged for each of its strings."""
    from cdexp import hivecells

    root = hw.Key("ROOT")
    key = root.key("K").value("big", hw.REG_BINARY, bytes(9000)).value("small", hw.REG_BINARY, b"x" * 100)
    key.value("many", 7, "a\0".encode("utf-16-le") * 1000 + b"\0\0").value("n" * 300, hw.REG_BINARY, bytes(9000))
    read = []
    data = hivecells.KeyValue.data.func
    monkeypatch.setattr(hivecells.KeyValue, "data", property(lambda self: read.append(self.name) or data(self)))
    hive, _ = registry.open_hive(hw.hive(root))
    notes: list = []
    found = registry.values(registry.open_path(hive, "K"), notes, max_bytes=8000)
    assert list(found) == ["small"] and set(read) == {"small"}
    assert found.held == 100 + registry.HELD_EACH + 2 * len("small")
    (note,) = notes
    assert note.startswith("key 'K': 3 value(s) not read, 22002 bytes as declared, more than the 7826 left")
    assert "'big', 'many', 'nnn" in note and "... (300 characters)" in note and len(note) < 500
    assert registry.held_bytes(["", "a"]) == 3 * registry.HELD_EACH + 2
    # without a budget all are read, with nothing said and nothing counted
    notes = []
    found = registry.values(registry.open_path(hive, "K"), notes)
    assert list(found) == ["big", "small", "many", "n" * 300] and not notes and found.held == 0


def test_a_value_is_weighed_against_what_the_ones_before_it_left(monkeypatch):
    """Each of the two fits the budget, not both: the second is not even read."""
    from cdexp import hivecells

    root = hw.Key("ROOT")
    root.key("K").value("one", hw.REG_BINARY, bytes(5000)).value("two", hw.REG_BINARY, bytes(5001))
    read = []
    data = hivecells.KeyValue.data.func
    monkeypatch.setattr(hivecells.KeyValue, "data", property(lambda self: read.append(self.name) or data(self)))
    hive, _ = registry.open_hive(hw.hive(root))
    assert list(registry.values(registry.open_path(hive, "K"), [], max_bytes=8000)) == ["one"] and set(read) == {"one"}


@pytest.mark.parametrize("raw,grown", [
    (b"x" * 4001, 2 * 4001), ("\ud83d".encode("utf-16-le", "surrogatepass") * 2000, 2 * 6 * 2000)])
def test_text_that_grows_as_it_is_decoded_stays_within_the_budget(raw, grown):
    """8-bit text is twice its bytes as UTF-16, and half a surrogate pair is written in six characters."""
    root = hw.Key("ROOT")
    root.key("K").values.append(("v", hw.REG_SZ, raw))
    held = grown + registry.HELD_EACH + 2
    for budget, names in ((held, ["v"]), (held - 1, [])):
        hive, _ = registry.open_hive(hw.hive(root))
        notes: list = []
        found = registry.values(registry.open_path(hive, "K"), notes, max_bytes=budget)
        assert list(found) == names and found.held == (held if names else 0)
        assert any("1 value(s) not read" in n for n in notes) is not bool(names)


def test_big_data_is_weighed_by_its_segments():
    """Big data's segments are counted in its own header: 65,535 of one shared cell is a gigabyte whatever the size says."""
    import types

    def value(size, segments):
        cell = types.SimpleNamespace(cell=types.SimpleNamespace(Count=segments))
        return types.SimpleNamespace(size=size, is_big_value=True, type=3, cell=types.SimpleNamespace(Data=1),
                                     hive=types.SimpleNamespace(cell=lambda offset: cell))
    assert registry._most_held(value(20_000, 65_535)) > 10**9
    assert registry._most_held(value(20_000, 2)) == registry.HELD_EACH + 2 * registry.BIG_SEGMENT
