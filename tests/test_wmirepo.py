"""WMI event subscriptions in `persistence` (cdexp/wmirepo.py), on repositories made here. The layout of a record, of a page and of a
mapping file is that of three published images (Windows XP, 7 and 10), which the reader was run on."""

import hashlib
import io
import struct

import pytest
from test_winpersist import SOFTWARE, SYSTEM, _run, _software, _system

from cdexp import files, winpersist, wmirepo

FOLDER = "/Windows/System32/wbem/Repository"
ADMIN = struct.pack("<BB6s2I", 1, 2, b"\0\0\0\0\0\5", 32, 544)
WRITTEN = 133_500_000_000_000_000


def record(of: str, old=False, sid=ADMIN, own: str | None = None, dynamic=1, written=WRITTEN, **values) -> bytes:
    """One instance as Windows writes it: the hash of its class, two times, the state and the place of each property, its data."""
    name = hashlib.md5 if old else hashlib.sha256
    region, places = bytearray(), {}

    def put(data: bytes) -> int:
        region.extend(data)
        return len(region) - len(data)

    def text(value: str) -> bytes:
        try:
            return b"\0" + value.encode("latin-1") + b"\0"
        except UnicodeEncodeError:
            return b"\1" + value.encode("utf-16-le") + b"\0\0"

    at = put(text(own or of))
    for key, value in values.items():
        places[key] = put(text(value))
    if sid:
        places["CreatorSID"] = put(struct.pack("<I", len(sid)) + sid)
    states, slots = 0, b""
    for i, (label, kind) in enumerate(wmirepo.CLASSES[of]):
        states |= (0 if label in places else 1) << 2 * i
        slots += places.get(label, 0).to_bytes(wmirepo.WIDTHS[kind], "little")
    count = len(wmirepo.CLASSES[of])
    return (name(of.upper().encode("utf-16-le")).hexdigest().upper().encode("utf-16-le") + struct.pack("<QQIIB", written, 1, 0, at, 0)
            + states.to_bytes((2 * count + 7) // 8, "little") + slots + struct.pack("<IBI", 4, dynamic, len(region) | 0x80000000) + bytes(region))


def page(*records: bytes, listed: int | None = None) -> bytes:
    """A page with a table of its records; `listed`: how many of them the table has (the others are deleted). A record longer than a
    page gives the pages after it too."""
    at, table, body = 16 * (len(records) + 1), b"", b""
    for i, data in enumerate(records):
        if listed is None or i < listed:
            table += struct.pack("<4I", i + 1, at + len(body), len(data), 0)
        body += data
    whole = table.ljust(at, b"\0") + body
    return whole.ljust(-(-len(whole) // wmirepo.PAGE) * wmirepo.PAGE, b"\0")


def mapped(pages: list[int], version=1, old=False) -> bytes:
    if old:
        return struct.pack("<4I", 0xABCD, version, 99, len(pages)) + struct.pack(f"<{len(pages)}I", *pages) + struct.pack("<3I", 1, 7, 0xDCBA)
    return (struct.pack("<6I", 0xABCD, version, 2, 1, 99, len(pages)) + b"".join(struct.pack("<6I", p, 0, 0, 0, 0, 0) for p in pages)
            + struct.pack("<3I", 1, 7, 0xDCBA))


def bound(consumer: str, name: str, event="ev", before="", old=False, sid=ADMIN) -> bytes:
    return record("__FilterToConsumerBinding", old, sid, Consumer=f'{before}{consumer}.Name="{name}"', Filter=f'{before}__EventFilter.Name="{event}"')


EVENT = record("__EventFilter", Name="ev", Query="SELECT * FROM X", QueryLanguage="WQL")
EVIL = record("CommandLineEventConsumer", Name="evil", CommandLineTemplate="C:\\evil.exe -q")
BOUND = bound("CommandLineEventConsumer", "evil")


def rows_of(tmp_path, monkeypatch, objects: bytes, maps: dict | None = None, more: dict | None = None, folder=FOLDER):
    contents = {SOFTWARE: _software(), SYSTEM: _system({}), "/evil.exe": b"MZ", f"{folder}/OBJECTS.DATA": objects,
                **{f"{folder}/{name}": data for name, data in ({"MAPPING1.MAP": mapped(range(len(objects) // wmirepo.PAGE))} if maps is None else maps).items()},
                **(more or {})}
    tmp_path.mkdir(exist_ok=True)
    monkeypatch.setattr(files, "open_entry", lambda volume, row, *_, **__: (io.BytesIO(contents[row["path"]]), [], 1))
    rows, result = _run(tmp_path, monkeypatch, contents)
    return [r for r in rows if r["kind"] == "WMI subscription"], result


def test_a_command_that_an_event_starts(tmp_path, monkeypatch):
    rows, result = rows_of(tmp_path, monkeypatch, page(EVENT, EVIL, BOUND))
    (row,) = rows
    assert (row["label"], row["program"], row["target"], row["target_state"]) == ("evil", "C:\\evil.exe -q", "C:\\evil.exe", "there")
    assert row["schedule"] == "at a WMI event: SELECT * FROM X" and row["scope"] == "machine" and row["path"] == f"{FOLDER}/OBJECTS.DATA"
    assert row["key_written"].startswith("2024-01-17") and row["note"] == "made by S-1-5-32-544"
    assert row["windows_value"] is None and row["disabled"] is None and result.summary["not_whole"] == []
    assert "WMI" not in winpersist.NOT_READ


@pytest.mark.parametrize("before", ["", "\\\\.\\root\\subscription:", "\\\\PC-1\\root\\default:"])
@pytest.mark.parametrize("old", [False, True])
def test_names_in_every_form_and_the_repository_of_windows_xp(tmp_path, monkeypatch, before, old):
    name = 'a "b" \\c\u0416'
    data = page(record("__EventFilter", old, None, Name="e.v=1", Query="Q"), record("ActiveScriptEventConsumer", old, sid=None, Name=name, ScriptText="x = 1"),
                bound("ActiveScriptEventConsumer", 'a \\"b\\" \\\\c\u0416', "e.v=1", before, old, None))
    (row,), result = rows_of(tmp_path, monkeypatch, data, {"OBJECTS.MAP": mapped([0], old=True)}, folder=FOLDER + "/FS")
    assert (row["label"], row["program"], row["schedule"]) == (name, "x = 1", "at a WMI event: Q")
    assert "runs a script" in row["note"] and "made by" not in row["note"] and result.summary["not_whole"] == []


def test_what_windows_has_itself_is_marked_and_listed_and_only_as_it_is(tmp_path, monkeypatch):
    def scm(source="Service Control Manager", query="select * from MSFT_SCMEventLogEvent", others=(), **more):
        return page(record("NTEventLogEventConsumer", Name="SCM Event Log Consumer", SourceName=source, NameOfUserSIDProperty="sid", **more),
                    record("__EventFilter", Name="SCM Event Log Filter", QueryLanguage="WQL", Query=query, EventNamespace="root\\cimv2"), *others,
                    bound("NTEventLogEventConsumer", "SCM Event Log Consumer", "SCM Event Log Filter"))

    (row,), _ = rows_of(tmp_path, monkeypatch, scm())
    assert row["windows_value"] is True and "writes an event of Service Control Manager" in row["note"] and row["program"] is None
    for n, other in enumerate((scm("Other"), scm(query="select * from Y"), scm(UNCServerName="pc"),
                               scm(others=[record("__EventFilter", Name="SCM Event Log Filter", Query="X")]))):
        (row,), _ = rows_of(tmp_path / str(n), monkeypatch, other)
        assert row["windows_value"] is None


def test_what_the_other_consumers_do(tmp_path, monkeypatch):
    data = page(EVENT, record("LogFileEventConsumer", Name="log", Filename="C:\\l.txt", Text="t"), bound("LogFileEventConsumer", "log"),
                record("SMTPEventConsumer", Name="post", ToLine="a@example.org", SMTPServer="s"), bound("SMTPEventConsumer", "post"),
                record("CommandLineEventConsumer", Name="two", ExecutablePath="C:\\evil.exe", CommandLineTemplate="x -y"), bound("CommandLineEventConsumer", "two"),
                record("ActiveScriptEventConsumer", Name="file", ScriptFilename="C:\\no.vbs"), bound("ActiveScriptEventConsumer", "file"),
                bound("ACME_Consumer", "own"), bound("LogFileEventConsumer", "lost"))
    rows, _ = rows_of(tmp_path, monkeypatch, data)
    by = {r["label"]: r for r in rows}
    assert "writes to the file C:\\l.txt" in by["log"]["note"] and "sends mail to a@example.org by s" in by["post"]["note"]
    assert by["two"]["target"] == "C:\\evil.exe" and "it starts 'C:\\\\evil.exe', with this command line" in by["two"]["note"]
    assert (by["file"]["target"], by["file"]["target_state"]) == ("C:\\no.vbs", "not there")
    assert "of a kind that is not read" in by["own"]["note"] and by["own"]["schedule"] == "at a WMI event: SELECT * FROM X"
    assert "its consumer is not in the repository" in by["lost"]["note"]


def test_a_consumer_without_a_binding_a_binding_without_a_filter_and_names_that_are_there_twice(tmp_path, monkeypatch):
    other = record("CommandLineEventConsumer", Name="EVIL", CommandLineTemplate="C:\\b.exe")
    rows, _ = rows_of(tmp_path, monkeypatch, page(EVIL, other, BOUND, record("LogFileEventConsumer", Name="idle")))
    assert [r["label"] for r in rows] == ["evil", "EVIL", "idle"]
    assert all("its filter is not in the repository" in r["note"] and "more than one consumer" in r["note"] and r["schedule"] is None for r in rows[:2])
    assert "no binding names it" in rows[2]["note"]
    (row,), _ = rows_of(tmp_path / "b", monkeypatch, page(EVENT, record("__EventFilter", Name="EV", Query="Y"), EVIL, BOUND))
    assert "more than one" in row["note"] and row["schedule"] == "at a WMI event: SELECT * FROM X or Y"


def test_a_page_that_is_out_of_use_and_a_record_that_is_not_in_its_table(tmp_path, monkeypatch):
    """What was deleted is listed as that, and an older copy of what is listed is not."""
    gone = record("CommandLineEventConsumer", Name="gone", CommandLineTemplate="C:\\gone.exe")
    was = record("CommandLineEventConsumer", Name="evil", CommandLineTemplate="C:\\was.exe")
    data = page(EVENT, EVIL, BOUND, gone, listed=3) + page(EVIL, was, was, bound("CommandLineEventConsumer", "gone"), BOUND) + page(EVIL)
    rows, result = rows_of(tmp_path, monkeypatch, data, {"MAPPING1.MAP": mapped([1], 1), "MAPPING2.MAP": mapped([0], 2), "MAPPING3.MAP": mapped([1], 1)})
    assert [(r["label"], r["program"], r["disabled"]) for r in rows] == [
        ("evil", "C:\\evil.exe -q", None), ("gone", "C:\\gone.exe", "no longer in use"), ("evil", "C:\\was.exe", "no longer in use")]
    assert rows[1]["schedule"] == "at a WMI event: SELECT * FROM X" and "has freed" in rows[1]["note"]
    assert "has other values now" in rows[2]["note"] and "has other values now" not in rows[1]["note"]
    assert result.summary["not_whole"] == []


def test_a_script_longer_than_a_page_is_read_by_the_numbers_of_its_pages(tmp_path, monkeypatch):
    text = "x" * 9000 + "y" * 9000 + "end"
    long = page(record("ActiveScriptEventConsumer", Name="long", ScriptText=text))
    size = wmirepo.PAGE
    data = long[:size] + page(EVENT, bound("ActiveScriptEventConsumer", "long")) + long[2 * size:] + long[size:2 * size]
    found = wmirepo.read(io.BytesIO(data), len(data), [("MAPPING1.MAP", mapped([1, 0, 3, 2]))])
    assert [t.values["ScriptText"] for t in found.things if t.name == "long"] == [text] and found.whole
    for pages, why in (([1, 0, 3], "the rest of it are not known"), ([1, 0, 3, wmirepo.NOT_MAPPED], "the file ends"), ([1, 0, 3, 9], "the file ends")):
        maps = [("MAPPING1.MAP", mapped(pages))]
        found = wmirepo.read(io.BytesIO(data), len(data), maps)
        assert not found.whole and "ActiveScriptEventConsumer at byte 32" in found.notes[0] and why in found.notes[0] and len(found.things) == 2


def test_without_a_mapping_file_the_records_are_listed_and_said_to_be_perhaps_out_of_use(tmp_path, monkeypatch):
    rows, result = rows_of(tmp_path, monkeypatch, page(EVENT, EVIL, BOUND), {})
    assert [(r["label"], r["disabled"]) for r in rows] == [("evil", None)] and any("which of its pages are in use is not known" in n for n in result.notes)
    rows, result = rows_of(tmp_path / "b", monkeypatch, page(EVENT, EVIL, BOUND), {"MAPPING1.MAP": mapped([0])[:-4], "MAPPING2.MAP": mapped([0], 0)})
    assert len(rows) == 1 and any("MAPPING1.MAP: not read" in n for n in result.notes)
    assert result.summary["not_whole"] == [f"{FOLDER}/OBJECTS.DATA"]


@pytest.mark.parametrize("bad, why", [
    (record("CommandLineEventConsumer", Name="evil", dynamic=2), "properties of its own"),
    (record("CommandLineEventConsumer", Name="evil")[:-9], "cut short"),
    (record("CommandLineEventConsumer", own="Other", Name="evil"), "of another class")])
def test_a_damaged_record_is_said_and_takes_no_other_away(tmp_path, monkeypatch, bad, why):
    good = record("CommandLineEventConsumer", Name="good", CommandLineTemplate="C:\\evil.exe")
    rows, result = rows_of(tmp_path, monkeypatch, page(bad, EVENT, good, bound("CommandLineEventConsumer", "good")))
    assert [r["label"] for r in rows] == ["good"] and any("CommandLineEventConsumer at byte 80" in n and why in n for n in result.notes)
    assert result.summary["not_whole"] == [f"{FOLDER}/OBJECTS.DATA"]


def test_freed_records_do_not_push_out_those_in_use(monkeypatch):
    data = page(*[record("LogFileEventConsumer", Name=f"n{i}", Text="t" * 20) for i in range(9)], listed=0) + page(EVENT, EVIL, BOUND)
    for name, most in (("MAX_RECORDS", 4), ("MAX_HELD", 50), ("MAX_READ", 20_000)):
        with monkeypatch.context() as patch:
            patch.setattr(wmirepo, name, most)
            found = wmirepo.read(io.BytesIO(data), len(data), [("MAPPING1.MAP", mapped([0, 1]))])
        assert [t.name for t in found.things if t.live] == ["ev", "evil", ""] and not found.whole
        assert 0 < sum(not t.live for t in found.things) < 9
    with monkeypatch.context() as patch:
        patch.setattr(wmirepo, "MAX_PAGES", 1)
        found = wmirepo.read(io.BytesIO(data), len(data), [("MAPPING1.MAP", mapped([0, 1]))])
    assert not found.whole and "what is after its first" in found.notes[0] and not any(t.live for t in found.things)


def test_what_cannot_be_read_counts_too(monkeypatch):
    bad = record("LogFileEventConsumer", own="Other", Name="n")
    data = page(*[bad] * 9)
    monkeypatch.setattr(wmirepo, "MAX_READ", 3 * len(bad))
    found = wmirepo.read(io.BytesIO(data), len(data), [("MAPPING1.MAP", mapped([0]))])
    assert sum("another class" in n for n in found.notes) == 3 and sum("after more of them" in n for n in found.notes) == 6


def test_many_of_one_name_leave_none_out_and_a_consumer_is_given_once_with_all_its_events(tmp_path, monkeypatch):
    """The commit security review of d600d079: after ten consumers of a name, the eleventh was left out without a word."""
    many = [record("LogFileEventConsumer", Name="same", Text=f"t{i}") for i in range(12)]
    events = [record("__EventFilter", Name=f"e{i}", Query=f"Q{i}") for i in range(7)]
    rows, _ = rows_of(tmp_path, monkeypatch, page(*many) + page(EVIL, *events, *[bound("CommandLineEventConsumer", "evil", f"e{i}") for i in range(8)]))
    assert [r["label"] for r in rows] == ["same"] * 12 + ["evil"]
    assert rows[-1]["schedule"] == "at a WMI event: Q0 or Q1 or Q2 or Q3 or Q4"
    assert "2 more events start it" in rows[-1]["note"] and "1 of its filters are not in the repository" in rows[-1]["note"]
    assert "more than one" not in rows[-1]["note"] and "in the folder" not in rows[-1]["note"]
    (row,), _ = rows_of(tmp_path / "b", monkeypatch, page(EVENT, record("CommandLineEventConsumer", Name="evil", WorkingDirectory="C:\\w"), BOUND))
    assert "in the folder 'C:\\\\w'" in row["note"]


def test_many_pages_and_a_page_that_is_no_table():
    empty = b"\xff" * wmirepo.PAGE
    data = empty * (wmirepo.AT_ONCE + 1) + page(EVENT, EVIL, BOUND)
    found = wmirepo.read(io.BytesIO(data), len(data), [("MAPPING1.MAP", mapped(range(wmirepo.AT_ONCE + 2)))])
    assert [t.live for t in found.things] == [True] * 3
    assert wmirepo.table(empty) == {} and wmirepo.table(struct.pack("<4I", 1, 9000, 5, 0).ljust(64, b"\0")) == {}
    assert wmirepo.mapping(b"") is None and wmirepo.mapping(b"\0" * 64) is None and wmirepo.mapping(struct.pack("<6I", 0xABCD, 1, 2, 1, 9, 0xFFFFFFF0)) is None


def test_the_copies_of_a_repository_and_their_number(tmp_path, monkeypatch):
    data = page(EVENT, EVIL, BOUND)
    more = {f"{FOLDER}.001/OBJECTS.DATA": data, "/Windows.old/Windows/System32/wbem/Repository/OBJECTS.DATA": data, "/Users/ann/OBJECTS.DATA": data}
    rows, _ = rows_of(tmp_path, monkeypatch, data, more=more)
    assert sorted(r["path"] for r in rows) == sorted([f"{FOLDER}/OBJECTS.DATA", *list(more)[:2]])
    with monkeypatch.context() as patch:
        patch.setattr(winpersist, "MAX_STORES", 1)
        rows, result = rows_of(tmp_path / "b", monkeypatch, data, more=more)
    assert len(rows) == 1 and any("more than 1 WMI repositories" in n for n in result.notes)
    with monkeypatch.context() as patch:
        patch.setattr(winpersist, "MAX_SERVICE_ROWS", 1)
        rows, result = rows_of(tmp_path / "c", monkeypatch, page(EVENT, EVIL, BOUND, record("LogFileEventConsumer", Name="idle")))
    assert len(rows) == 1 and any("more than 1 subscriptions" in n for n in result.notes)


def test_a_subscription_that_was_removed_whole_keeps_its_event(tmp_path, monkeypatch):
    """As a clean-up leaves it: the consumer, the filter and the binding, none of them in use."""
    (row,), _ = rows_of(tmp_path, monkeypatch, page(EVENT, EVIL, BOUND, listed=0))
    assert (row["label"], row["disabled"], row["schedule"]) == ("evil", "no longer in use", "at a WMI event: SELECT * FROM X")
