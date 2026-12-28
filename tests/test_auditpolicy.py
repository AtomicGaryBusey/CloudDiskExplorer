"""What Windows was set to audit (cdexp/auditpolicy.py), beside its Security log in `evtx`. The three values are those of
public images: Windows XP, 7 and 10 (CFReDS and the Africa DFIR CTF 2021)."""

import io
import struct

import pytest
from hivewriter import REG_BINARY, Key, hive
from test_evt import eof, header, record
from test_evtx import _opts, _session

from cdexp import auditpolicy, files, ops, timezone

XP = bytes(40) + struct.pack("<I", 9)
XP = b"\0\0\7\0" + XP[4:]
SEVEN = struct.pack("<HHIII", 0, 1, 9, 0x78, 0)[:12] + struct.pack(
    "<53H", 1, 0, 3, 0, 3, 1, 1, 1, 0, 1, 0, 0, 0, 3, *[0] * 12, *[0] * 3, *[0] * 4, 1, 1, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0,
    *[0] * 8) + bytes(2) + struct.pack("<9H", 5, 9, 12, 3, 4, 6, 6, 4, 4)
TEN = struct.pack("<HHII", 0, 1, 9, 0x84) + struct.pack(
    "<59H", 1, 0, 3, 0, 3, 3, 1, 1, 0, 1, 0, 0, 0, 3, 0, 0, *[0] * 14, *[0] * 3, *[0] * 6, 1, 1, 0, 0, 0, 0, 1, 0, 1, 0, 0,
    0, *[0] * 8) + b"\x37\xf8" + struct.pack("<9H", 5, 11, 14, 3, 6, 6, 6, 4, 4)
CONFIG = "/WINDOWS/system32/config"
WRITTEN = 127_374_083_494_473_104       # 2004-08-19T16:59:09Z


def _hive(value=XP, name=""):
    root = Key("SECURITY")
    root.key("Policy").key("PolAdtEv", WRITTEN).value(name, REG_BINARY, value)
    return hive(root)


def _log(records=0):
    body = b"".join(record(n + 1, 1_092_934_749, 528, "Security", ["x"]) for n in range(records))
    end = 48 + len(body)
    data = header(48, end, records + 1, 1 if records else 0, 65536) + body + eof(48, end, records + 1, 1 if records else 0)
    return data.ljust(65536, b"\0")


def _notes(tmp_path, monkeypatch, contents, **opts):
    session = _session(tmp_path, monkeypatch, contents)
    monkeypatch.setattr(files, "open_entry", lambda volume, entry: (io.BytesIO(contents[entry["path"]]), None, None))
    options = _opts(**{key: value for key, value in opts.items() if key != "ranges"})
    options.ranges = opts.get("ranges", False)
    result = ops.run_evtx(session, options, lambda m: None)
    rows = list(result.rows)
    return rows, result, [n for n in result.notes if "to audit" in n]


def _on(settings):
    return {s["subcategory"] or s["category"]: s["setting"] for s in settings if s["setting"] != "no auditing"}


def test_the_values_of_three_real_installations():
    assert (len(XP), len(SEVEN), len(TEN)) == (44, 138, 150)
    assert auditpolicy.decode(XP) == (False, [{"category": name, "subcategory": None, "setting": "no auditing"}
                                              for name, _ in auditpolicy.CATEGORIES])
    usual = {"Security State Change": "success", "System Integrity": "success and failure",
             "Other System Events": "success and failure", "Logon": "success", "Logoff": "success",
             "Account Lockout": "success", "Special Logon": "success", "Network Policy Server": "success and failure",
             "Audit Policy Change": "success", "Authentication Policy Change": "success",
             "User Account Management": "success", "Security Group Management": "success"}
    enabled, settings = auditpolicy.decode(SEVEN)
    assert enabled and len(settings) == 53 and _on(settings) == usual
    enabled, settings = auditpolicy.decode(TEN)
    assert enabled and len(settings) == 59 and _on(settings) == {**usual, "Logon": "success and failure"}


def test_the_older_forms_categories_and_its_switch():
    value = struct.pack("<I", 1) + struct.pack("<10I", 1, 2, 3, 0, 0, 0, 0, 0, 7, 9)
    enabled, settings = auditpolicy.decode(value)
    assert enabled and _on(settings) == {"System": "success", "Logon/Logoff": "failure",
                                         "Object Access": "success and failure", "Account Logon": "unknown setting 7"}
    assert auditpolicy.decode(b"\0" + value[1:])[0] is False


def test_a_later_windows_with_more_subcategories_keeps_the_others_names():
    counts = (6, 11, 14, 3, 6, 6, 6, 4, 4)
    settings = [0] * sum(counts)
    settings[5], settings[6] = 1, 2
    value = struct.pack("<HHII", 0, 1, 9, 12 + 2 * len(settings)) + struct.pack(f"<{len(settings)}H", *settings) + \
        struct.pack("<9H", *counts)
    assert _on(auditpolicy.decode(value)[1]) == {"number 6": "success", "Logon": "failure"}


@pytest.mark.parametrize("value", [
    b"", bytes(44), SEVEN[:11], SEVEN[:-1], struct.pack("<HHII", 0, 1, 9, 0xFFFFFFFF) + SEVEN[12:],
    SEVEN[:-2] + b"\6\0", TEN[:-18] + struct.pack("<9H", *[0xFFFF] * 9)])
def test_a_value_of_no_known_form_is_refused(value):
    with pytest.raises(ValueError):
        auditpolicy.decode(value)


@pytest.mark.parametrize("ranges", [False, True])
def test_an_empty_security_log_says_auditing_was_off(tmp_path, monkeypatch, ranges):
    """The MCP server's evaluation of 2026-12-24: an event log of 0 records did not say what the audit policy was."""
    rows, result, notes = _notes(tmp_path, monkeypatch, {
        f"{CONFIG}/SecEvent.Evt": _log(), f"{CONFIG}/SysEvent.Evt": _log(2), f"{CONFIG}/SECURITY": _hive()}, ranges=ranges)
    assert len(notes) == 1, result.notes
    assert notes[0].startswith(
        f"{CONFIG}/SecEvent.Evt: Windows was set to audit nothing (by {CONFIG}/SECURITY, key Policy\\PolAdtEv, last written "
        "2004-08-19T16:59:09Z; an earlier setting is not kept there)")
    assert notes[0].endswith("why no record was read from the log; it does not show that nobody cleared it")
    (policy,) = result.summary["audit_policy"]
    assert (policy["log"], policy["enabled"], policy["written"], policy["error"]) == (
        f"{CONFIG}/SecEvent.Evt", False, "2004-08-19T16:59:09Z", None)


def test_auditing_that_was_on_does_not_explain_an_empty_log(tmp_path, monkeypatch):
    value = struct.pack("<I", 1) + struct.pack("<10I", 0, 3, 0, 0, 0, 0, 0, 0, 0, 9)
    contents = {f"{CONFIG}/SecEvent.Evt": _log(), f"{CONFIG}/SECURITY": _hive(value, "(Default)")}
    (note,) = _notes(tmp_path, monkeypatch, contents)[2]
    assert "was set to audit Logon/Logoff (success and failure) (by " in note
    assert note.endswith("So the setting does not explain why no record was read from the log")


def test_a_log_with_records_is_not_called_empty_whatever_the_filter(tmp_path, monkeypatch):
    contents = {f"{CONFIG}/SecEvent.Evt": _log(2), f"{CONFIG}/SECURITY": _hive()}
    rows, _, (note,) = _notes(tmp_path, monkeypatch, contents, ids=[9999])
    assert not rows and note.endswith("an earlier setting is not kept there)")


def test_a_policy_that_cannot_be_read_is_said_and_the_records_stay(tmp_path, monkeypatch):
    log = {f"{CONFIG}/SecEvent.Evt": _log(2)}
    cases = {"none": ({}, "there is no such file"),
             "damaged": ({f"{CONFIG}/SECURITY": bytes(8192)}, ""),
             "nokey": ({f"{CONFIG}/SECURITY": hive(Key("SECURITY"))}, "it has no key Policy\\PolAdtEv"),
             "form": ({f"{CONFIG}/SECURITY": _hive(bytes(40))}, "its value, 40 bytes, has no form that is known")}
    for name, (more, why) in cases.items():
        (tmp_path / name).mkdir()
        rows, result, (note,) = _notes(tmp_path / name, monkeypatch, {**log, **more})
        assert len(rows) == 2 and "what Windows was set to audit is not known" in note and why in note, name
        assert result.summary["audit_policy"][0]["error"]


def test_a_source_that_does_not_answer_for_the_hive_leaves_the_records(tmp_path, monkeypatch):
    contents = {f"{CONFIG}/SecEvent.Evt": _log(2), f"{CONFIG}/SECURITY": _hive()}
    session = _session(tmp_path, monkeypatch, contents)

    def stream(volume, disk, row):
        if row["path"].endswith("SECURITY"):
            raise TimeoutError("the source did not answer")
        return iter([contents[row["path"]]])

    monkeypatch.setattr(files, "stream", stream)
    result = ops.run_evtx(session, _opts(), lambda m: None)
    assert len(list(result.rows)) == 2
    assert any("is not known" in n and "the source did not answer" in n for n in result.notes)
    assert any("2 record(s) read" in n for n in result.notes)


def test_many_copies_of_a_log_do_not_take_the_installations_place(tmp_path, monkeypatch):
    contents = {f"{CONFIG}/SecEvent.Evt": _log(), f"{CONFIG}/SECURITY": _hive()}
    for n in range(timezone.MAX_HIVES + 3):
        contents[f"/A{n:02}/system32/config/SecEvent.Evt"] = _log()
    _, result, notes = _notes(tmp_path, monkeypatch, contents, path=["/"])
    assert len(result.summary["audit_policy"]) == timezone.MAX_HIVES
    assert notes[0].startswith(f"{CONFIG}/SecEvent.Evt: Windows was set to audit nothing")
    assert notes[-1].startswith("4 more Security log(s): what Windows was set to audit there was not looked up")


def test_a_log_kept_elsewhere_has_no_policy_beside_it():
    assert auditpolicy.config_folder("/Export/Security.evtx") is None
    assert auditpolicy.config_folder("/Windows/System32/winevt/Logs/System.evtx") is None
    assert auditpolicy.config_folder("/C/Windows/System32/winevt/Logs/Security.evtx") == "/C/Windows/System32/config"
