"""Files Windows removed from a shadow copy as it made it (cdexp/vssexclude.py). Found on the CFReDS 2015 Data Leakage
PC's 1@vss1 (the cdexp MCP server's round r1109): its Outlook .ost and Windows.edb are free MFT records there, with
sequence 19 and 3, and in use on volume 1 today with 18 and 2; the mail and search-index readers failed on them
("unsupported index node type: 0x00", "no SystemIndex_0A table"). The headers below are those records' numbers."""

import types

import pytest

from cdexp import vssexclude


def _volume(label, records):
    mft = types.SimpleNamespace(get=lambda n: types.SimpleNamespace(header=types.SimpleNamespace(**records[n])))
    return types.SimpleNamespace(label=label, fs=types.SimpleNamespace(ntfs=types.SimpleNamespace(mft=mft)))


def _session(monkeypatch, snapshot, today, label="1@vss1"):
    base = _volume("1", {46112: today})
    monkeypatch.setattr(vssexclude, "get_volume", lambda disk, label, keys=None: base)
    return types.SimpleNamespace(volume=_volume(label, {46112: snapshot}), disk=None, keys={})


ROW = {"deleted": 1, "ref": (19 << 48) | 46112}


def test_a_file_freed_only_in_the_shadow_copy_is_said_to_be_removed_by_windows(monkeypatch):
    session = _session(monkeypatch, {"Flags": 0, "SequenceNumber": 19}, {"Flags": 1, "SequenceNumber": 18})
    why = vssexclude.removed_from_snapshot(session, ROW)
    # the values first, then what they are consistent with: an inference from on-disk numbers, not a fact
    assert why.startswith("its MFT record is free in this shadow copy with sequence 19, and in use on volume 1 with "
                          "sequence 18")
    assert "consistent with Windows having removed the file" in why and "Windows removed this file" not in why


@pytest.mark.parametrize("snapshot, today, label, row", [
    ({"Flags": 0, "SequenceNumber": 19}, {"Flags": 1, "SequenceNumber": 19}, "1@vss1", ROW),    # freed before, reused
    ({"Flags": 0, "SequenceNumber": 19}, {"Flags": 1, "SequenceNumber": 22}, "1@vss1", ROW),    # and again since
    ({"Flags": 0, "SequenceNumber": 19}, {"Flags": 0, "SequenceNumber": 20}, "1@vss1", ROW),    # deleted today too
    ({"Flags": 1, "SequenceNumber": 18}, {"Flags": 1, "SequenceNumber": 18}, "1@vss1", ROW),    # in use in the copy
    ({"Flags": 0, "SequenceNumber": 19}, {"Flags": 1, "SequenceNumber": 18}, "1", ROW),         # not a shadow copy
    ({"Flags": 0, "SequenceNumber": 19}, {"Flags": 1, "SequenceNumber": 18}, "1@vss1", {**ROW, "deleted": 0}),
])
def test_anything_else_is_not(monkeypatch, snapshot, today, label, row):
    assert vssexclude.removed_from_snapshot(_session(monkeypatch, snapshot, today, label), row) is None


def test_a_sequence_number_that_wrapped_and_the_base_volume_opened_once(monkeypatch):
    """The engineering review's D-445 (2026-12-15): the check was snapshot == today + 1, which misses NTFS's wrap
    from 0xFFFF to 1; and the base volume was opened on every call (one per failed database)."""
    session = _session(monkeypatch, {"Flags": 0, "SequenceNumber": 1}, {"Flags": 1, "SequenceNumber": 0xFFFF})
    opened = []
    base = _volume("1", {46112: {"Flags": 1, "SequenceNumber": 0xFFFF}})
    monkeypatch.setattr(vssexclude, "get_volume", lambda disk, label, keys=None: opened.append(label) or base)
    assert vssexclude.removed_from_snapshot(session, ROW).startswith(
        "its MFT record is free in this shadow copy with sequence 1, and in use on volume 1 with sequence 65535")
    assert vssexclude.removed_from_snapshot(session, ROW) is not None and opened == ["1"]


def test_a_volume_that_cannot_be_read_gives_no_reason(monkeypatch):
    session = _session(monkeypatch, {"Flags": 0, "SequenceNumber": 19}, {"Flags": 1, "SequenceNumber": 18})

    def broken(*args, **kwargs):
        raise OSError("not there")
    monkeypatch.setattr(vssexclude, "get_volume", broken)
    assert vssexclude.removed_from_snapshot(session, ROW) is None
