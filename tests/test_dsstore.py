"""macOS .DS_Store (cdexp/dsstore.py; `cdexp ds-store`). APPLICATIONS is the cdexp-macOS VM's (macOS 27.0.1)
/Applications/.DS_Store as the Finder wrote it. The reading was checked on the 225 .DS_Store files of a macOS 27 Mac:
each tree held the record count its header gave, and modD was the item's modification time for 304 of the 633 items
still there."""

import base64
import struct
import types
import zlib

import pytest
from workcount import Bytes

from cdexp import dsstore, files, ops

from test_execution import _index

APPLICATIONS = zlib.decompress(base64.b64decode(
    "eNrtmEFqwkAUhv8Zswh04Sy7DB5AsQvX0aarLr1Aq0K7iCSI7gdv4Y16jF6i+xrnFyNGlK6q/B+EbyDzkscEZt4LADNazfqAAxAj"
    "2FSDBmJeJ1g6qoJ3z5hihRzvWKLAbVDl3kYPz9us86P8F+huRyXK/KM/nhbzcjf/dfNzOWJeZNkkLyZh4fxg/fQ1vCZq9oeo8rOW"
    "XecbQgghxAUMz/cHLYUQomF/SOiU9sGG9y0d1WIcndAp7YMN51k6omPa0Qmd0j6Ym5Zh82H45n3zYhyd0Km+oxBNtIJcdf6/nO//"
    "hRD3fM5H2TgbHRqCEywLgbdaYeAP46MiwIafhY+1gkCFgBD/jF9XpjfE"
))


def _rec(name: str, code: str, kind: str, value) -> bytes:
    out = struct.pack(">I", len(name)) + name.encode("utf-16-be") + code.encode() + kind.encode()
    if kind == "blob":
        return out + struct.pack(">I", len(value)) + value
    if kind == "ustr":
        return out + struct.pack(">I", len(value)) + value.encode("utf-16-be")
    return out + struct.pack({"long": ">i", "bool": ">?", "comp": ">Q"}[kind], value)


def _store(leaves: list[list[bytes]], slack: bytes = b"") -> bytes:
    """A .DS_Store holding these leaves: one leaf, or several under one internal node (each later leaf's first
    record moved up into it). Block 0 is the allocator's root block (offset 0x800), 1 DSDB (0x1000), then the nodes
    (0x2000 on, 4 KiB each); slack follows the last leaf's records."""
    nodes = []
    if len(leaves) == 1:
        nodes.append(struct.pack(">II", 0, len(leaves[0])) + b"".join(leaves[0]) + slack)
    else:
        ids = list(range(3, 3 + len(leaves)))
        inner = struct.pack(">II", ids[-1], len(leaves) - 1)
        for n, leaf in enumerate(leaves[1:]):
            inner += struct.pack(">I", ids[n]) + leaf[0]
        nodes.append(inner)
        for n, leaf in enumerate(leaves):
            body = leaf[1:] if n else leaf
            nodes.append(struct.pack(">II", 0, len(body)) + b"".join(body) + (slack if n == len(leaves) - 1 else b""))
    dsdb = struct.pack(">5I", 2, 1 if len(leaves) == 1 else 2, sum(map(len, leaves)), len(nodes), 0x1000)
    blocks = [(0x800, 11)] + [(0x1000 * (k + 1), 12) for k in range(1 + len(nodes))]
    root = struct.pack(">II", len(blocks), 0) + b"".join(struct.pack(">I", o | e) for o, e in blocks)
    root = root.ljust(8 + 4 * 256, b"\0") + struct.pack(">I", 1) + b"\x04DSDB" + struct.pack(">I", 1)
    root += struct.pack(">I", 0) * 32
    data = bytearray(0x1000 * (2 + len(nodes)) + 4)
    data[0:20] = b"\0\0\0\x01Bud1" + struct.pack(">III", 0x800, 0x800, 0x800)
    for (offset, _), body in zip(blocks, [root, dsdb] + nodes):
        data[offset + 4:offset + 4 + len(body)] = body
    return bytes(data)


COMMENT = _rec("report.pdf", "cmmt", "ustr", "for Mallory")
LEAF_A = [_rec(".", "vSrn", "long", 1), COMMENT, _rec("report.pdf", "ph1S", "comp", 8192)]
LEAF_B = [_rec("secret.txt", "Iloc", "blob", struct.pack(">II", 120, 48) + b"\xff\xff\xff\xff\xff\xff\0\0"),
          _rec("secret.txt", "modD", "blob", struct.pack("<d", 814236764.5)),
          _rec("secret.txt", "moDD", "blob", struct.pack("<d", 814236764.5))]
TRASH = [_rec("invoice 2.pdf", "ptbL", "ustr", "Users/anone.moose/Downloads/"),
         _rec("invoice 2.pdf", "ptbN", "ustr", "invoice.pdf")]


def test_the_vms_applications_store():
    store = dsstore.Store(APPLICATIONS)
    notes = []
    records = store.records(notes)
    assert notes == [] and store.record_count == len(records) == 4
    assert [(r["name"], r["code"], r["type"]) for r in records] == [
        ("/Calculator.app", "lg1S", "comp"), ("/Calculator.app", "moDD", "blob"),
        ("/Calculator.app", "modD", "blob"), ("/Calculator.app", "ph1S", "comp")]
    assert records[0]["value"] == 4954613 and records[3]["value"] == 2285568
    assert dsstore.time_ns(records[1]) == 1790233837 * 10 ** 9              # the system volume's time, as on the VM
    assert store.earlier(records) == []


def test_two_levels_slack_and_damage():
    earlier = _rec("report.pdf", "cmmt", "ustr", "for Alice")          # an earlier comment, left past the records
    data = _store([LEAF_A, LEAF_B, TRASH], slack=earlier + COMMENT)
    store = dsstore.Store(data)
    records = store.records(notes := [])
    assert notes == [] and len(records) == 8 == store.record_count
    assert [r["name"] for r in records] == [".", "report.pdf", "report.pdf", "secret.txt", "secret.txt",
                                            "secret.txt", "invoice 2.pdf", "invoice 2.pdf"]
    found = store.earlier(records)
    assert [(r["name"], r["value"]) for r in found] == [("report.pdf", "for Alice")]   # not the live one's copy
    assert dsstore.describe(records[3]) == "x=120, y=48"
    assert dsstore.time_ns(records[4]) == 1792543964500000000
    with pytest.raises(ValueError, match="no Bud1"):
        dsstore.Store(b"junk" * 20)
    cut = dsstore.Store(data[:0x3000])
    with pytest.raises(ValueError, match="past the file"):
        cut.records([])


def test_a_huge_block_count_is_refused():
    data = bytearray(_store([LEAF_A]))
    struct.pack_into(">I", data, 0x804, 1_000_000)
    with pytest.raises(ValueError, match="blocks claimed"):
        dsstore.Store(bytes(data))


def test_carving_is_linear():
    # counts, not times: the bytes taken out of the file. A range is copied once, never again for each place that could
    # begin a record (the first, where none does) nor for each record found (the second)
    data = Bytes(b"\0" + b"\0\0\0\x01" * 100_000)
    assert dsstore.carve(data, [(1, len(data))]) == []
    one = b"\0\0\0\x01\0x" + b"Iloc" + b"long" + bytes(4)
    data = Bytes(b"\0" + one * 2_000)
    assert len(dsstore.carve(data, [(1, len(data))])) == 2_000


def test_a_node_listing_itself_is_read_once():
    data = bytearray(_store([LEAF_A, LEAF_B]))
    inner = 0x2000 + 4
    child = struct.unpack_from(">I", data, inner + 8)[0]
    struct.pack_into(">I", data, inner + 8, 2)                      # its first child: itself
    notes = []
    dsstore.Store(bytes(data)).records(notes)
    assert any("reached twice" in n for n in notes) and child == 3


def test_the_ds_store_command(tmp_path, monkeypatch):
    contents = {"/Users/anone.moose/Documents/.DS_Store": _store([LEAF_A, LEAF_B]),
                "/Users/anone.moose/Documents/report.pdf": b"%PDF",
                "/.Trashes/501/.DS_Store": _store([TRASH]),
                "/Applications/.DS_Store": APPLICATIONS}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="apfs", label="1:apfs4"))
    result = ops.run_ds_store(session, types.SimpleNamespace(), lambda m: None)
    rows = {(r["folder"], r["name"]): r for r in result.rows}
    secret = rows[("/Users/anone.moose/Documents", "secret.txt")]
    assert (secret["in_folder"], secret["modified"], secret["icon_location"]) == \
        (False, "2026-10-21T00:52:44.5000000Z", "x=120, y=48")
    assert "not in this folder now" in secret["note"]
    report = rows[("/Users/anone.moose/Documents", "report.pdf")]
    assert (report["in_folder"], report["comment"], report["physical_size"]) == (True, "for Mallory", "8192")
    trashed = rows[("/.Trashes/501", "invoice 2.pdf")]
    assert (trashed["put_back_name"], trashed["put_back_folder"]) == ("invoice.pdf", "Users/anone.moose/Downloads/")
    calc = rows[("/Applications", "/Calculator.app")]
    assert calc["in_folder"] is None and calc["note"].startswith("a path")
    assert rows[("/Users/anone.moose/Documents", ".")]["note"] == "the folder's own view settings"
    assert result.summary["files"] == 3 and result.summary["items_not_in_folder"] == 2
    records = list(ops.run_ds_store(session, types.SimpleNamespace(records=True, under="/.Trashes"),
                                    lambda m: None).rows)
    assert [(r["code"], r["value"]) for r in records] == [("ptbL", "Users/anone.moose/Downloads/"),
                                                          ("ptbN", "invoice.pdf")]
    # --under as the volume compares names, case-insensitively here (the engineering review's D-433)
    folded = list(ops.run_ds_store(session, types.SimpleNamespace(records=True, under="/.TRASHES"),
                                   lambda m: None).rows)
    assert [(r["code"], r["value"]) for r in folded] == [(r["code"], r["value"]) for r in records]


def test_cli_and_gui_registration():
    from cdexp import cli
    from cdexp.gui import analysis, server

    args = cli.build_parser().parse_args(["ds-store", "--records", "--under", "/Users", "d"])
    assert args.func is cli.cmd_ds_store and args.records is True and args.under == "/Users"
    assert analysis.KINDS["ds-store"][0] is None and "ds-store" in server.FEATURES
    assert analysis.Analyses._options("ds-store", {"records": True, "under": "/Users"}).records is True
