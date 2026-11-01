"""macOS install history (cdexp/installs.py; `cdexp installs`). Entries and receipts in the forms the cdexp-macOS VM
(macOS 27.0.1) held them; the receipt reading was checked against `pkgutil --pkg-info` for all 182 packages of a
macOS 27 Mac (the same identifier, version and install time)."""

import plistlib
import types
from datetime import datetime

from cdexp import files, installs, ops

from test_execution import _index

PARALLELS = ["com.parallels.pkg.guestostools.copypaste", "com.parallels.pkg.guestostools.ut"]
HISTORY = plistlib.dumps([
    {"date": datetime(2026, 10, 20, 17, 46, 25), "displayName": "macOS 27.0.1", "displayVersion": "27.0.1",
     "processName": "softwareupdated"},
    {"date": datetime(2026, 10, 20, 18, 26, 29), "displayName": "Parallels Tools for Mac",
     "displayVersion": "27.0.3.58680", "processName": "installer",
     "packageIdentifiers": [PARALLELS[0], PARALLELS[0], PARALLELS[1], PARALLELS[1], "com.example.removed"]},
    {"contentType": "config-data", "date": datetime(2026, 10, 31, 21, 58, 6), "displayName": "XProtectPayloads",
     "displayVersion": "170", "packageIdentifiers": ["com.apple.pkg.XProtectPayloads_10_15.16U4458"],
     "processName": "softwareupdated"}])


def _receipt(package, version, when, name, process="installer"):
    receipt = {"InstallDate": when, "InstallPrefixPath": "/", "InstallProcessName": process,
               "InstallToken": "CEE773FC-F784-4652-ABFC-E866A0B81B8E", "PackageFileName": name,
               "PackageIdentifier": package, "PackageVersion": version}
    return plistlib.dumps({k: v for k, v in receipt.items() if v is not None}, fmt=plistlib.FMT_BINARY)


def test_history_and_receipts():
    entries = installs.history(HISTORY)
    assert entries[1]["packages"] == PARALLELS + ["com.example.removed"]     # repeated identifiers once
    assert entries[0] == {"time": 1792518385 * 10 ** 9, "name": "macOS 27.0.1", "version": "27.0.1",
                          "process": "softwareupdated", "content_type": None, "packages": []}
    r = installs.receipt(_receipt(PARALLELS[1], "27.0.3.58680", datetime(2026, 10, 20, 18, 26, 29, 911677),
                                  "Parallels%20Tools%20Utilities.pkg"))
    assert r == {"package": PARALLELS[1], "version": "27.0.3.58680", "time": 1792520789911677000, "prefix": "/",
                 "process": "installer", "package_file": "Parallels Tools Utilities.pkg",
                 "token": "CEE773FC-F784-4652-ABFC-E866A0B81B8E"}
    assert installs.receipt(b"junk") is None and installs.receipt(plistlib.dumps({"x": 1})) is None


def test_the_installs_command(tmp_path, monkeypatch):
    when = datetime(2026, 10, 20, 18, 26, 29, 911677)
    contents = {installs.HISTORY: HISTORY,
                "/private/var/db/receipts/" + PARALLELS[0] + ".plist": _receipt(PARALLELS[0], "27.0.3.58680", when,
                                                                                 "Parallels%20Tools%20CopyPaste.pkg"),
                "/private/var/db/receipts/" + PARALLELS[0] + ".bom": b"BOMStore",
                "/private/var/db/receipts/" + PARALLELS[1] + ".plist": _receipt(PARALLELS[1], "27.0.3.58680", when,
                                                                                 "x.pkg"),
                "/Library/Apple/System/Library/Receipts/com.apple.files.data-template.plist": _receipt(
                    "com.apple.files.data-template", "27.0.1", datetime(2026, 10, 20, 17, 45, 35), None,
                    "restored_external")}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="apfs", label="1:apfs4"))
    result = ops.run_installs(session, types.SimpleNamespace(), lambda m: None)
    rows = list(result.rows)
    assert [r["kind"] for r in rows] == ["receipt", "install", "install", "receipt", "receipt", "install"]
    assert rows[0]["note"] == "not in the install history; no .bom beside the receipt" and rows[0]["time"] == "2026-10-20T17:45:35.0000000Z"
    tools = rows[2]
    assert tools["packages"] == ", ".join(PARALLELS + ["com.example.removed"])
    assert tools["note"].startswith("no receipt on this volume for com.example.removed")
    copypaste = rows[3]
    assert (copypaste["name"], copypaste["package_file"], copypaste["time"]) == \
        ("Parallels Tools for Mac", "Parallels Tools CopyPaste.pkg", "2026-10-20T18:26:29.9116770Z")
    assert rows[5]["content_type"] == "config-data" and rows[5]["note"].startswith("no receipt")
    assert result.summary == {"installs": 3, "receipts": 3, "packages_without_receipt": 2}


def test_cli_and_gui_registration():
    from cdexp import cli
    from cdexp.gui import analysis, server

    assert cli.build_parser().parse_args(["installs", "d"]).func is cli.cmd_installs
    assert analysis.KINDS["installs"][0] is None and "installs" in server.FEATURES
