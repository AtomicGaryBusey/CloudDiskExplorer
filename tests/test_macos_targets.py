"""The macOS artifact set of `collect`: paths as found on a macOS 27 Data volume (a virtual Mac, research log 34)."""

import json
from types import SimpleNamespace

from cdexp import targets
from cdexp.index import Index

# Every one of these held the activity of a test session on that Mac (or, the last few, its system's own records):
# a Safari download and visits, shell commands, a login item, apps opened, a privacy grant, file system events.
SEEN = [
    "/Users/anone.moose/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
    "/Users/anone.moose/Library/Safari/History.db", "/Users/anone.moose/Library/Safari/History.db-wal",
    "/Users/anone.moose/.zsh_history", "/Users/anone.moose/.zsh_sessions/5CAD3F09-2DD7-4A67-8F86-ABCE23A48A37.history",
    "/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v18-2698B0DD-1E52-4CC5-A9DB-A24E8584FF72.btm",
    "/Users/anone.moose/Library/Biome/streams/restricted/App.InFocus/local/814213532519704",
    "/Users/anone.moose/Library/Application Support/Knowledge/knowledgeC.db",
    "/Library/Application Support/com.apple.TCC/TCC.db",
    "/private/var/containers/Data/ProtectedSystem/ABEEC9EE-C04E-44C5-9578-89BF5A59D34E/Data/Library/Application Support/"
    "com.apple.TCC/TCC.db",
    "/.fseventsd/000000000001740d",
    "/private/var/db/diagnostics/Persist/000000000000000f.tracev3", "/private/var/db/uuidtext/00/0123456789ABCDEF",
    "/private/var/db/dslocal/nodes/Default/users/anone.moose.plist",
    "/Library/Receipts/InstallHistory.plist", "/Library/LaunchDaemons/com.example.agent.plist",
]


def _index(tmp_path, rows):
    ix = Index(tmp_path / "x.db")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    return ix


def test_each_artifact_seen_on_a_mac_is_collected():
    compiled = [targets.compile_pattern(p, True) for p in targets.TARGETS["macos"]["patterns"]]
    missing = [p for p in SEEN if not any(rx.fullmatch(p) and not stream for rx, stream in compiled)]
    assert not missing


def test_the_other_browsers_and_ds_store_files_are_collected_and_mail_is_not():
    """The set had Safari, Chrome and Firefox alone (2026-12-30). Mail and Messages stay out of it: they are
    large and private, and `cp` takes them when they are wanted."""
    support = "/Users/a/Library/Application Support/"
    wanted = ["/private/var/folders/ab/cd/T/cursor-browser-history-x/history.sqlite", support + "Microsoft Edge/Default/History", support + "Microsoft Edge/Profile 2/History-journal",
              support + "BraveSoftware/Brave-Browser/Default/History", support + "Vivaldi/Default/History",
              support + "com.operasoftware.Opera/History", support + "com.operasoftware.Opera/Default/History",
              "/.DS_Store", "/Users/a/Desktop/.DS_Store", "/Users/a/Documents/x/y/.DS_Store"]
    left = [support + "Microsoft Edge/Default/Login Data", support + "Vivaldi/Default/Cookies",
            "/Users/a/Library/Mail/V10/x.mbox/1.emlx", "/Users/a/Library/Messages/chat.db", "/Users/a/not.DS_Store"]
    compiled = [targets.compile_pattern(p, False) for p in targets.TARGETS["macos"]["patterns"]]
    picked = [p for p in wanted + left if any(rx.fullmatch(p) and not stream for rx, stream in compiled)]
    assert picked == wanted


def test_apfs_and_hfs_collect_the_macos_set_by_default():
    assert targets.DEFAULTS["apfs"] == ["macos"] and targets.DEFAULTS["hfs"] == ["macos"]


def test_a_stream_name_may_hold_a_colon():
    rx, stream = targets.compile_pattern("/Users/*/Downloads/**:com.apple.metadata:kMDItemWhereFroms", True)
    assert stream == "com.apple.metadata:kMDItemWhereFroms"
    assert rx.fullmatch("/Users/a/Downloads/x.jpg") and rx.fullmatch("/Users/a/Downloads/sub/y.zip")
    assert targets.compile_pattern("/$Extend/$UsnJrnl:$J", True)[1] == "$J"


def test_downloads_give_only_the_extended_attributes_they_have(tmp_path):
    """A download's source is in its kMDItemWhereFroms xattr (Safari leaves the quarantine event's URL empty on
    macOS 27); a file without the xattr is not listed for it, and the file's own data is not collected."""
    streams = {"com.apple.quarantine": 85, "com.apple.metadata:kMDItemWhereFroms": 201}
    ix = _index(tmp_path, [
        ("/", None, "", "dir", 0, 2, 0), ("/Users", "/", "Users", "dir", 0, 3, 0),
        ("/Users/a", "/Users", "a", "dir", 0, 4, 0), ("/Users/a/Downloads", "/Users/a", "Downloads", "dir", 0, 5, 0),
        ("/Users/a/Downloads/x.jpg", "/Users/a/Downloads", "x.jpg", "file", 10, 6, 0, None, None, None, None, None,
         None, None, json.dumps(streams)),
        ("/Users/a/Downloads/.localized", "/Users/a/Downloads", ".localized", "file", 0, 7, 0)])
    picked = {(e["path"], s) for e, s in targets.select(ix, ["macos"], True, listed_streams=True)}
    assert picked == {("/Users/a/Downloads/x.jpg", "com.apple.quarantine"),
                      ("/Users/a/Downloads/x.jpg", "com.apple.metadata:kMDItemWhereFroms")}
    # NTFS: a pattern's stream is taken without the index listing it ($UsnJrnl:$J is not listed there)
    loose = {(e["path"], s) for e, s in targets.select(ix, ["macos"], True)}
    assert ("/Users/a/Downloads/.localized", "com.apple.quarantine") in loose


def test_collect_on_apfs_uses_listed_streams(monkeypatch):
    from cdexp import ops

    seen = {}

    def select(index, names, case_insensitive, include_deleted=False, listed_streams=False, apart=None):
        seen.update(names=names, listed_streams=listed_streams)
        return iter(())

    monkeypatch.setattr(targets, "select", select)
    session = SimpleNamespace(index=None, case_insensitive=True, volume=SimpleNamespace(fs_type="apfs", label="1"))
    names, selected, _, warning = ops.select_collect(
        session, SimpleNamespace(target=None, deleted=False, no_streams=False, max_size=None))
    assert (names, selected, warning) == (["macos"], [], "")
    assert seen == {"names": ["macos"], "listed_streams": True}
