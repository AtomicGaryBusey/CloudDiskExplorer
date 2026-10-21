"""References a browser cannot hold exactly: a macOS system volume's inode numbers are near 2^60, and a merged Mac
volume's Data entries carry a bit above that. As JSON numbers a browser rounds them, and the ref it sends back for
Properties or an export no longer named the entry ("not found", seen on a macOS 27 system volume). The server now
sends them as strings and reads refs as text."""

import json

from cdexp.gui.server import JS_MAX_INT, _js_exact
from cdexp.gui.state import resolve_entry
from cdexp.index import Index

SYSTEM_INODE = 1152921500312607343          # /bin/ls on a macOS 27 sealed system volume
MERGED = 4611686018427481442                # a Data entry at a firmlink (DATA_TAG | 93538)


def _browser(text: str):
    """JSON as a browser's JSON.parse reads it: every number a double."""
    return json.loads(text, parse_int=float, parse_float=float)


def test_numbers_past_2_53_are_sent_as_strings():
    payload = {"ref": SYSTEM_INODE, "size": 7, "ok": True, "rows": [{"ref": MERGED}, {"ref": JS_MAX_INT}],
               "neg": -(JS_MAX_INT + 1)}
    sent = _browser(json.dumps(_js_exact(payload)))
    assert sent["ref"] == str(SYSTEM_INODE) and sent["rows"][0]["ref"] == str(MERGED)
    assert sent["rows"][1]["ref"] == JS_MAX_INT and sent["size"] == 7 and sent["ok"] is True
    assert sent["neg"] == str(-(JS_MAX_INT + 1))
    # what the old JSON gave a browser: a different number
    assert int(_browser(json.dumps(payload))["ref"]) != SYSTEM_INODE


def test_a_ref_sent_back_as_text_names_the_entry(tmp_path):
    ix = Index(tmp_path / "x.db")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 2, 0), ("/bin", "/", "bin", "dir", 0, 3, 0),
                ("/bin/ls", "/bin", "ls", "file", 10, SYSTEM_INODE, 0),
                ("/bin/ls", "/bin", "ls", "file", 10, SYSTEM_INODE + 1, 1)])   # a deleted twin at the same path
    ix._finish({})
    assert resolve_entry(ix, "/bin/ls", str(SYSTEM_INODE))["ref"] == SYSTEM_INODE
    assert resolve_entry(ix, "/bin/ls", str(SYSTEM_INODE + 1))["deleted"] == 1
    rounded = int(float(SYSTEM_INODE))
    assert resolve_entry(ix, "/bin/ls", rounded) is None   # the browser's rounded number named nothing
