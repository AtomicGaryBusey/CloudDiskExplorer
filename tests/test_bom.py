"""macOS bills of materials (cdexp/bom.py) and `cdexp installs --files`. The reader was checked against Apple's lsbom
on macOS 27: the cdexp-macOS VM's 10 receipts (13,447 paths) and a macOS 27 Mac's 182 (1,119,234 paths, 31,525
symbolic links, seven with Size64 records): every path, mode, owner, size, time, checksum and link target the same,
in the same order. Its checksums are POSIX cksum's: 300 of 300 of Apple's installed files gave the same."""

import os
import plistlib
import shutil
import struct
import subprocess
import sys
import types
import zlib
from datetime import datetime

import pytest

from cdexp import bom, files, installs, ops

from test_execution import _index

KINDS = {"file": 1, "dir": 2, "symlink": 3, "device": 4}


def write_bom(paths, leaf=2, large=None, loop=False):
    """A BOMStore as Apple's writes it: `paths` are (id, parent, name, kind, mode, uid, gid, mtime, size, checksum,
    link). Leaves of `leaf` pairs under one branch; `large` {id: 64-bit size} as Size64 records."""
    blocks = [b""]

    def add(data):
        blocks.append(data)
        return len(blocks) - 1

    details_of = {}
    pairs = []
    for pid, parent, name, kind, mode, uid, gid, mtime, size, checksum, link in paths:
        link_raw = link.encode() + b"\0" if link else b""
        details = add(struct.pack(">BBHHIIIIBII", KINDS[kind], 1, 0, mode, uid, gid, mtime, size & 0xFFFFFFFF, 0,
                                  checksum, len(link_raw)) + link_raw)
        details_of[pid] = details
        pairs.append((add(struct.pack(">II", pid, details)), add(struct.pack(">I", parent) + name.encode() + b"\0")))

    def tree(pairs):
        groups = [pairs[i:i + leaf] for i in range(0, len(pairs), leaf)] or [[]]
        nodes = [add(b"") for _ in groups]
        for i, (node, group) in enumerate(zip(nodes, groups)):
            forward = nodes[i + 1] if i + 1 < len(nodes) else (nodes[0] if loop else 0)
            blocks[node] = struct.pack(">HHII", 1, len(group), forward, nodes[i - 1] if i else 0) + b"".join(
                struct.pack(">II", *p) for p in group)
        root = add(struct.pack(">HHII", 0, len(nodes), 0, 0) + b"".join(struct.pack(">II", n, n) for n in nodes))
        return add(b"tree" + struct.pack(">4I", 1, root, 4096, len(pairs)) + b"\0")

    names = {"Paths": tree(pairs), "HLIndex": tree([]), "VIndex": add(b"\0" * 13),
             "Size64": tree([(add(struct.pack(">Q", size)), add(struct.pack(">I", details_of[pid])))
                             for pid, size in (large or {}).items()])}
    body = bytearray(b"\0" * 32)
    table = []
    for data in blocks[1:]:
        table.append((len(body), len(data)))
        body += data
    index_at = len(body)
    body += struct.pack(">I", len(table) + 1) + struct.pack(">II", 0, 0) + b"".join(struct.pack(">II", *t) for t in table)
    index_len = len(body) - index_at
    vars_at = len(body)
    body += struct.pack(">I", len(names)) + b"".join(struct.pack(">IB", n, len(k)) + k.encode() for k, n in names.items())
    body[:32] = b"BOMStore" + struct.pack(">6I", 1, len(blocks), index_at, index_len, vars_at, len(body) - vars_at)
    return bytes(body)


def cksum(data):
    c = bom.Cksum()
    c.update(data)
    return c.digest()


HELLO, CHANGED, EDITED = b"hello\n", b"was longer", b"same size!"
TOOLS = [(1, 0, ".", "dir", 0o40755, 0, 0, 0, 0, 0, None),
         (2, 1, "Library", "dir", 0o40755, 0, 0, 0, 0, 0, None),
         (3, 2, "hello.txt", "file", 0o100644, 0, 80, 1792520789, len(HELLO), cksum(HELLO), None),
         (4, 2, "gone.txt", "file", 0o100644, 0, 80, 1792520789, 3, 1, None),
         (5, 2, "changed.txt", "file", 0o100644, 0, 80, 1792520789, 99, 1, None),
         (6, 2, "edited.txt", "file", 0o100644, 0, 80, 1792520789, len(EDITED), cksum(b"other text"), None),
         (7, 2, "link", "symlink", 0o120755, 0, 0, 1792520789, 9, 2, "hello.txt"),
         (8, 0, "..", "dir", 0o40755, 0, 0, 0, 0, 0, None),
         (9, 8, "outside", "file", 0o100644, 0, 0, 5, 1, 3, None)]


def test_paths_in_lsboms_order_with_64_bit_sizes():
    entries = bom.read(write_bom(TOOLS, large={3: 5 << 30}))
    assert [e.path for e in entries] == [".", "./Library", "./Library/hello.txt", "./Library/gone.txt",
                                         "./Library/changed.txt", "./Library/edited.txt", "./Library/link", "..",
                                         "../outside"]
    hello = entries[2]
    assert (hello.kind, hello.mode, hello.gid, hello.mtime, hello.size) == ("file", 0o100644, 80, 1792520789, 5 << 30)
    assert entries[6].link == "hello.txt" and entries[6].kind == "symlink"


def test_cksum_is_posixs():
    assert cksum(b"") == 0xFFFFFFFF and cksum(b"123456789") == 930766865     # the CRC-32/CKSUM check value
    c = bom.Cksum()
    for i in range(0, 70000, 999):
        c.update(bytes(range(256)) * 4 if i % 2 else b"x" * 999)
    whole = b"".join(bytes(range(256)) * 4 if i % 2 else b"x" * 999 for i in range(0, 70000, 999))
    assert c.digest() == cksum(whole)


@pytest.mark.skipif(sys.platform != "darwin" or not shutil.which("mkbom"), reason="Apple's mkbom and lsbom")
def test_apples_mkbom_read_as_lsbom_reads_it(tmp_path):
    root = tmp_path / "root"
    (root / "Applications" / "Tool.app" / "Contents").mkdir(parents=True)
    (root / "Applications" / "Tool.app" / "Contents" / "Info.plist").write_bytes(b"<plist/>" * 100)
    (root / "Applications" / "Zed").write_bytes(os.urandom(70000))
    (root / "Applications" / "Zed").chmod(0o755)
    (root / "Applications" / "a link").symlink_to("Tool.app/Contents/Info.plist")
    (root / "Applications" / "café \U0001f600").write_text("x", encoding="utf-8")
    out = tmp_path / "x.bom"
    subprocess.run(["mkbom", str(root), str(out)], check=True)
    entries = bom.read(out.read_bytes())
    mine = [f"{e.path}\t{e.mode:o}\t{e.uid}\t{e.gid}" + ("\t\t\t" if e.kind == "dir" else
                                                          f"\t{e.size}\t{e.mtime}\t{e.checksum}") for e in entries]
    ref = subprocess.run(["lsbom", "-p", "fmugstc", str(out)], capture_output=True, text=True, check=True)
    assert mine == ref.stdout.splitlines() and len(mine) == 8
    links = subprocess.run(["lsbom", "-l", str(out)], capture_output=True, text=True, check=True).stdout
    assert [e.link for e in entries if e.kind == "symlink"] == [links.split("\t")[-1].strip()]


def test_damaged_and_crafted_boms_are_refused():
    good = write_bom(TOOLS)
    for raw, message in [(b"BOMStore" + b"\0" * 10, "no BOMStore"), (b"junk" * 10, "no BOMStore"),
                         (good[:8] + struct.pack(">I", 2) + good[12:], "version 2"),
                         (write_bom(TOOLS, loop=True), "loop"),
                         (good[:-300], "do not fit")]:
        with pytest.raises(bom.BomError, match=message):
            bom.read(raw)
    # A parent loop: 2's parent is 3 and 3's is 2
    looped = [(2, 3, "a", "dir", 0o40755, 0, 0, 0, 0, 0, None), (3, 2, "b", "dir", 0o40755, 0, 0, 0, 0, 0, None)]
    with pytest.raises(bom.BomError, match="loop"):
        bom.read(write_bom(looped))
    # A repeated ID keeps both records under their own names; a parent no record has is named as unknown
    twice = TOOLS[:3] + [(3, 2, "again.txt", "file", 0o100644, 0, 0, 1, 1, 1, None),
                         (10, 77, "orphan", "file", 0o100644, 0, 0, 1, 1, 1, None)]
    assert [e.path for e in bom.read(write_bom(twice))] == [".", "./Library", "./Library/hello.txt",
                                                            "./Library/again.txt", "(unknown parent 77)/orphan"]
    # Deep folders: each folder's path is built once, and the total is bounded
    deep = [(1, 0, ".", "dir", 0o40755, 0, 0, 0, 0, 0, None)] + [
        (i, i - 1, "d" * 60, "dir", 0o40755, 0, 0, 0, 0, 0, None) for i in range(2, 1000)]
    assert len(bom.read(write_bom(deep, leaf=500))[-1].path) == 1 + 998 * 61
    deep_bom = write_bom(deep, leaf=500)
    with pytest.raises(bom.BomError, match="more than 1000 characters"):
        old_total, bom.MAX_PATH_TOTAL = bom.MAX_PATH_TOTAL, 1000
        try:
            bom.read(deep_bom)
        finally:
            bom.MAX_PATH_TOTAL = old_total
    # A block table claiming more blocks than its space
    raw = bytearray(good)
    index_at = struct.unpack_from(">I", raw, 16)[0]
    struct.pack_into(">I", raw, index_at, 1 << 30)
    with pytest.raises(bom.BomError, match="block table"):
        bom.read(bytes(raw))


def _receipt(package):
    return plistlib.dumps({"InstallDate": datetime(2026, 10, 20, 18, 26, 29), "InstallPrefixPath": "/",
                           "PackageIdentifier": package, "PackageVersion": "1.0"}, fmt=plistlib.FMT_BINARY)


def test_installs_lists_and_checks_a_packages_files(tmp_path, monkeypatch):
    receipts = "/private/var/db/receipts/"
    contents = {receipts + "com.example.tools.plist": _receipt("com.example.tools"),
                receipts + "com.example.tools.bom": write_bom(TOOLS),
                receipts + "com.example.nobom.plist": _receipt("com.example.nobom"),
                "/Library/hello.txt": HELLO, "/Library/changed.txt": CHANGED, "/Library/edited.txt": EDITED,
                "/Library/link": b"hello.txt", "/outside": b"x"}
    monkeypatch.setattr(files, "stream", lambda volume, disk, row: iter([contents[row["path"]]]))
    session = types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=True, disk=None,
                                    volume=types.SimpleNamespace(fs_type="apfs", label="1:apfs4"))
    rows = list(ops.run_installs(session, types.SimpleNamespace(), lambda m: None).rows)
    paths = {r["packages"]: (r["paths"], r["note"]) for r in rows}
    assert paths["com.example.tools"] == (9, "not in the install history")
    assert paths["com.example.nobom"] == (None, "not in the install history; no .bom beside the receipt")

    result = ops.run_installs(session, types.SimpleNamespace(files=["com.example.*"], check=True), lambda m: None)
    listed = list(result.rows)
    got = {r["path"]: (r["on_volume"], r["differences"]) for r in listed}
    assert len(listed) == 9
    assert got == {"/": ("same", None), "/Library": ("same", None), "/Library/hello.txt": ("same", None),
                   "/Library/gone.txt": ("missing", None), "/Library/changed.txt": ("differs", "size 10"),
                   "/Library/edited.txt": ("differs", f"checksum {cksum(EDITED)}"),
                   "/Library/link": ("differs", "kind file"),       # the test index has no links
                   "..": ("outside the package's root", None), "../outside": ("outside the package's root", None)}
    assert result.summary == {"packages": 2, "same": 3, "differs": 3, "missing": 1, "outside_root": 2,
                              "checksums_compared": 2}
    assert any("com.example.nobom: no .bom" in n for n in result.notes)

    unchecked = list(ops.run_installs(session, types.SimpleNamespace(files=["com.example.tools"]),
                                      lambda m: None).rows)
    assert {r["path"]: r["on_volume"] for r in unchecked}["/Library/edited.txt"] == "same"
    # A ".." name inside the root is not followed out of the package's folder
    escape = [TOOLS[0], (2, 1, "..", "dir", 0o40755, 0, 0, 0, 0, 0, None),
              (3, 2, "outside", "file", 0o100644, 0, 0, 5, 1, 3, None)]
    contents.update({receipts + "com.example.escape.plist": _receipt("com.example.escape"),
                     receipts + "com.example.escape.bom": write_bom(escape)})
    session.index = _index(tmp_path, contents)
    got = [(r["path"], r["on_volume"]) for r in ops.run_installs(
        session, types.SimpleNamespace(files=["com.example.escape"]), lambda m: None).rows]
    assert got == [("/", "same"), ("./..", "outside the package's root"),
                   ("./../outside", "outside the package's root")]
    nothing = ops.run_installs(session, types.SimpleNamespace(files=["org.none"]), lambda m: None)
    assert list(nothing.rows) == [] and nothing.notes[-1].startswith("no receipt of a package matching org.none")


def test_cli_and_gui_options():
    from cdexp import cli
    from cdexp.gui import analysis
    from cdexp.gui.state import ApiError

    args = cli.build_parser().parse_args(["installs", "d", "--files", "com.apple.pkg.*", "x", "--check"])
    assert args.files == ["com.apple.pkg.*", "x"] and args.check
    with pytest.raises(SystemExit, match="--check needs --files"):
        cli.cmd_installs(cli.build_parser().parse_args(["installs", "d", "--check"]))
    opts = analysis.Analyses._options("installs", {"files": ["*"], "check": True})
    assert opts.files == ["*"] and opts.check is True
    for body in ({"check": True}, {"files": "*"}, {"files": ["*"], "check": "yes"}):
        with pytest.raises(ApiError):
            analysis.Analyses._options("installs", body)


def test_leaves_count_every_entry_read(monkeypatch):
    """Leaves whose entries repeat (or that share bytes through the block table) cannot multiply the work: the cap
    counts entries read, not distinct ones kept (the security review of 1245cf3)."""
    raw = write_bom(TOOLS, leaf=1, large={3: 5 << 30, 4: 6 << 30, 5: 7 << 30})
    assert bom.Bom(raw).sizes64() and len(bom.read(raw)) == 9
    monkeypatch.setattr(bom, "MAX_PATHS", 2)
    with pytest.raises(bom.BomError, match="more than 2 entries"):
        bom.Bom(raw).sizes64()


def test_a_large_block_table_is_not_copied():
    """The block table is read per block from the file's bytes: no Python object per block (a table of 2^24 entries
    was a list of tuples of about 2 GB)."""
    import tracemalloc

    good = write_bom(TOOLS)
    index_at, index_len = struct.unpack_from(">II", good, 16)
    count = struct.unpack_from(">I", good, index_at)[0]
    extra = 1 << 20
    raw = bytearray(good[:index_at]) + struct.pack(">I", count + extra) + good[index_at + 4:index_at + index_len] + \
        b"\0" * (extra * 8)
    vars_at = len(raw)
    vars_len = struct.unpack_from(">I", good, 28)[0]
    raw += good[struct.unpack_from(">I", good, 24)[0]:][:vars_len]
    struct.pack_into(">6I", raw, 8, 1, count + extra, index_at, index_len + extra * 8, vars_at, vars_len)
    raw = bytes(raw)
    tracemalloc.start()
    try:
        parsed = bom.Bom(raw)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert parsed.nblocks == count + extra and peak < 1 << 20
    assert [e.path for e in parsed.entries()][:2] == [".", "./Library"]
