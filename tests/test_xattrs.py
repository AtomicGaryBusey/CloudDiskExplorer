"""The extended attributes of ext, XFS, Btrfs, F2FS and EROFS files (xattrs.py) against Linux's own list of them, in every form the two keep
them in; then each place changed in a copy: what cannot be read is said, and nothing else is lost with it."""

import hashlib
import json
import lzma
import re
import struct
from pathlib import Path

import pytest

import fixturecopy
from cdexp import cli, overlayfs, xattrs
from cdexp.disk import volumes
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"
LINUX = json.loads(lzma.open(FIXTURES / "xattrs-linux.json.xz").read())
ACLS = {"system.posix_acl_access": "trusted.SGI_ACL_FILE", "system.posix_acl_default": "trusted.SGI_ACL_DEFAULT"}
KINDS = sorted(LINUX)
MORE = json.loads(lzma.open(FIXTURES / "xattrs-more.json.xz").read())
EVERY = {**LINUX, **MORE}


@pytest.fixture
def image(tmp_path):
    def make(kind):
        path = tmp_path / f"xattrs-{kind}.img"
        fixturecopy.unpack(FIXTURES / f"xattrs-{kind}.img.xz", path)
        return path
    return make


def _volume(path):
    return next(v for v in volumes(cli.open_any(str(path))) if v.fs_type)


def _read(path, name):
    volume = _volume(path)
    return xattrs.of_entry(volume, volume.fs.get(name).inum)


def _patch(path, at, raw):
    with open(path, "r+b") as fh:
        fh.seek(at)
        fh.write(raw)


def _acl(value):
    """An ACL in the form getxattr gives it: version 2, then a tag, rights and an ID for each."""
    version, *_ = struct.unpack_from("<I", value)
    names = {1: "user", 2: "user", 4: "group", 8: "group", 16: "mask", 32: "other"}
    assert version == 2
    return ",".join(f"{names[tag]}:{who if tag in (2, 8) else ''}:" + "".join(
        c if rights & b else "-" for c, b in zip("rwx", (4, 2, 1))) for tag, rights, who in struct.iter_unpack("<HHI", value[4:]))


@pytest.mark.parametrize("kind", KINDS)
def test_every_attribute_is_as_linux_gives_it(image, kind):
    path, places = image(kind), set()
    for name, want in LINUX[kind].items():
        found, problems = _read(path, name)
        assert problems == []
        got = {a["name"]: a["value"] for a in found}
        places |= {" ".join(a["where"].split()[:3]) for a in found}
        plain = {k: bytes.fromhex(v) for k, v in want.items() if k not in ACLS}
        assert {k: v for k, v in got.items() if k not in ACLS} == plain
        for linux, xfs in ACLS.items():
            if linux in want:
                key = linux if kind.startswith("ext") else xfs
                assert xattrs.meaning(key, got[key]) == _acl(bytes.fromhex(want[linux]))
        assert all(a["size"] == len(a["value"]) for a in found) and len(found) == len(got)
    if kind.startswith("ext"):
        shared, = _read(path, "/etc/same-a.txt")[0]
        assert shared["where"].endswith(", which 2 files share")
    if kind == "ext2":
        assert "in the inode" not in places
    else:
        assert "in the inode" in places and len(places) > 2


def test_xfs_attributes_scattered_over_the_volume(tmp_path):
    """400 values of a block each, whose places are in a B+tree of extents."""
    path = tmp_path / "extlog.img"
    fixturecopy.unpack(FIXTURES / "xfs-log-extlog.img.xz", path)
    found, problems = _read(path, "/work/many.txt")
    assert problems == [] and {a["name"]: a["value"] for a in found} == {
        f"user.a{i:03}": f"v{i}-".encode() * 700 for i in range(1, 401)}


def test_what_stat_says(image, capsys, tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path = image("ext4")

    def stat(name):
        cli.main(["stat", str(path), name])
        return {" ".join(k.split()): v for k, _, v in
                (line.partition("  ") if not line.startswith("  ") else ("  " + line[2:].split("  ")[0], "", line[2:].partition("  ")[2].strip())
                 for line in capsys.readouterr().out.splitlines())}
    tool = stat("/bin/tool")
    assert tool["extended attributes"].strip() == "1"
    assert tool["security.capability"] == "20 bytes, in the inode: cap_setuid,cap_net_raw=ep"
    assert stat("/etc/labelled.txt")["security.selinux"].endswith("in the inode: system_u:object_r:shadow_t:s0")
    long = stat("/etc/long.txt")["user.long"]
    assert long.startswith("9000 bytes, in an inode of its own, ") and "(SHA-256 " in long
    assert "extended attributes" not in stat("/etc/none.txt")


def test_the_api_gives_the_same(server, image):  # noqa: F811
    path = image("xfs5")
    name = "x"
    server.json("POST", "/api/disks", {"name": name, "url": str(path)}, expect=201)
    label = server.json("GET", f"/api/disks/{name}")["volumes"][0]["label"]
    cli.main(["index", name, "-v", label])
    entry = server.json("GET", vol_url(name, label, "entry", path="/bin/tool"))
    (found,), problems = entry["xattrs"]["attributes"], entry["xattrs"]["problems"]
    assert problems == [] and (found["name"], found["meaning"]) == ("security.capability", "cap_setuid,cap_net_raw=ep")
    assert found["value_hex"] == LINUX["xfs5"]["/bin/tool"]["security.capability"]
    assert "xattrs" not in server.json("GET", vol_url(name, label, "entry", path="/etc/none.txt"))


def test_capabilities_in_words():
    def value(version, effective, permitted, inheritable=0, root=None):
        return struct.pack("<5I", version << 24 | effective, permitted & 0xFFFFFFFF, inheritable & 0xFFFFFFFF,
                           permitted >> 32, inheritable >> 32) + (b"" if root is None else struct.pack("<I", root))
    said = xattrs.capabilities
    assert said(value(2, 0, 1 << 21)) == "cap_sys_admin=p"
    assert said(value(2, 1, 1 << 7 | 1 << 39, 1 << 7)) == "cap_setuid=eip cap_bpf=ep"
    assert said(value(3, 1, 1 << 63, 0, 100000)) == "cap_63=ep (for a user namespace whose root is uid 100000)"
    assert said(value(2, 0, 0)) == "none"
    assert said(struct.pack("<3I", 1 << 24 | 1, 1, 0)) == "cap_chown=ep"
    assert said(value(3, 1, 1)) is None and said(b"") is None and said(bytes(21)) is None


def test_what_is_no_acl_is_given_as_it_is():
    entry = struct.pack("<HH", 1, 7)
    assert xattrs.acl("system.posix_acl_access", struct.pack("<I", 1) + entry) == "user::rwx"
    for wrong in (b"", struct.pack("<I", 2) + entry, struct.pack("<I", 1) + entry + b"\0", struct.pack("<IHH", 1, 2, 7),
                  struct.pack("<IHH", 1, 3, 7), struct.pack("<IHH", 1, 1, 9), struct.pack("<I", 1)):
        assert xattrs.acl("system.posix_acl_access", wrong) is None
    assert xattrs.acl("trusted.SGI_ACL_FILE", struct.pack(">I", 2) + bytes(12)) is None
    assert xattrs.acl("user.note", struct.pack("<I", 1) + entry) is None


# -- damaged and crafted -----------------------------------------------------------------------------------------------

def _ext_block(path, name):
    """Where the file's block of attributes is."""
    where = next(a["where"] for a in _read(path, name)[0] if a["where"].startswith("in block"))
    return int(where.split()[2].rstrip(",")) * 1024


def test_ext_places_that_are_wrong_are_said(image):
    path = image("ext4")
    at = _ext_block(path, "/etc/block.txt")
    whole = path.read_bytes()[at:at + 1024]
    before = {a["name"] for a in _read(path, "/etc/block.txt")[0]}
    offset = 32
    _patch(path, at + offset + 2, struct.pack("<H", 1020))                  # the first one's value: past the block's end
    found, problems = _read(path, "/etc/block.txt")
    lost, = [a for a in found if a["value"] is None]
    assert {a["name"] for a in found} == before and problems == [f"the value of {lost['name']} is not where its entry says"]
    _patch(path, at, whole)
    _patch(path, at + offset, b"\xff" * (1024 - offset))                     # entries with the longest names, to the end
    found, problems = _read(path, "/etc/block.txt")
    assert len(found) == 3 and problems[-1] == f"the attributes in block {at // 1024} go on past the end of their place"
    _patch(path, at, bytes(1024))
    found, problems = _read(path, "/etc/block.txt")
    assert problems == [f"block {at // 1024}, which its inode names for attributes, holds none"] and found == []
    volume = _volume(path)
    assert xattrs.details(volume, {"ref": volume.fs.get("/etc/block.txt").inum}) == {"attributes": [], "problems": problems}


def test_a_large_value_only_from_an_inode_that_is_for_values(image):
    path = image("ext4")
    volume = _volume(path)
    from cdexp.extdeleted import Layout

    ref = volume.fs.get("/etc/long.txt").inum
    (found,), _ = xattrs.of_entry(volume, ref)
    number = int(found["where"].rsplit(" ", 1)[1])
    at = Layout(volume.fs).inode_offset(number)
    flags, = struct.unpack("<I", path.read_bytes()[at + 32:at + 36])
    _patch(path, at + 32, struct.pack("<I", flags & ~0x200000))              # an ordinary file's inode
    (found,), problems = _read(path, "/etc/long.txt")
    assert found["value"] is None and found["size"] == 9000
    assert problems == ["the value of user.long is not where its entry says"]


def _xfs_blocks(path, magic, at):
    raw = path.read_bytes()
    return [i for i in range(0, len(raw), 4096) if raw[i + at:i + at + len(magic)] == magic]


def test_xfs_blocks_that_are_wrong_are_said(image, monkeypatch):
    path = image("xfs5")
    want = LINUX["xfs5"]["/etc/long.txt"]
    ino = _volume(path).fs.get("/etc/long.txt").inum
    leaves = [b for b in _xfs_blocks(path, b"\x3b\xee", 8) if path.read_bytes()[b + 48:b + 56] == struct.pack(">Q", ino)]
    assert len(leaves) > 2
    whole = path.read_bytes()[leaves[0]:leaves[0] + 4096]
    _patch(path, leaves[0] + 48, struct.pack(">Q", ino + 1))                # another inode's
    found, (problem,) = _read(path, "/etc/long.txt")
    assert 0 < len(found) < len(want) and problem.endswith("holds no attributes of this inode")
    _patch(path, leaves[0], whole)
    _patch(path, leaves[0] + 80 + 6, bytes([whole[80 + 6] | 0x80]))         # its first entry: not whole
    found, (problem,) = _read(path, "/etc/long.txt")
    hidden, = set(want) - {a["name"] for a in found}
    assert problem.startswith("1 attribute(s) in attribute block ") and problem.endswith(f"which Linux does not show: {hidden}")
    # a system that stopped while it set one leaves this for good: no fault to a search for others, or overlayfs.py would
    # not know such a file with a hole for whole, which Linux reads
    volume = _volume(path)
    ref = volume.fs.get("/etc/long.txt").inum
    assert xattrs.of_entry(volume, ref, xattrs.Pass(volume, xattrs.is_metacopy, values=False)) == ([], [])
    assert xattrs.of_entry(volume, ref, xattrs.Pass(volume, hidden, values=False)) == ([], [problem])
    entry = {"ref": ref, "kind": "file", "size": 5}
    with monkeypatch.context() as patch:
        patch.setattr(overlayfs, "_none_xfs", lambda node: True)            # as if the file were one hole
        assert overlayfs.why_not_read(volume, entry, []) is None
        patch.setattr(xattrs, "is_metacopy", lambda name: name == hidden)       # and the half set one its mark
        assert overlayfs.why_not_read(volume, entry, []) == overlayfs.NOT_KNOWN
    _patch(path, leaves[0], whole)
    node, = [b for b in _xfs_blocks(path, b"\x3e\xbe", 8) if path.read_bytes()[b + 48:b + 56] == struct.pack(">Q", ino)]
    child, = struct.unpack(">I", path.read_bytes()[node + 68:node + 72])
    below = bytearray(path.read_bytes()[node:node + 4096])                  # its first child: a node too, of one that is nowhere
    below[56:58], below[68:72] = struct.pack(">H", 1), struct.pack(">I", 1 << 30)
    first = node + child * 4096                                             # (the fork is one run of blocks)
    assert first in leaves
    kept = path.read_bytes()[first:first + 4096]
    _patch(path, first, bytes(below))
    found, problems = _read(path, "/etc/long.txt")
    assert problems == [f"attribute block {1 << 30} is not in the volume"] and 200 < len(found) < len(want)
    _patch(path, first, kept)
    _patch(path, node + 64 + 4, struct.pack(">I", 0))                       # its first child: itself
    found, problems = _read(path, "/etc/long.txt")
    assert "attribute block 0 is named twice" in problems and found
    _patch(path, node + 64 + 4, struct.pack(">I", 1 << 30))
    assert f"attribute block {1 << 30} is not in the volume" in _read(path, "/etc/long.txt")[1]


def test_a_value_that_looks_like_a_block_of_attributes_is_not_read_as_one(image):
    """On version 4 a large value's blocks have no header: whoever writes one chooses all of its bytes."""
    path = image("xfs4")
    raw = path.read_bytes()
    at = raw.index(b"0123456789" * 400)
    leaf = _xfs_blocks(path, b"\xfb\xee", 8)[0]
    _patch(path, at, raw[leaf:leaf + 4000])
    found, problems = _read(path, "/etc/long.txt")
    assert problems == [] and {a["name"] for a in found} == set(LINUX["xfs4"]["/etc/long.txt"])
    assert next(a for a in found if a["name"] == "user.long")["value"][:4000] == raw[leaf:leaf + 4000]


@pytest.mark.parametrize("kind, limit, value", [("xfs5", "MAX_READ", 5 * 4096), ("ext4", "MAX_READ", 2048), ("xfs4", "MAX_LISTED", 40)])
def test_the_bounds_are_said(image, monkeypatch, kind, limit, value):
    monkeypatch.setattr(xattrs, limit, value)
    found, problems = _read(image(kind), "/etc/long.txt")
    if limit == "MAX_LISTED":
        assert len(found) == 40 and problems[-1] == "more than 40 attributes: the rest not listed"
    else:
        assert problems and "the rest not read" in problems[-1]


def test_a_source_that_does_not_answer_is_no_file_without_attributes(image):
    volume = _volume(image("ext4"))
    ref = volume.fs.get("/bin/tool").inum

    class Gone:
        def __init__(self, fh):
            self.fh = fh

        def __getattr__(self, name):
            return getattr(self.fh, name)

        def read(self, n=-1):
            raise TimeoutError("no answer")
    volume.fs.fh = Gone(volume.fs.fh)
    with pytest.raises(TimeoutError):
        xattrs.of_entry(volume, ref)


# -- one value whole ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("kind", KINDS)
def test_cat_gives_one_value_whole(image, kind, capfdbinary, tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path = str(image(kind))
    for name in ("/etc/short.txt", "/etc/block.txt", "/etc/labelled.txt", "/bin/tool", "/etc"):
        for attribute, value in LINUX[kind][name].items():
            if "acl" in attribute.lower():
                continue
            cli.main(["cat", path, name, "--ea", attribute])
            out, value = capfdbinary.readouterr(), bytes.fromhex(value)
            assert out.out == value
            assert f"extended attribute {attribute}: {len(value)} bytes, SHA-256 {hashlib.sha256(value).hexdigest()}\n" in out.err.decode()
    if kind != "ext2":
        cli.main(["cat", path, "/etc/long.txt", "--ea", "user.long"])
        assert capfdbinary.readouterr().out == b"0123456789" * 900
    for name, has in (("USER.COLOUR", "trusted.tag, user.colour, user.empty"), ("nope", "trusted.tag, user.colour, user.empty")):
        with pytest.raises(SystemExit) as said:
            cli.main(["cat", path, "/etc/short.txt", "--ea", name])
        text = str(said.value)
        assert text.startswith(f"/etc/short.txt has no extended attribute '{name}' (it has: ")
        assert sorted(text.partition("it has: ")[2].rstrip(")").split(", ")) == has.split(", ")
    with pytest.raises(SystemExit, match=r"\(it has: none\)"):
        cli.main(["cat", path, "/etc/none.txt", "--ea", "user.x"])


def test_a_value_that_cannot_be_read_is_an_error_and_a_second_of_its_name_is_said(image, capfdbinary, tmp_path, monkeypatch, server):  # noqa: F811
    path = image("ext4")
    whole = path.read_bytes()
    at = _ext_block(path, "/etc/block.txt")
    name = next(a["name"] for a in _read(path, "/etc/block.txt")[0])
    size = len(LINUX["ext4"]["/etc/block.txt"][name]) // 2
    _patch(path, at + 32 + 2, struct.pack("<H", 1020))
    with pytest.raises(SystemExit) as said:
        cli.main(["cat", str(path), "/etc/block.txt", "--ea", name])
    why = f"its value, {size} bytes, could not be read; the value of {name} is not where its entry says"
    assert str(said.value) == f"/etc/block.txt: {name}: {why}" and capfdbinary.readouterr().out == b""

    server.json("POST", "/api/disks", {"name": "x", "url": str(path)}, expect=201)
    label = server.json("GET", "/api/disks/x")["volumes"][0]["label"]
    cli.main(["index", "x", "-v", label])
    capfdbinary.readouterr()
    answer = server.json("GET", vol_url("x", label, "download", path="/etc/block.txt", variant="ea", stream=name), expect=422)
    assert why in json.dumps(answer) and "unreadable" in json.dumps(answer)
    answer = server.json("GET", vol_url("x", label, "download", path="/etc/block.txt", variant="ea", stream="user.none"), expect=404)
    assert "has no extended attribute" in json.dumps(answer)
    response, raw = server.request("GET", vol_url("x", label, "download", path="/etc/long.txt", variant="ea", stream="user.long"))
    assert response.status == 200 and raw == b"0123456789" * 900

    _patch(path, 0, whole)
    twice = tmp_path / "twice.img"
    fixturecopy.copy(path, twice)
    raw = whole[at:at + 1024]
    names, entry = [], 32
    while raw[entry:entry + 4] != bytes(4):
        names.append((entry, raw[entry]))
        entry += 16 + raw[entry] + 3 & ~3
    same = [e for e in names if e[1] == 3]                                  # user.one and user.two
    assert len(same) == 2
    _patch(twice, at + same[1][0] + 16, raw[same[0][0] + 16:same[0][0] + 19])
    first = raw[same[0][0] + 16:same[0][0] + 19].decode()
    cli.main(["cat", str(twice), "/etc/block.txt", "--ea", f"user.{first}"])
    out = capfdbinary.readouterr()
    assert out.out.hex() == LINUX["ext4"]["/etc/block.txt"][f"user.{first}"]
    assert "the file has 2 of this name, which Linux never writes: this is the first" in out.err.decode()


def test_a_deleted_files_inode_is_said_to_be_as_it_is_now(image, capfdbinary, tmp_path, monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path = str(image("ext2"))
    cli.main(["index", path])
    session = cli.Session(SimpleNamespace(disk=path, volume="0"))
    session.index.db.execute("UPDATE entries SET deleted = 1 WHERE path = '/bin/tool'")
    session.index.db.commit()
    session.close()
    capfdbinary.readouterr()
    said = b"the inode is read as it is now: a deleted entry's may hold another file"
    cli.main(["cat", path, "/bin/tool", "--ea", "security.capability"])
    assert said in capfdbinary.readouterr().err
    cli.main(["stat", path, "/bin/tool"])
    assert b"1  (" + said + b")" in capfdbinary.readouterr().out
    cli.main(["cat", path, "/etc/short.txt", "--ea", "user.colour"])
    assert said not in capfdbinary.readouterr().err


def _found(capsys, path, *words):
    capsys.readouterr()
    cli.main(["find", path, "*", *words])
    out = capsys.readouterr()
    return {line.split()[2]: line.partition("  [attributes: ")[2].rstrip("]") for line in out.out.splitlines()}, out.err


@pytest.mark.parametrize("kind", sorted(EVERY))
def test_find_with_attributes_lists_the_files_linux_lists_them_for(image, kind, capsys, tmp_path, monkeypatch, server):  # noqa: F811
    """`find --with ea` listed nothing on a volume where files have attributes."""
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path, fs, linux = str(image(kind)), {"f2fs": "f2fs"}.get(kind, kind.rstrip("2345")), EVERY[kind]
    takes = {"ea": lambda n: True, "user-ea": lambda n: n.startswith("user."), "acl": lambda n: "acl" in n.lower()}
    tops = ("/home", "/before") if kind == "btrfs" else ("",)               # (Btrfs: a subvolume and its snapshot)
    want = {word: {p for p, held in linux.items() if any(map(take, held))} for word, take in takes.items()}
    assert want["acl"] == {top + "/etc" for top in tops} | {top + "/etc/acl.txt" for top in tops} and want["user-ea"] < want["ea"] < set(linux)
    cli.main(["index", path])
    for word, files_ in want.items():
        found, said = _found(capsys, path, "--with", word)
        assert set(found) == files_, word
        assert f"entries looked at, {len(files_)} with what was asked for\n" in said and "NOT looked at" not in said
    found, _ = _found(capsys, path, "--with", "acl", "--with", "user-ea")        # both: the folder alone
    assert set(found) == {top + "/etc" for top in tops} and all("user.folder" in n and "acl" in n.lower() for n in found.values())
    assert _found(capsys, path, "--with", "user-ea", "--type", "executable")[0] == {}

    where = {"ntfs": "NTFS", "exfat": "exFAT", "hfs": "HFS+ and APFS"}
    for name, only in cli.WITH_ONLY.items():
        if fs in only:
            continue
        with pytest.raises(SystemExit) as said:
            cli.main(["find", path, "*", "--with", name])
        on = "NTFS, ReFS, ext and F2FS" if name == "encrypted" else where[only[0]]
        assert str(said.value) == (f"--with {name}: cdexp looks for this on {on} only, "
                                   f"and this volume is {fs}")
    cli.main(["find", path, "*", "--with", "truncated-times"])              # any file system's times
    if kind == "xfs5":
        assert _found(capsys, path, "--with", "user-ea")[0]["/etc/long.txt"].endswith("user.n006 and 293 more")

    server.json("POST", "/api/disks", {"name": "x", "url": path}, expect=201)
    label = server.json("GET", "/api/disks/x")["volumes"][0]["label"]
    cli.main(["index", "x", "-v", label])
    for word, files_ in want.items():
        rows = server.json("GET", vol_url("x", label, "find", **{"with": word}))
        assert {row["path"] for row in rows} == files_ and all(
            len(row["xattr_names"]) == min(row["xattr_count"], 32) > 0 for row in rows)
    answer = server.json("GET", vol_url("x", label, "find", **{"with": "txf"}), expect=400)
    assert f"--with txf: cdexp looks for this on NTFS only, and this volume is {fs}" in json.dumps(answer)


def test_with_filters_by_file_system():
    assert set(cli.WITH_ONLY) | {"truncated-times"} == set(cli.WITH_NAMES) and cli.IN_INODES == xattrs.READ_ON
    assert cli.with_filters(["ea"], "ntfs") == ([cli.WITH_FILTERS["ea"]], [])
    assert cli.with_filters(["acl", "ea", "acl"], "xfs") == ([], ["acl", "ea"])
    for name, fs, said in (("ea", "fat", "on NTFS, ext, XFS, Btrfs, F2FS and EROFS only"), ("acl", "ntfs", "on ext, XFS, Btrfs, F2FS and EROFS only"),
                           ("mixed-utc-offsets", "ntfs", "on exFAT only")):
        with pytest.raises(SystemExit) as refused:
            cli.with_filters([name], fs)
        assert said in str(refused.value) and str(refused.value).endswith(f"this volume is {fs}")


def test_what_a_search_by_attribute_did_not_read_is_said(image, capsys, tmp_path, monkeypatch, server):  # noqa: F811
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path = image("ext4")
    cli.main(["index", str(path)])
    whole, _ = _found(capsys, str(path), "--with", "user-ea")
    volume = _volume(path)
    rows = [{"ref": volume.fs.get(p).inum, "path": p, "deleted": p == "/etc/long.txt"} for p in sorted(LINUX["ext4"])]
    kept, said, all_ = xattrs.having(volume, rows, ["user-ea"])
    assert all_ and "; 1 of the matches are deleted: their inodes are read as they are now" in said
    twice, _, _ = xattrs.having(volume, rows + rows, ["user-ea"])
    assert len(twice) == 2 * len(kept)
    many = xattrs.Pass(volume, lambda n: True, values=False)                    # no value is read, or missed
    held, problems = xattrs.of_entry(volume, volume.fs.get("/etc/long.txt").inum, many)
    assert (held[0]["name"], held[0]["value"], held[0]["size"], problems) == ("user.long", None, 9000, [])
    assert xattrs.PASS_READ - many.left <= 256 + 1024
    xfs = _volume(image("xfs5"))
    held, _ = xattrs.of_entry(xfs, xfs.fs.get("/etc/long.txt").inum, xattrs.Pass(xfs, lambda n: True, values=False))
    assert len(held) == 301 and {a["value"] for a in held} == {None} and 9000 in {a["size"] for a in held}
    with monkeypatch.context() as less:
        less.setattr(xattrs, "FILE_READ", 256 + 1024)                           # no room for a value of 9,000 bytes
        assert xattrs.having(volume, rows, ["user-ea"])[0] == kept
        less.setattr(xattrs, "PASS_READ", len(rows) * 256 + 5 * 1024)           # nor for any inode twice
        again, _, all_ = xattrs.having(volume, rows * 3, ["user-ea"])
        assert all_ and len(again) == 3 * len(kept)
    few, said, all_ = xattrs.having(volume, rows, ["user-ea"], stop_after=1)
    assert len(few) == 2 and not all_ and "more NOT looked at" in said
    assert xattrs.having(volume, [{"ref": None, "path": "/gone", "deleted": 1}], ["ea"])[1].endswith(
        "; the attributes of 1 more were not read whole, so they may have it too, the first /gone: it has no inode")

    server.json("POST", "/api/disks", {"name": "x", "url": str(path)}, expect=201)
    label = server.json("GET", "/api/disks/x")["volumes"][0]["label"]
    cli.main(["index", "x", "-v", label])
    url = vol_url("x", label, "find", **{"with": "user-ea"})
    response, _ = server.request("GET", url)
    assert response.headers["X-Cdexp-Truncated"] == "0" and "entries looked at" in response.headers["X-Cdexp-Note"]
    with monkeypatch.context() as less:
        less.setattr(xattrs, "PASS_READ", 256 * 4)
        response, raw = server.request("GET", url)
        assert response.headers["X-Cdexp-Truncated"] == "1" and "NOT looked at" in response.headers["X-Cdexp-Note"]
        assert len(json.loads(raw)) < len(whole)
        response, _ = server.request("GET", url + "&type_mismatch=1")
        assert response.headers["X-Cdexp-Truncated"] == "1"

    at = _ext_block(path, "/etc/block.txt")
    _patch(path, at, b"\0" * 4)
    found, said = _found(capsys, str(path), "--with", "user-ea")
    assert set(found) == set(whole) - {"/etc/block.txt"}
    assert "the attributes of 1 more were not read whole, so they may have it too, the first /etc/block.txt: block " in said


@pytest.mark.parametrize("kind, where, was", [("ext4", "/etc/block.txt", "three"), ("xfs5", "/etc/short.txt", "colour"),
                                               ("xfs4", "/etc/block.txt", "three")])
def test_an_attribute_name_that_is_not_utf_8_fails_no_search_and_no_download(kind, where, was, image, capfdbinary, tmp_path, monkeypatch, server):  # noqa: F811
    """The commit security review's case: a name in the search's note, or in a download's, made the answer a 500."""
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path = image(kind)
    for found in re.finditer(b"(?<!-)" + was.encode() + b"(?!-)", path.read_bytes()):   # its entry, and XFS's log; not the value
        _patch(path, found.start() + 2, b"\xff\xfe")
    server.json("POST", "/api/disks", {"name": "x", "url": str(path)}, expect=201)
    label = server.json("GET", "/api/disks/x")["volumes"][0]["label"]
    cli.main(["index", "x", "-v", label])
    odd = f"user.{was[:2]}\udcff\udcfe{was[4:]}"
    row, = [r for r in server.json("GET", vol_url("x", label, "find", **{"with": "user-ea"})) if r["path"] == where]
    assert odd in row["xattr_names"]
    ticket = server.json("POST", vol_url("x", label, "download-ticket"),
                         {"path": where, "variant": "ea", "stream": odd}, expect=201)["ticket"]
    response, got = server.request("GET", vol_url("x", label, "download", ticket=ticket))
    assert response.status == 200 and got.hex() == LINUX[kind][where][f"user.{was}"]
    assert "%5Cudcff" in response.headers["Content-Disposition"]
    for absent in (f"user.{was}", odd + "x", odd[:-1]):                 # one that is not there, and is said so by name
        response, got = server.request("POST", vol_url("x", label, "download-ticket"),
                                       {"path": where, "variant": "ea", "stream": absent})
        if response.status == 201:
            response, got = server.request("GET", vol_url("x", label, "download", ticket=json.loads(got)["ticket"]))
        assert response.status == 404 and "no extended attribute" in json.loads(got)["error"], (response.status, got)

    monkeypatch.setattr(xattrs, "of_entry", lambda *a: ([], [f"the value of {odd} is not where its entry says"]))
    response, _ = server.request("GET", vol_url("x", label, "find", **{"with": "user-ea"}))
    assert response.status == 200 and "%5Cudcff" in response.headers["X-Cdexp-Note"]
    capfdbinary.readouterr()
    cli.main(["find", "x", "-v", label, "*", "--with", "user-ea"])
    assert f"the value of user.{was[:2]}\\uDCFF\\uDCFE{was[4:]} is not where".encode() in capfdbinary.readouterr().err


# -- Btrfs -------------------------------------------------------------------------------------------------------------

BTRFS = MORE["btrfs"]


def test_every_attribute_on_btrfs_is_as_linux_gives_it(image, capfdbinary, tmp_path, monkeypatch, server):  # noqa: F811
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path = image("btrfs")
    volume, seen = _volume(path), 0
    for entry in volume.fs.entries():
        found, problems = xattrs.of_entry(volume, entry.ref)
        assert {a["name"]: a["value"].hex() for a in found} == BTRFS[entry.path] and len(found) == len(BTRFS[entry.path])
        assert problems == [] and all(a["size"] == len(a["value"]) for a in found)
        for a in found:
            if "acl" in a["name"]:
                assert xattrs.meaning(a["name"], a["value"]) == _acl(a["value"])
                assert xattrs.meaning(a["name"], a["value"][:-2]) is None
        seen += 1
    assert seen == len(BTRFS) and len(BTRFS["/home/etc/none.txt"]) == 2         # the two with one hash

    path = str(path)
    for name, colour in (("/home/etc/short.txt", b"red"), ("/before/etc/short.txt", b"blue")):      # now, and in the snapshot
        cli.main(["cat", path, name, "--ea", "user.colour"])
        assert capfdbinary.readouterr().out == colour
    cli.main(["stat", path, "/home/bin/tool"])
    assert b"cap_setuid,cap_net_raw=ep" in capfdbinary.readouterr().out
    cli.main(["stat", path, "/home/etc/acl.txt"])
    assert b"user:1000:rw-" in capfdbinary.readouterr().out
    server.json("POST", "/api/disks", {"name": "x", "url": path}, expect=201)
    label = server.json("GET", "/api/disks/x")["volumes"][0]["label"]
    cli.main(["index", "x", "-v", label])
    held = server.json("GET", vol_url("x", label, "entry", path="/home/etc/block.txt"))["xattrs"]
    assert {a["name"]: a["value_hex"] for a in held["attributes"]} == BTRFS["/home/etc/block.txt"]
    response, raw = server.request("GET", vol_url("x", label, "download", path="/home/etc/long.txt", variant="ea", stream="user.long"))
    assert response.status == 200 and raw == b"0123456789" * 900


def test_what_a_damaged_btrfs_says_of_its_attributes(image, monkeypatch):
    path = image("btrfs")
    raw, at, places = path.read_bytes(), -1, []
    while (at := raw.find(b"0123456789" * 900, at + 1)) >= 0:
        places.append(at)
    assert len(places) >= 2                                     # the tree block has two copies
    _patch(path, places[0], b"X")
    volume = _volume(path)
    ref = next(e.ref for e in volume.fs.entries() if e.path == "/home/etc/long.txt")
    (found,), problems = xattrs.of_entry(volume, ref)
    assert found["value"] == b"0123456789" * 900 and problems == []         # the other copy
    for place in places:
        _patch(path, place, b"X")
    volume = _volume(path)
    found, problems = xattrs.of_entry(volume, ref)
    assert len(problems) == 1 and "of the tree blocks that lead to them are damaged in every copy" in problems[0]

    def item(name, value, size=None):
        return bytes(25) + struct.pack("<HHB", len(value) if size is None else size, len(name), 8) + name + value
    for items, names, said in (
            ([item(b"user.a", b"1") + item(b"user.b", b"2", 9)], ["user.a"], "an item of its attributes goes on past its end"),
            ([item(b"user.a", b"1") + bytes(7), item(b"user.c", b"")], ["user.a", "user.c"], "goes on past its end"),
            ([item(b"", b"1")], [], "goes on past its end"),
            ([item(b"user.a", b"1")] * (xattrs.MAX_LISTED + 9), ["user.a"] * xattrs.MAX_LISTED, "more than any that Linux writes")):
        monkeypatch.setattr(volume.fs, "attribute_items", lambda ref, before=None, items=items: iter(items))
        found, problems = xattrs.of_entry(volume, 1)
        assert [a["name"] for a in found] == names and said in problems[0]
    monkeypatch.setattr(volume.fs, "attribute_items", lambda ref, before=None: (item(b"user.a", bytes(16000)) for _ in range(1 << 30)))
    monkeypatch.setattr(xattrs, "MAX_READ", 100_000)
    found, problems = xattrs.of_entry(volume, 1)
    assert len(found) == 6 and problems == ["its attributes are more than any that Linux writes: the rest not read"]


# -- F2FS and EROFS ----------------------------------------------------------------------------------------------------

def _entry(volume, name):
    return xattrs.of_entry(volume, next(e.ref for e in volume.fs.entries() if e.path == name))


@pytest.mark.parametrize("kind,places", [
    ("f2fs", ["in node N", "in the inode", "in the inode and node N"]), ("erofs", ["after the inode", "in the area that files share"])])
def test_every_attribute_on_f2fs_and_erofs_is_as_linux_gives_it(image, capfdbinary, tmp_path, monkeypatch, kind, places):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path = image(kind)
    volume, seen, where = _volume(path), 0, set()
    for entry in volume.fs.entries():
        found, problems = xattrs.of_entry(volume, entry.ref)
        want = {a: bytes.fromhex(v) for a, v in MORE[kind][entry.path].items()}
        assert problems == [] and [a["size"] for a in found] == [len(a["value"]) for a in found] and len(found) == len(want)
        for a in found:
            if "acl" in a["name"]:                      # (F2FS keeps ext's form of it: getxattr gives another)
                assert xattrs.meaning(a["name"], a["value"]) == _acl(want.pop(a["name"]))
            else:
                assert a["value"] == want.pop(a["name"])
        assert not want
        where |= {re.sub(r"node \d+", "node N", a["where"]) for a in found}
        seen += 1
    assert seen == len(MORE[kind]) and sorted(where) == places
    cli.main(["cat", str(path), "/etc/long.txt", "--ea", "user.long"])
    assert capfdbinary.readouterr().out == b"0123456789" * 300
    cli.main(["stat", str(path), "/bin/tool"])
    assert b"cap_setuid,cap_net_raw=ep" in capfdbinary.readouterr().out


def test_what_a_damaged_f2fs_says_of_its_attributes(image, monkeypatch):
    from cdexp import f2fs

    volume = _volume(image("f2fs"))
    fs = volume.fs
    whole = {a["name"] for a in _entry(volume, "/etc/block.txt")[0]}
    ref = next(e.ref for e in fs.entries() if e.path == "/etc/block.txt")
    node = struct.unpack_from("<I", fs.inode(ref)["raw"], 76)[0]
    read = fs.node
    with monkeypatch.context() as m:                    # the node is another inode's: what the inode itself holds is given
        m.setattr(fs, "node", lambda nid, owner=None: read(nid, 99999) if nid == node else read(nid, owner))
        found, problems = xattrs.of_entry(volume, ref)
    assert {a["name"] for a in found} < whole and f"those in node {node} are not read: node {node} belongs to inode" in problems[0]
    assert "goes on past the end of their place" in problems[1]
    real = fs.inode

    def changed(raw):
        def inode(nid):
            out = real(nid)
            return dict(out, raw=raw(bytearray(out["raw"]), f2fs.I_ADDR + 4 * (f2fs.DEF_ADDRS_PER_INODE - out["xattr_words"])))
        monkeypatch.setattr(fs, "inode", inode)
        return xattrs.of_entry(volume, ref)

    def put(raw, at, value):
        raw[at:at + len(value)] = value
        return bytes(raw)
    assert changed(lambda raw, at: put(raw, at, b"\1")) == ([], ["what is in their place does not begin as F2FS's attributes do"])
    assert changed(lambda raw, at: put(raw, at + 24, bytes(4))) == ([], [])
    monkeypatch.setattr(fs, "inode", lambda nid: dict(real(nid), xattr_words=0, raw=put(bytearray(real(nid)["raw"]), 76, bytes(4))))
    assert xattrs.of_entry(volume, ref) == ([], [])
    monkeypatch.undo()
    # the node of another file, by a number changed in the inode
    other = struct.unpack_from("<I", fs.inode(next(e.ref for e in fs.entries() if e.path == "/etc/long.txt"))["raw"], 76)[0]
    monkeypatch.setattr(fs, "inode", lambda nid: dict(real(nid), raw=put(bytearray(real(nid)["raw"]), 76, struct.pack("<I", other))))
    found, problems = xattrs.of_entry(volume, ref)
    assert f"those in node {other} are not read" in problems[0] and "user.long" not in {a["name"] for a in found}
    # a value that would reach into the node's footer
    monkeypatch.setattr(fs, "inode", lambda nid: dict(real(nid), xattr_words=0))
    full = struct.pack("<I", xattrs.F2FS_XATTR_MAGIC) + bytes(20) + struct.pack("<BBH", 1, 1, 4072 - 24 - 5) + b"a" + bytes(4072 - 24 - 5)
    for block, names in ((full, ["user.a"]), (full[:26] + struct.pack("<H", 4072 - 24 - 4) + full[28:], [])):
        monkeypatch.setattr(fs, "node", lambda nid, owner=None, block=block: block + b"f" * 24 if nid == node else read(nid, owner))
        assert [a["name"] for a in xattrs.of_entry(volume, ref)[0]] == names
    monkeypatch.undo()
    # room for attributes that the inode does not say it uses (Linux keeps it in a folder with its names inside)
    raw = bytearray(fs.inode(ref)["raw"])
    assert fs.parse_inode(ref, bytes(raw))["xattr_words"] > 0
    raw[3] = raw[3] & ~f2fs.INLINE_XATTR | f2fs.INLINE_DENTRY
    assert fs.parse_inode(ref, bytes(raw))["xattr_words"] == 0

    def silent(nid, owner=None):
        if nid == node:
            raise TimeoutError("the source does not answer")
        return read(nid, owner)
    monkeypatch.setattr(fs, "node", silent)
    with pytest.raises(TimeoutError):
        xattrs.of_entry(volume, ref)


def test_what_a_damaged_erofs_says_of_its_attributes(image):
    path = image("erofs")
    volume = _volume(path)
    ref = next(e.ref for e in volume.fs.entries() if e.path == "/etc/same-a.txt")
    at = volume.offset + volume.fs.inode(ref)["xattrs_at"]
    was = path.read_bytes()[at:at + 16]
    assert was[4] == 1
    _patch(path, at + 4, b"\xff")
    found, problems = xattrs.of_entry(_volume(path), ref)
    assert found == [] and problems == ["the inode names 255 shared attributes, more than its place for them holds"]
    _patch(path, at + 4, b"\1" + bytes(7) + struct.pack("<I", 0xFFFFFFFF))
    found, problems = xattrs.of_entry(_volume(path), ref)
    assert found == [] and "past its end" in problems[0]
    _patch(path, at, was)
    shared = volume.offset + volume.fs.sb["xattr"] * volume.fs.block_size + 4 * struct.unpack_from("<I", was, 12)[0]
    _patch(path, shared + 1, b"\x85")
    (one,), problems = xattrs.of_entry(_volume(path), ref)
    assert one["name"] == "namespace 133.shared" and one["value"] == b"one value " * 30
    assert len(problems) == 1 and "table of long prefixes (its number 5), which has 0:" in problems[0]


def test_an_erofs_names_long_prefixes_are_looked_up_in_its_table(image, monkeypatch):
    """mkfs.erofs --xattr-prefix: a number stood for the first part of the name, so a search for `user.` missed them."""
    path = image("prefixes")
    want = json.loads((FIXTURES / "xattrs-prefixes.json").read_text(encoding="utf-8"))
    volume, where = _volume(path), set()
    assert volume.fs.long_prefixes() == ([(4, b"overlay."), (1, b"company.")], "")
    for entry in volume.fs.entries():
        found, problems = xattrs.of_entry(volume, entry.ref)
        assert problems == [] and {a["name"]: a["value"].hex() for a in found} == want[entry.path]
        where |= {a["where"] for a in found}
    assert where == {"after the inode", "in the area that files share"}
    fs = volume.fs
    table = next(p[3] for p in fs._pieces(fs.inode(fs.sb["packed_nid"])))
    at = path.read_bytes().index(table) + fs.sb["prefixes_at"]
    start = volume.offset + 1024

    def said(*patches):
        was = path.read_bytes()
        for place, raw in patches:
            _patch(path, place, raw)
        volume = _volume(path)
        found, problems = xattrs.of_entry(volume, next(e.ref for e in volume.fs.entries() if e.path == "/etc/a.txt"))
        path.write_bytes(was)
        assert len(found) == 4
        return {a["name"] for a in found}, problems, volume.fs.long_prefixes()
    names, problems, table = said((at + 12, b"\0\0"))              # the second entry: no length
    assert names == {"trusted.overlay.origin", "namespace 129.a", "namespace 129.shared", "namespace 129."}
    assert len(problems) == 3 and "(its number 1), which is not read whole: its entry 1 is damaged:" in problems[0]
    assert table == ([(4, b"overlay.")], "its entry 1 is damaged")
    assert said((at + 12, b"\x40\0"))[2][1] == "its entry 1 is damaged"          # past the end of the packed inode
    assert said((start + 91, b"\1"))[1][0].count("(its number 1), which has 1:") == 1
    assert said((start + 91, b"\xff"))[2] == ([(4, b"overlay."), (1, b"company.")], "its entry 2 is damaged")
    assert said((start + 92, b"\xff\xff\xff\xff"))[2][0] == []                  # it starts past the end
    names, _, table = said((at + 2, b"\x63"))                      # a namespace that is none
    assert "namespace 99.overlay.origin" in names and table[1] == ""
    incompat, = struct.unpack_from("<I", path.read_bytes(), start + 80)
    metabox = (start + 80, struct.pack("<I", incompat | 0x100))
    assert said(metabox)[2] == ([], "it is in the volume's metabox, which cdexp does not read")
    # a newer mkfs.erofs can put the table on the volume itself, and says so; or there is no packed inode
    compat, = struct.unpack_from("<I", path.read_bytes(), start + 8)
    plain, there = (start + 8, struct.pack("<I", compat | 0x10)), (start + 92, struct.pack("<I", (at - volume.offset) // 4))
    whole = ([(4, b"overlay."), (1, b"company.")], "")
    assert said(plain, there)[2] == said(plain, there, metabox)[2] == whole
    assert said((start + 80, struct.pack("<I", incompat & ~0x20)), there)[2] == whole
    # read once for all files; a source that does not answer is an error, and is asked again
    volume = _volume(path)
    refs = [e.ref for e in volume.fs.entries() if e.path.endswith(".txt")]
    real, reads = volume.fs._fragment, []

    def silent(*args):
        raise TimeoutError("the source does not answer")
    monkeypatch.setattr(volume.fs, "_fragment", silent)
    with pytest.raises(TimeoutError):
        xattrs.of_entry(volume, refs[0])
    monkeypatch.setattr(volume.fs, "_fragment", lambda *args: reads.append(args) or real(*args))
    assert [xattrs.of_entry(volume, ref)[1] for ref in refs] == [[], [], []] and len(reads) == 1


# -- persistence: programs with file capabilities ----------------------------------------------------------------------

def _executable(path, kind):
    """/bin/tool with mode 0755, in the image's own inode (ext2 and XFS version 4 have no checksum of it)."""
    volume = _volume(path)
    ref = volume.fs.get("/bin/tool").inum
    if kind == "ext2":
        from cdexp.extdeleted import Layout

        at, form = Layout(volume.fs).inode_offset(ref), "<H"
        assert struct.unpack(form, path.read_bytes()[at:at + 2])[0] == 0o100644
        _patch(path, at, struct.pack(form, 0o100755))
    else:
        from cdexp.xfsdeleted import Geometry

        geo = Geometry(volume.fs.sb)
        bits = geo.agblklog + geo.inopblog
        at = geo.inode_byte(ref >> bits, ref & (1 << bits) - 1)
        assert path.read_bytes()[at:at + 4] == b"IN" + struct.pack(">H", 0o100644)
        _patch(path, at + 2, struct.pack(">H", 0o100755))


@pytest.fixture
def looked(image, tmp_path, monkeypatch):
    """(rows, notes) of the persistence part, after `change(index's database)`."""
    from types import SimpleNamespace

    from cdexp import linuxpersist

    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")

    def look(path, change=lambda db: None):
        cli.main(["index", str(path)])
        session = cli.Session(SimpleNamespace(disk=str(path), volume="0"))
        try:
            change(session.index.db)
            reader = linuxpersist.Reader(session.volume, session.disk, session.index)
            linuxpersist._capabilities(reader)
            session.index.db.rollback()
            return [r for r in reader.rows if r], list(reader.notes)
        finally:
            session.close()
    return look


@pytest.mark.parametrize("kind", ["ext2", "xfs4"])
def test_a_program_with_capabilities_is_a_persistence_row(image, looked, kind):
    path = image(kind)
    rows, notes = looked(path)
    assert rows == [] and notes == ["file capabilities: looked for in 0 executable file(s), found in 0"]
    _executable(path, kind)
    (row,), notes = looked(path)
    said = ("cap_setuid,cap_net_raw=ep: part of root's rights for whoever runs it, with no setuid bit; cap_setuid can be "
            "made into all of root's rights")
    assert (row["kind"], row["program"], row["note"]) == ("file capabilities", "/bin/tool", said)
    assert notes == ["file capabilities: looked for in 1 executable file(s), found in 1"]


def test_an_unusual_place_every_name_and_what_was_not_read(image, looked, monkeypatch):
    from cdexp import linuxpersist

    path = image("ext2")
    _executable(path, "ext2")

    def moved(db):                      # its name in a folder of someone's, and a second name
        db.execute("UPDATE entries SET path = '/home/a/tool', parent_path = '/home/a' WHERE path = '/bin/tool'")
        columns = [r[1] for r in db.execute("PRAGMA table_info(entries)") if r[1] not in ("path", "parent_path", "id")]
        db.execute(f"INSERT INTO entries (path, parent_path, {', '.join(columns)}) SELECT '/bin/other', '/bin', "
                   f"{', '.join(columns)} FROM entries WHERE path = '/home/a/tool'")

    def more(db):                       # another executable, in a system folder
        moved(db)
        db.execute("UPDATE entries SET path = '/bin/a', parent_path = '/bin', attributes = 33261 WHERE path = '/etc/short.txt'")
    rows, _ = looked(path, moved)
    assert [(r["program"], "outside the folders" in r["note"]) for r in rows] == [("/bin/other", False), ("/home/a/tool", True)]
    monkeypatch.setattr(linuxpersist, "MAX_CAPABLE", 1)
    rows, notes = looked(path, moved)
    assert len(rows) == 1 and "more than 1 files with file capabilities: 1 not listed" in notes
    monkeypatch.setattr(linuxpersist, "MAX_CAPABLE_READ", 1)
    rows, notes = looked(path, more)
    assert rows and notes[0].startswith("more than 1 executable files: file capabilities were looked for in 1, those outside")


def test_a_program_whose_attributes_are_damaged_is_counted(image, looked):
    path = image("ext2")
    _executable(path, "ext2")
    at = _ext_block(path, "/bin/tool")
    _patch(path, at, bytes(4))
    rows, notes = looked(path)
    assert rows == [] and notes[0] == (
        "the extended attributes of 1 executable file(s) were not read whole, so a capability of theirs can be missing: "
        f"/bin/tool: block {at // 1024}, which its inode names for attributes, holds none")


def test_capabilities_that_give_nothing_by_themselves(image, looked, monkeypatch):
    path = image("ext2")
    _executable(path, "ext2")
    raw = path.read_bytes()
    value = bytes.fromhex(LINUX["ext2"]["/bin/tool"]["security.capability"])
    at = raw.index(value, _ext_block(path, "/bin/tool"))
    _patch(path, at, value[:4] + bytes(4) + value[4:8] + bytes(8))          # inheritable only
    (row,), _ = looked(path)
    assert row["note"] == "cap_setuid,cap_net_raw=ei: part of root's rights for whoever runs it, with no setuid bit"
    _patch(path, at, b"\xff" * 4)
    (row,), _ = looked(path)
    assert row["note"] == "a security.capability value that is not in a form Linux takes (stat shows it)"


def test_many_files_have_one_budget_and_only_the_one_attribute_is_read(image, looked, monkeypatch):
    """The commit security review's case: 32 MiB for each of 200,000 files."""
    path = image("ext4")
    volume = _volume(path)
    many = xattrs.Pass(volume, "security.capability")
    ref = volume.fs.get("/etc/long.txt").inum
    assert xattrs.of_entry(volume, ref, many) == ([], []) and many.left == xattrs.PASS_READ - 256   # its value: not read
    for kind in KINDS:
        volume = _volume(image(kind))
        many = xattrs.Pass(volume, "security.capability")
        found = {p: xattrs.of_entry(volume, volume.fs.get(p).inum, many)[0] for p in LINUX[kind]}
        assert [p for p, held in found.items() if held] == ["/bin/tool"]
    volume = _volume(image("xfs5"))
    many = xattrs.Pass(volume, "user.n007")
    (found,), problems = xattrs.of_entry(volume, volume.fs.get("/etc/long.txt").inum, many)
    assert found["value"] == b"007-" * 12 and problems == [] and 0 < xattrs.PASS_READ - many.left < 20 * 4096
    monkeypatch.setattr(xattrs, "FILE_READ", 3 * 4096)
    assert xattrs.of_entry(volume, volume.fs.get("/etc/long.txt").inum, many)[1] == [
        "its attributes are in more than 12 KiB: the rest not read"]

    path = image("ext2")
    monkeypatch.setattr(xattrs, "PASS_READ", 1500)                          # two files' blocks

    def all_executable(db):
        db.execute("UPDATE entries SET attributes = 33261 WHERE kind = 'file'")
    _, notes = looked(path, all_executable)
    files = sum(1 for p in LINUX["ext2"] if p.count("/") == 2)
    assert notes[0].startswith("file capabilities: 0 MiB read") and f"{files - 2} of {files} executable files" in notes[0]
    assert notes[-1].startswith("file capabilities: looked for in 2 executable file(s)")


def test_values_in_inodes_of_their_own_are_charged_with_their_inodes(image, monkeypatch):
    """The commit security review's case: thousands of entries that name such inodes, some with no block."""
    path = image("ext4")
    volume = _volume(path)
    many = xattrs.Pass(volume, "user.long")
    ref = volume.fs.get("/etc/long.txt").inum
    (found,), problems = xattrs.of_entry(volume, ref, many)
    assert len(found["value"]) == 9000 and problems == []
    assert xattrs.PASS_READ - many.left == 256 + 256 + 9000 + 9000           # two inodes, the value, its bytes read
    monkeypatch.setattr(xattrs, "FILE_READ", 256 + 255)
    assert xattrs.of_entry(volume, ref, many) == ([], ["its attributes are in more than 0 KiB: the rest not read"])
    monkeypatch.setattr(xattrs, "FILE_READ", 256 + 256 + 8999)
    assert xattrs.of_entry(volume, ref, many) == ([], ["its attributes are in more than 9 KiB: the rest not read"])


@pytest.mark.parametrize("kind", sorted(MORE))
def test_the_programs_with_capabilities_on_btrfs_f2fs_and_erofs(kind, image, looked):
    def executable(db):                 # (as made, they have no execute bit)
        db.execute("UPDATE entries SET attributes = attributes | 73 WHERE kind = 'file'")
    rows, notes = looked(image(kind), executable)
    programs = sorted(p for p, held in MORE[kind].items() if "security.capability" in held)
    files = sum(1 for p in MORE[kind] if "." in p or p.endswith("/tool"))
    assert sorted(r["program"] for r in rows) == programs and len(programs) == (2 if kind == "btrfs" else 1)
    assert all(r["note"].startswith("cap_setuid,cap_net_raw=ep: part of root's rights") for r in rows)
    assert notes == [f"file capabilities: looked for in {files} executable file(s), found in {len(programs)}"]


@pytest.mark.parametrize("kind", sorted(MORE))
def test_a_pass_over_btrfs_f2fs_and_erofs_reads_no_more_than_it_may(kind, image, monkeypatch):
    volume = _volume(image(kind))
    refs = {e.path: e.ref for e in volume.fs.entries()}
    names = xattrs.Pass(volume, lambda name: name.startswith("user."), values=False)
    values = xattrs.Pass(volume, "user.long")
    for path, held in MORE[kind].items():
        found, problems = xattrs.of_entry(volume, refs[path], names)
        assert {a["name"]: (a["value"], a["size"]) for a in found} == {
            n: (None, len(v) // 2) for n, v in held.items() if n.startswith("user.")} and problems == []
        found, _ = xattrs.of_entry(volume, refs[path], values)
        assert {a["name"]: a["value"].hex() for a in found} == {n: v for n, v in held.items() if n == "user.long"}
    assert names.left < xattrs.PASS_READ

    long = next(p for p in refs if p.endswith("/long.txt"))
    size = len(MORE[kind][long]["user.long"]) // 2
    volume = _volume(image(kind))                               # nothing of it kept yet
    volume.fs.entries()
    real, read = volume.fh.read, []
    monkeypatch.setattr(volume.fh, "read", lambda n=-1: read.append(n) or real(n))
    many = xattrs.Pass(volume, "user.long")
    assert xattrs.of_entry(volume, refs[long], many)[0]
    charged = xattrs.PASS_READ - many.left
    assert charged >= max(sum(read), size) and charged < size + 64 * 1024, (charged, read)
    monkeypatch.setattr(xattrs, "FILE_READ", size - 1 if kind != "f2fs" else 3 * 4096)
    found, problems = xattrs.of_entry(volume, refs[long], many)
    assert found == [] and problems[0].startswith("its attributes are in more than ") and "damaged" not in problems[0]


def test_the_attributes_of_a_root_folder_the_index_has_no_inode_for(image, capfdbinary, tmp_path, monkeypatch, server):  # noqa: F811
    """An EROFS image whose superblock names /etc as its root: nothing was said of the root's attributes."""
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    path = image("erofs")
    etc = next(e.ref for e in _volume(path).fs.entries() if e.path == "/etc")
    _patch(path, 1024 + 14, struct.pack("<H", etc))
    cli.main(["index", str(path)])
    cli.main(["stat", str(path), "/"])
    assert b"user.folder" in capfdbinary.readouterr().out
    cli.main(["cat", str(path), "/", "--ea", "user.folder"])
    value = bytes.fromhex(MORE["erofs"]["/etc"]["user.folder"])
    assert capfdbinary.readouterr().out == value
    cli.main(["find", str(path), "*", "--with", "acl"])
    out = capfdbinary.readouterr()
    assert b"  /  [attributes: system.posix_acl_default]" in out.out and b"not read whole" not in out.err
    server.json("POST", "/api/disks", {"name": "x", "url": str(path)}, expect=201)
    label = server.json("GET", "/api/disks/x")["volumes"][0]["label"]
    cli.main(["index", "x", "-v", label])
    assert "/" in {row["path"] for row in server.json("GET", vol_url("x", label, "find", **{"with": "acl"}))}
    assert {a["name"] for a in server.json("GET", vol_url("x", label, "entry", path="/"))["xattrs"]["attributes"]} == set(
        MORE["erofs"]["/etc"])
    response, raw = server.request("GET", vol_url("x", label, "download", path="/", variant="ea", stream="user.folder"))
    assert response.status == 200 and raw == value


def test_btrfs_tree_blocks_are_charged_when_they_are_read(image):
    volume = _volume(image("btrfs"))
    fs = volume.fs
    ref = next(e.ref for e in fs.entries() if e.path == "/home/etc/long.txt")
    kept, fresh = [], []
    list(fs.attribute_items(ref, kept.append))
    tree = fs._inodes[ref].subvolume.tree
    tree._read_node.cache_clear()
    list(fs.attribute_items(ref, fresh.append))
    assert kept == [] and fresh and set(fresh) == {fs.fs.sb.nodesize}

    def refuse(size):
        raise xattrs.TooMuch("enough")
    tree._read_node.cache_clear()
    with pytest.raises(xattrs.TooMuch, match="^enough$"):
        list(fs.attribute_items(ref, refuse))
    tree._read_node.cache_clear()
    assert xattrs.of_entry(volume, ref)[0]                      # nobody counts now


def test_what_a_filter_leaves_out_is_still_counted_as_too_many(image, monkeypatch):
    volume = _volume(image("f2fs"))
    ref = volume.fs.get("/etc/block.txt").ref if hasattr(volume.fs, "get") else next(
        e.ref for e in volume.fs.entries() if e.path == "/etc/block.txt")
    monkeypatch.setattr(xattrs, "MAX_LISTED", 2)
    assert xattrs.of_entry(volume, ref, xattrs.Pass(volume, "security.capability")) == ([], ["more than 2 attributes: the rest not listed"])


def test_persistence_says_where_capabilities_are_not_looked_for(tmp_path):
    from types import SimpleNamespace

    from cdexp import linuxpersist

    reader = linuxpersist.Reader(SimpleNamespace(fs_type="hfs"), None, None)
    linuxpersist._capabilities(reader)
    assert list(reader.notes) == ["programs with file capabilities not looked for: cdexp reads those of ext, XFS, Btrfs, F2FS and EROFS, not of hfs"]
