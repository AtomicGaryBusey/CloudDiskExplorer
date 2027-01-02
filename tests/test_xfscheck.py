"""`cdexp check-volume` on XFS (xfscheck.py). Volumes that Linux wrote have nothing wrong, also those it was cut off
from; then each kind of block is changed in a copy, and is found."""

import json
import struct
from pathlib import Path

import pytest

import fixturecopy
from cdexp import cli, xfscheck
from cdexp.xfsreplay import INODE_FIELDS, _good
from test_gui import env, server  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"
GROUP = ["group headers checked", "B+tree blocks checked", "inodes checked"]


def _unpack(tmp_path, name):
    path = tmp_path / name.rsplit(".", 1)[0]
    fixturecopy.unpack(FIXTURES / name, path)
    return path


def _check(path, capsys, *more):
    cli.main(["check-volume", str(path), "--json", *more])
    report = json.loads(capsys.readouterr().out)
    return report["findings"], report["coverage"]


def _patch(path, at, raw):
    with open(path, "r+b") as fh:
        fh.seek(at)
        fh.write(raw)


def _read(path, at, n):
    with open(path, "rb") as fh:
        fh.seek(at)
        return fh.read(n)


def _volume(path):
    """(where the volume starts, its block size)."""
    start = next(at for at in (0, 1 << 20) if _read(path, at, 4) == b"XFSB")
    return start, struct.unpack(">I", _read(path, start + 4, 4))[0]


def _blocks(path, *magics):
    """Where each block with one of the magics is, in the file."""
    raw, (start, size) = path.read_bytes(), _volume(path)
    return [i for i in range(start, len(raw), size) if raw[i:i + 4] in magics]


# -- what Linux wrote ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name, checked, dirty", [
    ("kernel-xfs-v5.img.xz", (4, 4, 64, {"link blocks": 2}), False),
    ("kernel-xfs-cut.img.xz", (4, 4, 64, {}), True),
    ("xfs-deleted.img.xz", (16, 20, 768, {"folder blocks": 11}), False),
    ("xfs-dirblocks.img.gz", (16, 20, 3328, {"folder blocks": 13}), False),             # of four blocks each
    ("xfs-btree-dirs.img.xz", (16, 20, 1600, {"extent list blocks": 19, "folder blocks": 1691}), False),
    ("xfs-log-extlog.img.xz", (16, 20, 128, {"extent list blocks": 4, "attribute blocks": 404}), True),
])
def test_nothing_is_wrong_on_what_linux_wrote(tmp_path, capsys, name, checked, dirty):
    findings, coverage = _check(_unpack(tmp_path, name), capsys)
    assert findings == []
    assert tuple(coverage[k] for k in GROUP) == checked[:3] and ("log" in coverage) == dirty
    assert {k: coverage[f"{k} checked"] for k in ("extent list blocks", "folder blocks", "attribute blocks",
                                                  "link blocks") if coverage[f"{k} checked"]} == checked[3]


def test_version_4_has_no_checksums(tmp_path):
    with pytest.raises(SystemExit, match="version 4, whose blocks have no checksums"):
        cli.main(["check-volume", str(_unpack(tmp_path, "kernel-xfs-v4.img.xz"))])


def test_the_replayed_view_is_not_checked(tmp_path):
    with pytest.raises(SystemExit, match="Check the volume as it lies, 0$"):
        cli.main(["check-volume", str(_unpack(tmp_path, "kernel-xfs-cut.img.xz")), "-v", "0@replayed"])


# -- blocks changed since --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("sector, what, lost", [
    (1, "free space header (AGF)", "its free space B+trees not checked"),
    (2, "inode header (AGI)", "its inode B+trees, and the inodes they name, not checked"),
    (3, "free list (AGFL)", None),
])
def test_a_groups_headers(tmp_path, capsys, sector, what, lost):
    path = _unpack(tmp_path, "kernel-xfs-log.img.xz")
    _patch(path, sector * 512 + 400, b"\x01")               # past every field: only the checksum tells
    findings, coverage = _check(path, capsys)
    assert findings[0]["check"] == "checksum" and findings[0]["severity"] == "inconsistent"
    assert f"allocation group 0's {what} at byte {sector * 512} of the volume: its checksum is wrong" in findings[0]["detail"]
    assert [lost in f["detail"] for f in findings[1:]] == ([True] if lost else [])
    assert (coverage["inodes checked"] == 0) == (sector == 2)


def test_a_superblock_copy(tmp_path, capsys):
    path = _unpack(tmp_path, "xfs-deleted.img.xz")
    size, = struct.unpack(">I", _read(path, 84, 4))
    _patch(path, 2 * size * 4096 + 108, b"other")           # the volume's name, in the third group's copy
    (found,), _ = _check(path, capsys)
    assert found["check"] == "checksum" and "allocation group 2's superblock" in found["detail"]


def test_an_inode_and_what_it_names(tmp_path, capsys):
    """A time set in the inode itself, by something that does not know of the checksum."""
    path = _unpack(tmp_path, "kernel-xfs-log.img.xz")
    raw = path.read_bytes()
    at = next(i for i in range(0, len(raw), 512) if raw[i:i + 2] == b"IN" and raw[i + 2] >> 4 == 4 and raw[i + 5] == 2)
    ino, = struct.unpack_from(">Q", raw, at + 152)
    _, before = _check(path, capsys)
    _patch(path, at + 40, bytes(8))
    (found,), coverage = _check(path, capsys)
    assert found["check"] == "checksum" and found["ref"] == ino and found["path"].startswith("/")
    assert f"inode {ino} at byte {at} of the volume: its checksum is wrong" in found["detail"]
    assert coverage["inodes checked"] == 64 and coverage["folder blocks checked"] == before["folder blocks checked"] - 1


def test_a_folders_block_and_one_put_in_anothers_place(tmp_path, capsys):
    path = _unpack(tmp_path, "xfs-deleted.img.xz")
    first, second = _blocks(path, b"XDB3", b"XDD3")[:2]
    whole = _read(path, first, 4096)
    _patch(path, first + 100, bytes([whole[100] ^ 1]))
    (found,), _ = _check(path, capsys)
    assert found["check"] == "checksum" and f"a block of its entries at byte {first}" in found["detail"]
    _patch(path, first, whole)
    _patch(path, second, whole)                             # a whole block of Linux's own, where it was not written
    (found,), _ = _check(path, capsys)
    assert found["check"] == "misplaced" and found["severity"] == "inconsistent"
    assert f"at byte {second} of the volume: its checksum is right and it says that it belongs at byte {first}" in found["detail"]


@pytest.mark.parametrize("name, magic, what", [
    ("xfs-log-extlog.img.xz", b"BMA3", "a block of its list of extents"),
    ("xfs-log-extlog.img.xz", b"XARM", "a block of its extended attributes"),
    ("kernel-xfs-v5.img.xz", b"XSLM", "a block of its target"),
    ("kernel-xfs-v5.img.xz", b"IAB3", "allocation group 0's B+tree of inodes"),
    ("kernel-xfs-v5.img.xz", b"AB3C", "allocation group 0's B+tree of free space by size"),
])
def test_each_kind_of_block(tmp_path, capsys, name, magic, what):
    path = _unpack(tmp_path, name)
    hits, (start, size) = 0, _volume(path)
    for block in _blocks(path, magic)[:8]:           # (one that was freed since is in no structure)
        kept = _read(path, block + size - 90, 1)
        _patch(path, block + size - 90, bytes([kept[0] ^ 1]))
        findings, _ = _check(path, capsys)
        _patch(path, block + size - 90, kept)
        if findings:
            hits += 1
            assert findings[0]["check"] == "checksum" and what in findings[0]["detail"]
            assert f"at byte {block - start} of the volume: its checksum is wrong" in findings[0]["detail"]
            assert (findings[-1]["check"] == "not checked") == (magic in (b"BMA3", b"IAB3", b"AB3C"))
            break
    assert hits


def test_a_place_not_written_yet_is_a_note_where_the_log_says_more(tmp_path, capsys):
    """Linux writes the B+tree that names inodes and the inodes in either order: on a volume cut off, inodes that are
    not there yet are the log's to say. On one that was unmounted they are gone."""
    for name, severity in (("kernel-xfs-cut.img.xz", "note"), ("kernel-xfs-v5.img.xz", "inconsistent")):
        path = _unpack(tmp_path, name)
        raw = path.read_bytes()
        at = [i for i in range(0, len(raw), 512) if raw[i:i + 2] == b"IN" and _good(raw[i:i + 512], INODE_FIELDS[2])][-1]
        _patch(path, at, bytes(512))
        (found,), _ = _check(path, capsys)
        assert (found["check"], found["severity"]) == ("magic", severity), name
        assert ("log holds changes that are not in place" in found["detail"]) == (severity == "note")


def test_blocks_that_name_each_other_end(tmp_path, capsys, monkeypatch):
    """A crafted tree with right checksums: each block is checked once."""
    _all_right(monkeypatch)
    path = _unpack(tmp_path, "kernel-xfs-v5.img.xz")
    (_, size), root = _volume(path), struct.unpack(">I", _read(path, 2 * 512 + 20, 4))[0]
    _patch(path, 2 * 512 + 24, struct.pack(">I", 2))                                    # two levels
    _patch(path, root * size + 4, struct.pack(">HH", 1, 3))                             # a node of three children:
    most = (size - 56) // 8
    _patch(path, root * size + 56 + 4 * most, struct.pack(">3I", root, root, 1 << 30))  # itself twice, and none
    findings, coverage = _check(path, capsys)
    said = [f["check"] for f in findings]
    assert said.count("twice") == 2 and said.count("pointer") == 1 and coverage["inodes checked"] == 0


def _all_right(monkeypatch):
    monkeypatch.setattr(xfscheck, "_good", lambda raw, at: True)        # as whoever crafts a volume can make them


def test_a_block_named_again_is_charged_to_the_bound(tmp_path, capsys, monkeypatch):
    """The commit security review's case: one folder's extent, a million blocks long and named by many inodes."""
    path = _unpack(tmp_path, "xfs-deleted.img.xz")
    _, before = _check(path, capsys)
    first, (start, size) = _blocks(path, b"XDB3", b"XDD3")[0], _volume(path)
    group, log2 = struct.unpack(">I", _read(path, start + 84, 4))[0], _read(path, start + 124, 1)[0]
    number, block = divmod((first - start) // size, group)
    raw, seen = path.read_bytes(), []
    for i in range(0, len(raw) - 512, 512):                             # every folder with extents: all to that block
        if raw[i:i + 2] == b"IN" and raw[i + 2] >> 4 == 4 and raw[i + 5] == 2:
            fork = b"".join(struct.pack(">QQ", n << 9, ((number << log2 | block) << 21) | 1) for n in range(20))
            _patch(path, i + 176, fork)
            _patch(path, i + 76, struct.pack(">I", 20))
            seen.append(i)
    _all_right(monkeypatch)
    monkeypatch.setattr(xfscheck, "MAX_BLOCKS", 45)                     # 16 headers, 20 of trees, 9 of folders
    findings, coverage = _check(path, capsys)
    assert seen and coverage["folder blocks checked"] <= 1 < before["folder blocks checked"]
    assert sum(f["check"] == "twice" for f in findings) >= 1
    assert "more than 45 blocks: the rest not checked" in [f["detail"] for f in findings]


def test_inodes_named_twice_are_read_once(tmp_path, capsys, monkeypatch):
    path = _unpack(tmp_path, "xfs-deleted.img.xz")
    leaf = next(b for b in _blocks(path, b"IAB3") if struct.unpack(">HH", _read(path, b + 4, 4))[1] > 1)
    _, before = _check(path, capsys)
    _patch(path, leaf + 56 + 16, _read(path, leaf + 56, 16))
    _all_right(monkeypatch)
    findings, coverage = _check(path, capsys)
    assert "twice" in [f["check"] for f in findings] and coverage["inodes checked"] == before["inodes checked"] - 64


@pytest.mark.parametrize("change, said", [
    ({"sb_dirblklog": 31}, "folder blocks of 8796093022208 bytes"),        # its parts were gathered in memory for ever
    ({"sb_agblocks": 1}, "allocation groups of 1 blocks"),
])
def test_a_superblock_that_xfs_does_not_have_is_refused(change, said):
    from types import SimpleNamespace

    sb = SimpleNamespace(**{"sb_blocksize": 4096, "sb_sectsize": 512, "sb_agblocks": 4096, "sb_agcount": 1,
                            "sb_agblklog": 12, "sb_inopblog": 3, "sb_inodesize": 512, "sb_dirblklog": 0,
                            "sb_versionnum": 0xB4A5, "sb_dblocks": 4096, "sb_uuid": bytes(range(16)),
                            "sb_features_ro_compat": 0, "sb_features_incompat": 0, **change})
    with pytest.raises(xfscheck.XfsCheckError, match=said):
        xfscheck._Check(SimpleNamespace(fh=None, sb=sb), 1 << 24, None, False, print)


def test_groups_the_volume_does_not_have(tmp_path, capsys):
    """sb_agcount of a crafted volume can be 2^32 - 1."""
    path = _unpack(tmp_path, "kernel-xfs-v5.img.xz")
    _patch(path, 88, struct.pack(">I", 0xFFFFFFFF))
    findings, coverage = _check(path, capsys)
    assert "gives 4294967295 allocation groups, where its" in findings[0]["detail"] and coverage["inodes checked"] == 64
    _patch(path, 88, struct.pack(">I", 1000))
    _patch(path, 8, struct.pack(">Q", 1000 * struct.unpack(">I", _read(path, 84, 4))[0]))
    findings, coverage = _check(path, capsys)
    assert "allocation groups 1 to 999 are past the end of the volume" in " ".join(f["detail"] for f in findings)
    assert coverage["group headers checked"] == 4


def test_the_bounds_are_said(tmp_path, capsys, monkeypatch):
    path = _unpack(tmp_path, "xfs-deleted.img.xz")
    monkeypatch.setattr(xfscheck, "MAX_INODES", 128)
    findings, _ = _check(path, capsys)
    assert [f["detail"] for f in findings] == ["more than 128 inodes: the rest not checked"]
    monkeypatch.setattr(xfscheck, "MAX_BLOCKS", 7)                      # with the group's four headers
    findings, coverage = _check(path, capsys)
    assert findings[0]["detail"] == "more than 7 blocks: the rest not checked" and coverage["B+tree blocks checked"] == 3


def test_an_inodes_extents_are_bounded(tmp_path, capsys, monkeypatch):
    path = _unpack(tmp_path, "xfs-btree-dirs.img.xz")
    monkeypatch.setattr(xfscheck, "MAX_EXTENTS", 5)
    findings, coverage = _check(path, capsys)
    assert any(f["check"] == "limit" and "more than 5 extents: the rest not followed" in f["detail"] for f in findings)
    assert coverage["folder blocks checked"] < 1691


def test_the_gui_says_what_the_command_says(env, server, tmp_path):  # noqa: F811
    from test_gui_parity import _cli, _saved

    path = _unpack(tmp_path, "kernel-xfs-log.img.xz")
    _patch(path, 512 + 400, b"\x01")
    assert "check-volume-xfs" in server.json("GET", "/api/info")["features"]
    server.json("POST", "/api/disks", {"name": "x", "url": str(path)}, expect=201)
    job = server.json("POST", "/api/disks/x/volumes/0/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    job = server.json("POST", "/api/disks/x/volumes/0/analysis/check-volume", {}, expect=202)["job"]
    job = server.wait_job(job["id"])
    assert job["status"] == "done", job["message"]
    saved = _saved(server, job, "json")
    assert b"its checksum is wrong" in saved and saved == _cli(["check-volume", str(path), "--json"])


# -- quota records ---------------------------------------------------------------------------------------------------

LINUX = json.loads((FIXTURES / "xfs-quota.json").read_text(encoding="utf-8"))


def _records(path):
    """{(kind, owner): where its record is, in the file}, by the records' own words."""
    raw, kinds = path.read_bytes(), {1: "user", 2: "project", 4: "group"}
    return {(kinds[raw[at + 3] & 0x7F], struct.unpack_from(">I", raw, at + 4)[0]): at
            for block in _blocks(path, b"DQ\x01\x01", b"DQ\x01\x02", b"DQ\x01\x04", b"DQ\x01\x81", b"DQ\x01\x82", b"DQ\x01\x84")
            for at in range(block, block + 30 * 136, 136)}


def _signed(raw):
    from cdexp.xfsreplay import _crc32c

    raw = bytearray(raw)
    raw[108:112] = bytes(4)
    raw[108:112] = struct.pack("<I", _crc32c(bytes(raw), 0xFFFFFFFF) ^ 0xFFFFFFFF)
    return bytes(raw)


def test_quota_records_as_linux_wrote_them(tmp_path, capsys):
    path = _unpack(tmp_path, "xfs-quota.img.xz")
    findings, coverage = _check(path, capsys)
    assert findings == [] and coverage["attribute blocks checked"] > 1
    records = _records(path)                                # as many as Linux has, those it reports among them
    assert coverage["quota records checked"] == len(records) == 7 * 30
    for kind, letter in (("user", "u"), ("group", "g"), ("project", "p")):
        for owner, (_used, soft, hard) in LINUX["report"][letter].items():
            raw = _read(path, records[kind, int(owner)], 136)
            assert [n * 4 for n in struct.unpack_from(">QQ", raw, 8)] == [hard, soft]


@pytest.mark.parametrize("kind, owner", [("user", 1000), ("user", 70000), ("group", 2000), ("project", 42)])
def test_a_quota_record_that_was_changed(tmp_path, capsys, kind, owner):
    path = _unpack(tmp_path, "xfs-quota.img.xz")
    records = _records(path)
    at, ino = records[kind, owner], LINUX["inodes"][kind[0]]
    whole = _read(path, at, 136)

    def found(raw):
        _patch(path, at, raw)
        (finding,), coverage = _check(path, capsys)
        assert coverage["quota records checked"] == 210 and finding["ref"] == ino
        assert finding["detail"].startswith(f"the quota record of {kind} {owner} at byte {at} of the volume: ")
        return finding["check"], finding["severity"], finding["detail"].split(": ", 1)[1]
    assert found(whole[:15] + bytes([whole[15] ^ 1]) + whole[16:]) == (  # its hard limit
        "checksum", "inconsistent", "its checksum is wrong, so it was damaged or changed after Linux wrote it")
    assert found(bytes(136))[:2] == ("magic", "inconsistent")
    assert found(whole[:2] + b"\2" + whole[3:])[0] == "magic"
    other = "its checksum is right and it is of another owner, kind of quota or volume"
    for wrong in (whole[:3] + bytes([whole[3] ^ 7]) + whole[4:], whole[:4] + struct.pack(">I", owner + 1) + whole[8:],
                  whole[:120] + bytes(16)):
        assert found(_signed(wrong)) == ("misplaced", "inconsistent", other)
    _patch(path, at, _signed(whole[:3] + bytes([whole[3] | 0x80]) + whole[4:]))     # its times in the wider form
    assert _check(path, capsys)[0] == []


def test_quota_records_of_one_block_are_one_finding_and_an_unreadable_block_is_said(tmp_path, capsys, monkeypatch):
    path = _unpack(tmp_path, "xfs-quota.img.xz")
    at = _records(path)["user", 0]
    for n in (3, 4, 9):
        _patch(path, at + n * 136 + 8, b"\1")
    _patch(path, at + 7 * 136, bytes(2))
    findings, _ = _check(path, capsys)
    assert sorted(f["check"] for f in findings) == ["checksum", "magic"]
    detail, = [f["detail"] for f in findings if f["check"] == "checksum"]
    assert detail.startswith(f"the quota record of user 3 at byte {at + 3 * 136} of the volume, and 2 more of its block: its checksum")
    with open(path, "r+b") as fh:
        fh.truncate(_records(path)["user", 70000])
    findings, coverage = _check(path, capsys)
    assert any("a block of user quota records at byte" in f["detail"] and f["check"] == "unread" for f in findings)


def test_quotas_whose_inode_is_not_there_or_is_kept_elsewhere_are_said(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(xfscheck, "MAX_BLOCKS", 12)
    path = _unpack(tmp_path, "xfs-quota.img.xz")
    findings, coverage = _check(path, capsys)
    assert coverage["quota records checked"] < 210 and [f["check"] for f in findings if f["check"] == "limit"] == ["limit"]
    monkeypatch.undo()
    ino = LINUX["inodes"]["g"]
    at, = [i for i in range(0, 1 << 20, 512) if _read(path, i, 2) == b"IN" and _read(path, i + 152, 8) == struct.pack(">Q", ino)]
    _all_right(monkeypatch)
    mark = _read(path, at + 176, 1)[0]                      # its first extent, marked as not written yet: checked all the same
    _patch(path, at + 176, bytes([mark | 0x80]))
    findings, coverage = _check(path, capsys)
    assert findings == [] and coverage["quota records checked"] == 210
    _patch(path, at + 2, bytes(2))                          # it is not in use, by its mode
    (found,), coverage = _check(path, capsys)
    assert (found["check"], found["severity"]) == ("not checked", "note") and coverage["quota records checked"] == 150
    assert f"names inode {ino} for the group quotas: no such inode in use was reached" in found["detail"]
    monkeypatch.setattr(xfscheck, "METADIR", 0x1)           # a feature this volume has, in place of the newer one
    findings, coverage = _check(path, capsys)
    assert findings == [] and coverage["quota records checked"].startswith("none: ")
