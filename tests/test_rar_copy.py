"""An encrypted RAR member that only an outside tool unpacks: what is decrypted for the tool (rar._plain_copy), and that nothing is
unpacked into a full disk (archive.room)."""

import collections
import io
import os
import random
import shutil
import sys
import tempfile
import types

import pytest

from cdexp import files
from cdexp.archive import ArchiveError, Member, external, open_archive, rar, room
from test_archives import HERE, _read

NAMES = ["rar4_encrypted.rar", "rar5_encrypted.rar", "rar5_solid_encrypted.rar", "rar5_encrypted_filenames.rar"]


@pytest.fixture
def for_a_tool(monkeypatch, tmp_path):
    """cdexp's own decoder reads none of it; temporary files are in `tmp_path`/t."""
    def unpack(self, member, password):
        raise rar._Unsupported("not here")
    (tmp_path / "t").mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "t"))
    monkeypatch.setattr(rar.RarFS, "_unpack", unpack)
    return tmp_path / "t"


def _members(name, passwords=("password", "password2")):
    fs = open_archive(io.BytesIO((HERE / "libarchive" / name).read_bytes()), password=list(passwords))
    return fs, {m.path[1]: m for m in fs.entries()}


@pytest.mark.skipif(sys.platform == "win32" or not external.bsdtar(), reason="needs bsdtar")    # platform: Windows' own tar.exe varies
@pytest.mark.parametrize("name", NAMES)
def test_a_member_is_read_through_a_tool(for_a_tool, name):
    fs, members = _members(name)
    for letter, member in sorted(members.items(), reverse=True):
        assert _read(fs, member) == f"This is from {letter}.txt".encode()
    assert not os.listdir(for_a_tool)


@pytest.mark.parametrize("name, letters", [("rar4_encrypted.rar", "b"), ("rar5_encrypted.rar", "b"), ("rar5_solid_encrypted.rar", "ab")])
def test_only_what_the_member_needs_is_decrypted(for_a_tool, monkeypatch, name, letters):
    fs, members = _members(name, ["password"])
    given = []

    def extract(plain, member):
        copy = open_archive(plain.fh)
        given.append([m.path[1] for m in copy.entries()])
        assert not any("encrypted" in m.info for m in copy.entries())
        raise ArchiveError("no")
    monkeypatch.setattr(external, "extract", extract)
    monkeypatch.setattr(external, "tools", lambda kind: ["a tool"])
    with pytest.raises(ArchiveError):
        fs.open(members["b"])
    assert given in ([], [list(letters)])               # (none: the password is another's, by RAR 5's check)
    fs, members = _members(name, ["password2", "password"])
    with pytest.raises(ArchiveError):
        fs.open(members["b"])
    assert list(letters) in given and all(each == list(letters) for each in given)
    assert not os.listdir(for_a_tool)


def test_nothing_is_decrypted_for_a_tool_that_is_not_there(for_a_tool, monkeypatch):
    fs, members = _members("rar5_encrypted.rar")
    monkeypatch.setattr(rar.RarFS, "_plain_copy", lambda *a: pytest.fail("decrypted"))
    monkeypatch.setenv("PATH", "/nonexistent")
    monkeypatch.setattr(external, "_WINDOWS_TAR", [None])
    with pytest.raises(ArchiveError, match="install"):
        fs.open(members["b"])


def test_a_large_member_is_never_whole_in_memory(for_a_tool, monkeypatch):
    """24 MiB of cipher text at a decryption chunk of 1 MiB."""
    fs, members = _members("rar4_encrypted.rar", ["password"])
    member, size = members["b"], 24 << 20
    asked = []

    class Source:
        def seek(self, at, whence=0):
            return size if whence == 2 else at

        def read(self, n):
            asked.append(n)
            return bytes(n)
    fs.fh, member.info["_segments"] = Source(), [(0, size)]
    with fs._plain_copy(member, "password") as plain:
        assert plain.fh.seek(0, 2) > size and plain.kind == "rar"
        assert len(os.listdir(for_a_tool)) == 1
    assert sum(asked) == size and max(asked) <= rar.DECRYPT_CHUNK and plain.fh.closed and not os.listdir(for_a_tool)


def _block(size: int, last: bool = False) -> bytes:
    flags = (2 << 3) | (0x40 if last else 0)
    check = 0x5A ^ flags ^ (size & 0xFF) ^ (size >> 8 & 0xFF) ^ (size >> 16)
    return bytes([flags, check]) + size.to_bytes(3, "little") + bytes(size)


@pytest.mark.parametrize("data", [
    b"", b"\0", _block(5, True), _block(5) + _block(70) + _block(0, True) + bytes(11), _block(5) + _block(9), _block(3) + b"\1\2\3\4\5\6",
    _block(300, True)[:200], _block(1) + b"\x40\x1a\0", _block(1) + b"\x40\x1a\0" + bytes(9)])
def test_the_length_of_compressed_data_that_comes_in_pieces(data):
    for seed in range(20):
        cut, left, blocks = random.Random(seed), data, rar._Blocks()
        while left:
            n = cut.randint(1, 9)
            blocks.feed(left[:n])
            left = left[n:]
        assert blocks.end() == rar._rar5_compressed_length(data)


def test_a_number_can_be_written_with_a_width():
    for value in (0, 1, 127, 128, 1 << 40):
        wide = rar._vint_bytes(value, 8)
        assert len(wide) == 8 and rar._vint(wide, 0) == (value, 8) and rar._vint(rar._vint_bytes(value), 0)[0] == value


def test_nothing_is_unpacked_into_a_full_disk(for_a_tool, monkeypatch):
    usage = collections.namedtuple("usage", "total used free")
    monkeypatch.setattr(shutil, "disk_usage", lambda path: usage(0, 0, files.FREE_RESERVE + 100))
    room(100)
    with pytest.raises(ArchiveError, match="kept free"):
        room(101)
    fs, members = _members("rar5_encrypted.rar", ["password"])
    member = members["b"]
    member.size = 101
    monkeypatch.setattr(external, "tools", lambda kind: ["a tool"])
    for unpack in (lambda: rar._spool(lambda n: b"", 101), lambda: external._run("tool", ["none"], fs, member)):
        with pytest.raises(ArchiveError, match="kept free"):
            unpack()
    monkeypatch.undo()
    monkeypatch.setattr(shutil, "disk_usage", lambda path: usage(0, 0, files.FREE_RESERVE + 100))
    with pytest.raises(ArchiveError, match="kept free"):
        fs._unpack(member, "password")


@pytest.mark.parametrize("tool, kind, volumes", [("_extract_7zip", "rar", None), ("_extract_7zip", "rar", [(0, 60), (60, 40)]),
                                                 ("_extract_unrar", "rar", None), ("_extract", "7z", None)])
def test_no_copy_of_an_archive_is_written_for_a_tool_into_a_full_disk(for_a_tool, monkeypatch, tool, kind, volumes):
    """The copy comes before the member: it was written with no look at the disk."""
    usage = collections.namedtuple("usage", "total used free")
    monkeypatch.setattr(shutil, "disk_usage", lambda path: usage(0, 0, files.FREE_RESERVE + 109))
    for name in ("bsdtar", "seven_zip", "unrar"):
        monkeypatch.setattr(external, name, lambda: "a tool")
    for name in ("_feed", "_feed_range", "_run"):
        monkeypatch.setattr(external, name, lambda *a, **k: pytest.fail("written"))
    fs = types.SimpleNamespace(kind=kind, volumes=volumes, fh=io.BytesIO(bytes(100)))
    with pytest.raises(ArchiveError, match="takes 110 bytes"):
        getattr(external, tool)(fs, Member(stored="a", kind="file", size=10, ref=1), "a")


def test_no_decrypted_copy_is_written_into_a_full_disk(for_a_tool, monkeypatch):
    fs, members = _members("rar5_solid_encrypted.rar")
    asked = []
    monkeypatch.setattr(rar, "room", asked.append)
    with fs._plain_copy(members["b"], "password"):
        pass
    monkeypatch.undo()
    usage = collections.namedtuple("usage", "total used free")
    monkeypatch.setattr(shutil, "disk_usage", lambda path: usage(0, 0, files.FREE_RESERVE + asked[0] - 1))
    with pytest.raises(ArchiveError, match=f"takes {asked[0]} bytes"), fs._plain_copy(members["b"], "password"):
        pytest.fail("written")
    assert not os.listdir(for_a_tool)


@pytest.mark.parametrize("name", NAMES)
def test_the_room_asked_for_is_enough_for_the_copy_a_tools_copy_and_the_member(for_a_tool, monkeypatch, name):
    """It was twice the packed data, without the headers: 64 bytes for a copy of 101 (the Daybreak review)."""
    fs, members = _members(name)
    for member in members.values():
        member.size = 10_000                    # (more than what is asked for besides)
        for password in ("password", "password2"):
            asked = []
            monkeypatch.setattr(rar, "room", asked.append)
            with fs._plain_copy(member, password) as plain:
                assert asked[0] >= 2 * plain.fh.seek(0, 2) + member.size


def test_a_copy_never_gets_longer_than_the_room_asked_for(for_a_tool, monkeypatch):
    fs, members = _members("rar5_encrypted.rar", ["password"])
    monkeypatch.setattr(rar, "HEADER_MORE", -40)
    with pytest.raises(ArchiveError, match="would be longer"), fs._plain_copy(members["b"], "password"):
        pytest.fail("written")
    assert not os.listdir(for_a_tool)


def test_where_the_free_space_cannot_be_told_nothing_is_unpacked(monkeypatch):
    def unknown(path):
        raise OSError(78, "Function not implemented")
    monkeypatch.setattr(shutil, "disk_usage", unknown)
    with pytest.raises(ArchiveError, match="cannot be told"):
        room(1)
