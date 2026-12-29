"""ext4's fast commits in LABEL@replayed (cdexp/extfast.py).

ext4-fast-*.img are volumes copied while Linux 6.8 had them mounted, with what it listed after its own replay
(docs/testing.md). The other tests put tags of their own into such a log."""

import json
import lzma
import struct
from pathlib import Path

import pytest

from cdexp import extfast as F, index, replayed as R

from test_gui import env  # noqa: F401 (fixture)
from test_replayed import _run, _view, tools  # noqa: F401

FIXTURES = Path(__file__).parent / "fixtures"
FOLDER, A, B = 12, 13, 14                       # d, a, b of every one of these volumes


def _raw(name):
    return bytearray(lzma.decompress((FIXTURES / f"ext4-fast-{name}.img.xz").read_bytes()))


def _scan(data):
    """(the log, the tags of its whole fast commits, the sequence number they have)"""
    got = {}
    real = F.scan

    def scan(log, sequence, size):
        got.update(log=log, sequence=sequence, tags=real(log, sequence, size)[0])
        return got["tags"], sum(t == F.TAIL for t, _, _ in got["tags"])
    F.scan = scan
    try:
        view = _view(data)
    finally:
        F.scan = real
    return got["log"], got["tags"], got["sequence"], view


def _write(data, commits, sequence=None, damage=None):
    """The image with these fast commits, [[(tag, its bytes)]], as Linux lays them: each ends its block with a tail."""
    log, _, tid, _ = _scan(data)
    tid = tid if sequence is None else sequence
    data = bytearray(data)
    size, number = log.blocks.bs, log.last + 1
    for n, tags in enumerate(commits):
        block, crc = b"", 0
        for tag, body in ([(F.HEAD, struct.pack("<II", 0, tid))] if not n else []) + tags:
            piece = struct.pack("<HH", tag, len(body)) + body
            if len(block) + len(piece) > size - 24:
                pad = struct.pack("<HH", F.PAD, size - len(block) - 4).ljust(size - len(block), b"\0")
                crc = R._crc32c(pad, crc)
                data[log.blocks.place(number):log.blocks.place(number) + size] = block + pad
                block, number = b"", number + 1
            block, crc = block + piece, R._crc32c(piece, crc)
        tail = struct.pack("<HHI", F.TAIL, size - len(block) - 4, tid)
        crc = R._crc32c(tail, crc) ^ (damage == n)
        data[log.blocks.place(number):log.blocks.place(number) + size] = (block + tail + struct.pack("<I", crc)).ljust(size, b"\0")
        number += 1
    data[log.blocks.place(number):log.blocks.place(number) + size] = bytes(size)
    return data


def _inode(view, number, change=None):
    layout = F.Layout(view.fs)
    view.fh.seek(layout.inode_offset(number))
    raw = bytearray(view.fh.read(layout.inode_size))
    for at, form, value in change or ():
        struct.pack_into(form, raw, at, value)
    return F.INODE, struct.pack("<I", number) + bytes(raw)


def _add(number, logical, start, count, unwritten=False):
    return F.ADD, struct.pack("<IIHHI", number, logical, count + 32768 * unwritten, 0, start)


def _name(tag, number, name, parent=FOLDER):
    return tag, struct.pack("<II", parent, number) + name


def _listed(view, folder="/"):
    return {e.filename: e.inum for e in view.fs.get(folder).iterdir()}


def _refused(data):
    with pytest.raises(R.NoReplay) as said:
        _view(data)
    return str(said.value)


def _leaf(*entries, tail=True):
    """A folder's block: (inode, length, name)."""
    data = b"".join(struct.pack("<IHBB", number, length, len(name), number > 0) + name.ljust(length - 8, b"\0")
                    for number, length, name in entries)
    return data + struct.pack("<IHBBI", 0, 12, 0, 0xDE, 0) if tail else data


def _folder_of(*blocks, more=()):
    """(an image where these blocks, at 9000 and on, are those of the folder /d, the tags for that)."""
    data = _raw("folder-x")
    data[9000 * 1024:(9000 + len(blocks)) * 1024] = b"".join(blocks)
    size = _inode(_view(data), FOLDER, [(4, "<I", 1024 * len(blocks))])
    return data, [size, (F.DEL, struct.pack("<III", FOLDER, 0, 100)), _add(FOLDER, 0, 9000, len(blocks)), *more]


FULL = (A, 256, b"p" * 248), (A, 256, b"q" * 248), (A, 256, b"r" * 248)


# -- as Linux ----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["folder-x", "folder-nocsum", "rename-nocsum", "shrink-x"])
def test_the_view_has_what_linux_lists_after_its_replay(tools, env, tmp_path, name):  # noqa: F811
    seen = json.loads(lzma.decompress((FIXTURES / f"ext4-fast-{name}.json.xz").read_bytes()))
    path = tmp_path / "v.img"
    path.write_bytes(bytes(_raw(name)))
    session, _ = tools.compare.open_session(path)
    report = tools.compare.Report()
    result = {"fs": "ext4", "cut": seen["cut"], "replayed": seen["after"]}
    tools.compare.compare_replayed(session, report, result, path)
    session.close()
    assert report.differences == [] and report.live["replayed views with fast commits"] == 1
    assert {e["path"] for e in seen["after"]} != {e["path"] for e in seen["before"]} or name == "shrink-x"


def test_the_note_says_what_the_fast_commits_changed(env, tmp_path, capsys):  # noqa: F811
    path = tmp_path / "v.img"
    path.write_bytes(bytes(_raw("folder-x")))
    line, = [x for x in _run(capsys, "info", path).out.splitlines() if "[0@replayed]" in x]
    assert "the volume as Linux would show it after its replay of the journal" in line
    assert "then 2 fast commits, by which 4 blocks differ. Linux would set times of change of 2 of its files" in line
    replay = _view(_raw("folder-x")).replay
    assert replay.unfinished["fast_commits_replayed"] == 2 and not replay.left_out
    said = _run(capsys, "ls", path, "/new", "-v", "0@replayed")
    assert {"f", "g"} <= set(said.out.split()) and "without" not in said.err
    assert index.REPLAY_READER == "2"


def test_what_a_file_rests_on_is_the_tag_that_told_it(env):  # noqa: F811
    data = _raw("folder-x")
    _, tags, _, view = _scan(data)
    layout = F.Layout(view.fs)
    number = _listed(view, "/new")["g"]
    places = view.fh.copies(layout.inode_offset(number), layout.inode_size)
    assert [at for _, at in places] == [max(at for tag, body, at in tags if tag in (F.INODE, F.CREAT))]
    assert view.fh.copies(0, 0) == []


# -- the scan: what counts, and what Linux refuses ------------------------------------------------------------------------

def test_a_damaged_commit_ends_the_replay_and_a_damaged_first_one_refuses_it():
    base = _raw("folder-x")
    view = _view(base)
    commits = [[_name(F.LINK, A, b"one")], [_name(F.LINK, A, b"two")]]
    assert {"one", "two"} <= set(_listed(_view(_write(base, commits)), "/d"))
    names = _listed(_view(_write(base, commits, damage=1)), "/d")
    assert "one" in names and "two" not in names and view
    assert "the first fast commit in the journal has a wrong checksum, so Linux would not mount" in \
        _refused(_write(base, commits, damage=0))


def test_fast_commits_of_another_transaction_are_not_replayed():
    base = _raw("folder-x")
    assert "all that Linux would replay is in place" in _refused(_write(base, [[_name(F.LINK, A, b"one")]], sequence=77))


@pytest.mark.parametrize("tag, body", [(F.ADD, 12), (F.DEL, 16), (F.CREAT, 8), (F.LINK, 264), (F.INODE, 131), (F.INODE, 261),
                                       (10, 4), (0, 4)])
def test_a_tag_of_a_length_that_none_has_is_damage(tag, body):
    base = _raw("folder-x")
    good = [_name(F.LINK, A, b"one")]
    assert "has a tag that is none" in _refused(_write(base, [[(tag, b"\1" * body)]]))
    assert "one" in _listed(_view(_write(base, [good, [(tag, b"\1" * body)]])), "/d")


def test_features_that_are_not_known_refuse_it():
    base = _raw("folder-x")
    head = F.HEAD, struct.pack("<II", 4, _scan(base)[2])
    assert "features that are not known (0x4)" in _refused(_write(base, [[_name(F.LINK, A, b"one")], [head]]))


def test_an_inode_that_holds_no_file_refuses_it():
    base = _raw("folder-x")
    for change in ((0x1A, "<H", 0), (0, "<H", 0)):
        assert f"has inode {A} as one that no file has" in _refused(_write(base, [[_inode(_view(base), A, [change])]]))
    fs = _view(base).fs
    fs.sb.s_usr_quota_inum = A                                               # a file that Linux gives to no one
    assert F.Fast(fs, _view(base).fh.base, [])._get(A) is None and F.Fast(fs, _view(base).fh.base, [])._get(B)


@pytest.mark.parametrize("number, said", [(2, "a reserved one"), (3, "a reserved one"), (1 << 30, "does not have")])
def test_an_inode_that_no_file_can_have_refuses_it(number, said):
    base = _raw("folder-x")
    _, body = _inode(_view(base), A)
    assert said in _refused(_write(base, [[(F.INODE, struct.pack("<I", number) + body[4:])]]))


def test_a_new_file_without_an_inode_refuses_it():
    base = _raw("folder-x")
    for number in (0, 2, 3, 1500, 1 << 30):
        assert f"names a new file, inode {number}, that is not there" in _refused(_write(base, [[_name(F.CREAT, number, b"n")]]))


# -- names -------------------------------------------------------------------------------------------------------------

def test_names_of_what_is_not_there_change_nothing():
    base = _raw("folder-x")
    commits = [[_name(F.LINK, 1500, b"gone"), _name(F.UNLINK, 1500, b"0"), _name(F.UNLINK, A, b"no such name"),
                _name(F.LINK, A, b"lost", parent=1500), _name(F.LINK, A, b"0"), _name(F.LINK, A, b"one")]]
    before, after = _view(_write(base, [[_name(F.LINK, A, b"one")]])), _view(_write(base, commits))
    assert _listed(before, "/d") == _listed(after, "/d")
    assert after.fs.get("/a").inode.i_links_count == 2          # one name more, and not one for each


def test_a_name_that_another_file_has_by_now_stays_and_the_file_loses_a_link():
    view = _view(_write(_raw("folder-x"), [[_name(F.LINK, A, b"one"), _name(F.UNLINK, A, b"0")]]))
    assert "0" in _listed(view, "/d") and view.fs.get("/a").inode.i_links_count == 1


def test_a_file_without_links_gives_its_blocks_back():
    base = _raw("folder-x")
    old = _view(base)
    start = old.fs.get("/a").dataruns()[0][0]
    unlink = _name(F.UNLINK, A, b"a", parent=2)
    view = _view(_write(base, [[_add(A, 20, 9000, 1), unlink]]))
    assert "a" not in _listed(view)
    inode = view.fs.get_inode(A)
    assert inode.size == 0 and inode.dataruns() == []
    again = _view(_write(base, [[unlink, _inode(old, A), _name(F.CREAT, A, b"again")]]))    # the number used again
    assert again.fs.get("/d/again").dataruns() == [(None, 9)] and start
    assert again.fs.get("/d/again").inode.i_links_count == 1


def test_the_first_and_a_later_name_of_a_block_are_taken_away():
    base = _raw("folder-nocsum")
    commit = [_name(F.LINK, A, b"z" * 200), _name(F.LINK, A, b"y" * 200), _name(F.LINK, A, b"x" * 200),
              _name(F.LINK, A, b"w" * 200), _name(F.LINK, A, b"v" * 200)]
    full = _view(_write(base, [commit]))
    new = {c * 200 for c in "zyxwv"}
    assert new <= set(_listed(full, "/d")) and full.fs.get("/d").size > _view(base).fs.get("/d").size
    first = next(e.filename for e in full.fs.get("/d").iterdir() if e.filename in new
                 and _block_of(full, e.filename)[1] == 0)
    less = _view(_write(base, [commit, [_name(F.UNLINK, A, first.encode())]]))
    assert set(_listed(full, "/d")) - set(_listed(less, "/d")) == {first}
    assert first in _listed(_view(_write(base, [commit, [_name(F.UNLINK, A, first.encode()), _name(F.LINK, A, first.encode())]])), "/d")


def test_a_new_folder_whose_parent_is_not_there_changes_nothing():
    base = _raw("folder-x")
    view = _view(_write(base, [[_name(F.CREAT, FOLDER, b"n", parent=1500), _name(F.LINK, A, b"one")]]))
    assert set(_listed(view, "/d")) == set(_listed(_view(base), "/d")) | {"one"}


def test_a_name_goes_where_there_is_room_for_it():
    data, tags = _folder_of(_leaf(*FULL, (B, 244, b"s" * 224)), more=[_name(F.LINK, B, b"four")])
    view = _view(_write(data, [tags]))
    assert view.fs.get("/d").size == 1024 and _block_of(view, "four") == (0, 768 + 232)
    assert view.fs.get("/d").open().read()[1012:] == _leaf()                       # the checksum's place is not room


def test_a_full_folder_gets_a_block():
    """Its last 12 bytes are no room. Where it has a block past its size already, Linux gives it none."""
    one = _name(F.LINK, B, b"one")
    data, tags = _folder_of(_leaf(*FULL, (B, 244, b"s" * 236)), more=[one])
    data[9100 * 1024:9102 * 1024] = b"a" * 2048                       # (not read as names)
    assert "has a block past its end already" in _refused(_write(data, [tags[:-1] + [_add(FOLDER, 1, 9100, 2), one]]))
    view = _view(_write(data, [tags[:-1] + [_add(FOLDER, 2, 9100, 2), one]]))
    folder = view.fs.get("/d")
    blocks = folder.open().read()
    assert folder.size == 2048 and blocks[:1024] == _leaf(*FULL, (B, 244, b"s" * 236))
    assert blocks[1024:] == _leaf((B, 1012, b"one"))


def test_the_index_of_a_folder_is_no_room_for_a_name():
    root = struct.pack("<IHBB", FOLDER, 12, 1, 2) + b".\0\0\0" + struct.pack("<IHBB", 2, 1012, 2, 2) + b"..\0\0"
    root = (root + struct.pack("<IBBBBHHI", 0, 1, 8, 0, 0, 123, 1, 1)).ljust(1024, b"\0")
    node = struct.pack("<IHBBHHI", 0, 1024, 0, 0, 126, 1, 2).ljust(1024, b"\0")
    data, tags = _folder_of(root, node, _leaf((A, 1012, b"p")), more=[_name(F.LINK, B, b"one")])
    view = _view(_write(data, [tags]))
    blocks = view.fs.get("/d").open().read()
    assert blocks[:1024] == root and blocks[1024:2048] == node
    assert blocks[2048:] == _leaf((A, 12, b"p"), (B, 1000, b"one"))


def _block_of(view, name):
    data = view.fs.get("/d").open().read()
    return divmod(data.index(name.encode()) - 8, view.fs.block_size)


def test_a_folder_that_is_none_and_a_damaged_one_give_no_view():
    base = _raw("folder-x")
    assert f"names inode {A} as a folder, and it is none" in _refused(_write(base, [[_name(F.LINK, B, b"n", parent=A)]]))
    of_a_file = _view(base).fs.get("/a").dataruns()[0][0]
    data = _write(base, [[_add(FOLDER, 0, of_a_file, 1), _name(F.LINK, B, b"n")]])
    assert "a folder that a fast commit changes is damaged" in _refused(data)


def test_a_new_folder_has_its_own_and_its_parents_number():
    view = _view(_raw("folder-x"))
    names = {e.filename: e.inum for e in view.fs.get("/new").iterdir()}
    assert names["."] == _listed(view)["new"] and names[".."] == 2


def test_a_folder_that_was_longer_is_read_to_its_end():
    """An INODE tag gives a folder the size it had, which can be more than this replay needed."""
    base = _raw("folder-x")
    view = _view(base)
    size = view.fs.get("/d").size
    longer = _view(_write(base, [[_name(F.LINK, A, b"one"), _inode(view, FOLDER, [(4, "<I", size + 3072)])]]))
    folder = longer.fs.get("/d")
    assert folder.size == size + 3072 and "one" in _listed(longer, "/d")
    assert all(start for start, _ in folder.dataruns())
    assert folder.open().read()[size:] == _leaf((0, 1012, b"")) * 3
    huge = _write(base, [[_inode(view, FOLDER, [(4, "<I", 1 << 30)])]])
    assert f"folder inode {FOLDER} has {1 << 30} bytes, and blocks for {size} of them" in _refused(huge)


def test_names_in_the_inode_itself_give_no_view():
    base = _raw("folder-x")
    flags = _inode(_view(base), FOLDER, [(0x20, "<I", F.INLINE_DATA_FL)])
    assert "whose names are in the inode itself" in _refused(_write(base, [[flags, _name(F.LINK, A, b"n")]]))


def test_blocks_for_a_file_without_extents_give_no_view():
    assert "which has no extents: that is not followed here" in _refused(_raw("unwritten-noext"))


# -- blocks ------------------------------------------------------------------------------------------------------------

def test_ranges_replace_split_and_take_away():
    base = _raw("folder-x")
    start = _view(base).fs.get("/a").dataruns()[0][0]                      # 9000 bytes: 9 blocks
    view = _view(_write(base, [[_add(A, 2, 9000, 3), (F.DEL, struct.pack("<III", A, 6, 1)), _add(A, 7, 9500, 1, True)]]))
    assert view.fs.get("/a").dataruns() == [(start, 2), (9000, 3), (start + 5, 1), (None, 1), (None, 1), (start + 8, 1)]


def test_many_ranges_make_a_tree_of_extents():
    base = _raw("folder-x")
    commit = [_add(A, 2 * i, 5000 + 3 * i, 1) for i in range(200)]
    inode = _inode(_view(base), A, [(4, "<I", 400 * 1024)])
    view = _view(_write(base, [commit + [inode]]))
    runs = [r for r in view.fs.get("/a").dataruns() if r[0]]
    assert (5000 + 3 * 199, 1) in runs and len(runs) >= 200
    root = _inode(view, A)[1][4 + 0x28:]
    assert struct.unpack_from("<HHH", root, 2) == (3, 4, 1)                  # three blocks of 84
    assert [struct.unpack_from("<I", root, 12 + 12 * i)[0] for i in range(3)][:2] == [0, 160]        # 0 to 8 without a gap
    held = set(view.fh.held)
    assert not held & {5000 + 3 * i for i in range(200)}                     # no new block where a tag puts data


def test_no_new_block_lies_where_a_tag_puts_data():
    """The first free block of the volume is given to a file: the folder's new block is another."""
    base = _raw("folder-nocsum")
    names = [_name(F.LINK, A, c * 200) for c in (b"z", b"y", b"x", b"w", b"v")]
    first = _view(_write(base, [names])).fs.get("/d").dataruns()[-1][0]
    view = _view(_write(base, [names + [_add(B, 0, first, 4)]]))
    assert view.fs.get("/b").dataruns()[0][0] == first
    assert view.fs.get("/d").dataruns()[-1][0] >= first + 4


def test_a_range_past_the_volume_or_the_file_gives_no_view():
    for logical, start, count in ((0, 1 << 30, 1), (0xFFFFFFFE, 9000, 5)):
        assert "past the volume's or a file's end" in _refused(_write(_raw("folder-x"), [[_add(A, logical, start, count)]]))


def test_a_list_of_blocks_that_cannot_be_followed_gives_no_view(monkeypatch):
    data, real = _write(_raw("folder-x"), [[_add(A, 0, 9000, 1)]]), F.extents
    monkeypatch.setattr(F, "extents", lambda inode, read, notes: notes.append("a node of it is damaged") or real(inode, read, []))
    assert f"the list of blocks of inode {A}, which a fast commit changes, cannot be followed: a node" in _refused(data)


def test_a_file_that_goes_into_its_inode_has_no_blocks_of_before():
    base = _raw("folder-x")
    tag, body = _inode(_view(base), A, [(0x20, "<I", F.INLINE_DATA_FL), (4, "<I", 5), (0x28, "5s", b"short")])
    view = _view(_write(base, [[_add(A, 20, 9000, 1), (tag, body)]]))
    assert view.fs.get("/a").open().read() == b"short"


def test_joined_and_cut():
    assert F.joined([(3, 103, 2, False), (0, 100, 3, False), (5, 105, 1, True)]) == [(0, 100, 5, False), (5, 105, 1, True)]
    assert F.joined([(0, 0, 32000, False), (32000, 32000, 769, False)]) == [(0, 0, 32000, False), (32000, 32000, 769, False)]
    assert F.joined([(0, 0, 32000, True), (32000, 32000, 768, True)])[0][2] == 32000
    assert F.cut([(0, 100, 10, False)], 3, 4) == [(0, 100, 3, False), (7, 107, 3, False)]
    assert F.cut([(0, 100, 3, False), (3, 200, 3, True)], 3, 3) == [(0, 100, 3, False)]


# -- limits ------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name, value, said", [
    ("MAX_TAGS", 3, "more than 3 tags"), ("MAX_REGIONS", 1, "more than 1 ranges of blocks"),
    ("MAX_HELD", 1024, "change more than"), ("MAX_WORK", 1024, "gone through")])
def test_limits_refuse_the_view(monkeypatch, name, value, said):
    commit = [_name(F.LINK, A, b"one"), _name(F.LINK, B, b"two"), _add(A, 0, 9000, 1), _add(B, 0, 9002, 1)]
    data = _write(_raw("folder-x"), [commit])
    monkeypatch.setattr(F, name, value)
    assert said in _refused(data)


def test_tags_are_counted_where_they_are_read(monkeypatch):
    """Those of a commit without an end, and the padding, too."""
    monkeypatch.setattr(F, "MAX_TAGS", 40)
    base, one = _raw("folder-x"), _name(F.LINK, A, b"one")
    pads = [(F.PAD, b"")] * 40
    assert "more than 40 tags" in _refused(_write(base, [[one], pads], damage=1))
    assert "one" in _listed(_view(_write(base, [[one], pads[:30]], damage=1)), "/d")


def test_what_is_gone_through_is_counted(monkeypatch):
    """Many tags of one file cost as many steps, not as many times its list of blocks. A search for a name goes through the
    list of the folder's blocks, whose nodes count."""
    base = _raw("folder-x")
    adds = [_add(A, 2 * i, 5000 + 3 * i, 1) for i in range(400)]
    data = _write(base, [adds])
    monkeypatch.setattr(F, "MAX_WORK", 64 * 800)
    assert len([r for r in _view(data).fs.get("/a").dataruns() if r[0]]) >= 400
    parts = [_add(FOLDER, 100 + 2 * i, 5000 + 3 * i, 1) for i in range(400)]
    names = [_name(F.LINK, A, b"%d" % i) for i in range(20)]              # there already: each search reads one block or two
    assert "gone through" in _refused(_write(base, [parts + names]))
    monkeypatch.setattr(F, "MAX_WORK", 64 * 800 + 20 * 2 * 402 * 64 + (1 << 16))
    assert _view(_write(base, [parts + names]))
    monkeypatch.setattr(F, "MAX_REGIONS", 405)
    assert "are in more than 405 ranges of blocks" in _refused(_write(base, [parts, [_add(A, 2 * i, 9000, 1) for i in range(5)]]))


def test_the_nodes_of_a_list_of_blocks_count(monkeypatch):
    base = _raw("folder-x")
    view = _view(_write(base, [[_add(A, 2 * i, 5000 + 3 * i, 1) for i in range(200)]]))
    fast = F.Fast(view.fs, view.fh, [])
    before = fast.budget
    found = fast._extents(A, fast._raw(A))
    assert before - fast.budget == 3 * 1024 + F.EACH * (1 + len(found))


def test_blocks_named_twice_give_no_view(monkeypatch):
    data = _write(_raw("folder-x"), [[_add(A, 0, 9000, 1)]])
    for runs in ([(0, 100, 5, False), (4, 200, 2, False)], [(0, 100, 0, False), (4, 200, 2, False)]):
        monkeypatch.setattr(F, "extents", lambda inode, read, notes, runs=runs: list(runs))
        assert f"the list of blocks of inode {A}, which a fast commit changes, names a block of it twice, or" in _refused(data)


def test_the_ranges_that_an_edit_goes_through_count():
    view = _view(_raw("folder-x"))
    fast = F.Fast(view.fs, view.fh, [])
    fast.runs[A] = [(2 * i, 5000 + 2 * i, 1, False) for i in range(100)]
    fast.many, before = 100, fast.budget
    fast._replace(A, b"", 10, 100, None)
    assert before - fast.budget == F.EACH * 51 and fast.many == len(fast.runs[A]) == 50


def test_the_first_free_block_is_found_past_a_full_part():
    view = _view(_raw("folder-x"))
    fast = F.Fast(view.fs, view.fh.base, [])
    layout, size = fast.layout, len(fast.layout.read_block(1))
    first = layout.first_data_block
    for full, rest, block, start in ((b"\xff" * 700, b"\x07", 5603, 0), (b"", b"\x7f", 7, 0), (b"\xff" * 1024, b"", 8192, 0),
                                     (b"\xff" * 700, b"\xf0", 5600, 3)):
        layout._bitmaps[("block_bitmap", 0)] = (full + rest).ljust(size, b"\xff" if not rest else b"\0")
        layout._bitmaps[("block_bitmap", 1)] = bytes(size)
        fast._free, fast.budget = first + start, 64 * 5000
        want = next(b for b in range(first + block, layout.block_count) if not layout.classify(b)[0] and not layout.block_in_use(b))
        assert fast._new_block() == want and layout.block_count > want


def test_reading_across_blocks_in_memory_and_in_place():
    view = _view(_raw("folder-x"))
    fh, number = view.fh, min(view.fh.held)
    size = fh.block_size
    fh.seek((number - 2) * size)
    whole = fh.read(5 * size)
    for at, n in ((0, 5 * size), (2 * size - 3, 7), (2 * size + 5, 9), (3 * size - 1, 2), (2 * size, 0)):
        fh.seek((number - 2) * size + at)
        assert fh.read(n) == whole[at:at + n]
    assert whole[2 * size:3 * size] == bytes(fh.held[number][0]) != fh.base.block(number)
    fh.seek(fh.size - 10)
    assert len(fh.read()) == 10
    fh.change(9000, 5, b"new", 77)                                          # after it was read
    fh.seek(9000 * size + 5)
    assert fh.read(3) == b"new" and fh.copies(9000 * size, 1) == [(9000, 77)]
