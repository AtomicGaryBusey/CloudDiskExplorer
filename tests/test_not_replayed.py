"""What a journal holds that is not in place on the volume (cdexp/notreplayed.py), and where an index's problems show.

kernel-xfs-cut, -xfs-cut-v4, -ext4-cut (data=journal) and -ext4-cut-fast are volumes Linux 6.8 was cut off from while
they were mounted (tests/linuxvm/recipes.py: cut_off). Their .json has what Linux lists before (`view`) and after its
replay (`replayed`), and the sectors the replay wrote (`replay_wrote`): each block counted must be among them."""

import csv
import io
import json
import lzma
import random
import struct
import types
from pathlib import Path

import pytest

import test_ext_journal as J
from cdexp import cli, disk, index, jbd2, notreplayed as N, volmeta, xfsdeleted as X, xfslog as L

from test_gui import env, server  # noqa: F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures"
CUT = ["xfs-cut", "xfs-cut-v4", "ext4-cut", "ext4-cut-fast"]


def _raw(name):
    return bytearray(lzma.decompress((FIXTURES / f"kernel-{name}.img.xz").read_bytes()))


def _seen(name):
    return json.loads(lzma.decompress((FIXTURES / f"kernel-{name}.json.xz").read_bytes()))


def _volume(data, fs_type):
    from dissect.extfs import ExtFS
    from dissect.xfs import XFS

    fh = io.BytesIO(bytes(data))
    return types.SimpleNamespace(fs_type=fs_type, fh=fh, fs=XFS(fh) if fs_type == "xfs" else ExtFS(fh))


def _open(name, data=None):
    return _volume(_raw(name) if data is None else data, name.split("-")[0].replace("ext4", "ext"))


def _problems(volume):
    note, problem = N.describe(volume, N.read(volume))
    return [note] if problem else []


def _paths(entries):
    return {bytes.fromhex(e["path"]).decode() for e in entries}


# -- against Linux --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", CUT)
def test_what_is_counted_is_what_linux_writes_when_it_replays(name):
    seen = _seen(name)
    assert _paths(seen["view"]) != _paths(seen["replayed"])         # the case is one: files differ
    found = N.read(_open(name))
    assert found.state == "pending" and found.transactions and found.differs and not found.damaged
    wrote = {s for first, count in seen["replay_wrote"] for s in range(first, first + count)}
    assert len(found.places) == found.blocks + found.inodes
    # v4's AGI can be the same before and after: Linux lists there a file with no name left, and takes it off again when
    # it has finished the deletion (a v5 one bears the LSN of its last write, so it differs)
    same = {(1024, 512)} if name == "xfs-cut-v4" else set()
    for at, length in set(found.places) - same:
        assert any(s in wrote for s in range(at // 512, (at + length - 1) // 512 + 1)), (at, length)
    assert bool(found.fast_commits) == (name == "ext4-cut-fast")
    if name.startswith("xfs"):                                      # every inode of a file made, deleted, written over
        assert found.inodes >= 4 and found.blocks >= 4              # and the AGF, the AGI and their B+trees


@pytest.mark.parametrize("name", ["ext4-deleted", "ext4-metadata", "xfs-v4", "xfs-v5", "xfs-log", "xfs-grown"])
def test_a_volume_unmounted_cleanly_has_no_note(name):
    volume = _open(name)
    assert N.read(volume).state == "clean" and _problems(volume) == []
    meta = volmeta.read(volume)
    assert meta["fields"]["journal_clean"] is True and "journal_blocks_not_in_place" not in meta["fields"]
    assert not any("replay" in note for note in meta["notes"])


def test_a_volume_without_a_journal_says_nothing():
    volume = _open("ext4-last-inode")
    assert N.read(volume) is None and "journal_clean" not in volmeta.read(volume)["fields"]


# -- dirty, and all in place ----------------------------------------------------------------------------------------

def _written_in_place(name):
    """The volume as if Linux had written every logged block, and not yet moved the log's tail."""
    data, volume = _raw(name), _open(name)
    if name.startswith("ext4"):
        journal = jbd2.Journal.open(volume.fs, [])
        for tags, _revoked in N._replayed(journal, N.Pending()):
            for tag in tags:
                data[tag.fs_block * journal.block_size:(tag.fs_block + 1) * journal.block_size] = journal.logged(tag)
    else:
        geo = X.Geometry(volume.fs.sb)
        for at, length in N.read(volume).places:                    # v5: each bears the LSN it was written with
            raw = data[at:at + length]
            place = 112 if length == geo.inode_size else (N.LSN_AT.get(bytes(raw[:4])) or (24, 32))[0]
            struct.pack_into(">Q", data, at + place, 1 << 48)
            if length != geo.inode_size:
                uuid_at = (N.LSN_AT.get(bytes(raw[:4])) or (24, 32))[1]
                data[at + uuid_at:at + uuid_at + 16] = bytes(volume.fs.sb.sb_uuid)
    return data


def test_a_dirty_log_whose_blocks_are_all_in_place_is_no_problem():
    volume = _open("ext4-cut", _written_in_place("ext4-cut"))
    found = N.read(volume)
    assert found.state == "pending" and found.transactions and not found.blocks
    note, problem = N.describe(volume, found)
    assert "is in place already" in note and not problem and _problems(volume) == []


def test_an_xfs_inode_written_since_is_in_place():
    before = N.read(_open("xfs-cut"))
    after = N.read(_open("xfs-cut", _written_in_place("xfs-cut")))
    assert before.inodes and not after.inodes and after.transactions == before.transactions


# -- the ext journal's rules ----------------------------------------------------------------------------------------

def _dirty(blocks, start=1, sequence=7):
    """The ext fixture with these journal blocks, needing recovery from `start`."""
    data, facts = J._deleted_image(journal=False)
    fs = J._fs(data)
    J._put_journal(data, fs, blocks(facts["bs"], facts), sequence=sequence, start=start)
    data[1024 + 96] |= 0x4
    return _volume(data, "ext"), facts


def test_only_whole_transactions_from_the_start_count():
    def blocks(bs, facts):
        return {1: J._descriptor(7, [facts["dir"]], bs), 2: b"\1" * bs, 3: J._commit(7, bs),
                4: J._descriptor(8, [facts["table_block"]], bs), 5: b"\2" * bs}          # 8 has no commit block
    volume, _ = _dirty(blocks)
    found = N.read(volume)
    assert (found.transactions, found.blocks) == (1, 1)
    volume, _ = _dirty(blocks, sequence=6)                          # another sequence number than the start's: stale
    assert N.read(volume).transactions == 0


def test_a_block_logged_twice_counts_once_by_its_last_copy():
    def blocks(bs, facts):
        fs = J._fs(J._deleted_image(journal=False)[0])
        fs.fh.seek(facts["dir"] * bs)
        now = fs.fh.read(bs)
        return {1: J._descriptor(7, [facts["dir"]], bs), 2: b"\1" * bs, 3: J._commit(7, bs),
                4: J._descriptor(8, [facts["dir"]], bs), 5: now, 6: J._commit(8, bs)}
    volume, _ = _dirty(blocks)
    found = N.read(volume)
    assert (found.transactions, found.blocks) == (2, 0)


@pytest.mark.parametrize("sequence,left", [(7, 0), (8, 0), (6, 1)])
def test_a_block_revoked_by_its_transaction_or_a_later_one_is_not_replayed(sequence, left):
    def blocks(bs, facts):
        first = {1: J._revoke(6, [facts["dir"]], bs), 2: J._commit(6, bs)} if sequence == 6 else \
            {1: J._descriptor(6, [facts["table_block"]], bs), 2: b"\3" * bs, 3: J._commit(6, bs)}
        n = max(first) + 1
        out = first | {n: J._descriptor(7, [facts["dir"]], bs), n + 1: b"\1" * bs}
        n += 2
        if sequence == 7:
            out[n] = J._revoke(7, [facts["dir"]], bs)
            n += 1
        out[n] = J._commit(7, bs)
        if sequence == 8:
            out |= {n + 1: J._revoke(8, [facts["dir"]], bs), n + 2: J._commit(8, bs)}
        return out
    volume, facts = _dirty(blocks, sequence=6)
    found = N.read(volume)
    assert found.transactions == (3 if sequence == 8 else 2)
    assert (facts["dir"] * facts["bs"], facts["bs"]) in found.places if left else \
        (facts["dir"] * facts["bs"], facts["bs"]) not in found.places


def test_data_journal_says_that_contents_can_be_older():
    seen, volume = _seen("ext4-cut"), _open("ext4-cut")
    found = N.read(volume)
    note, problem = N.describe(volume, found)
    assert found.contents and problem and "can be files' contents (data=journal)" in note
    # what the note is there for: a file of the same size in both, other contents
    sizes = [{bytes.fromhex(e["path"]).decode(): e for e in seen[v]}["d/written.txt"] for v in ("view", "replayed")]
    assert sizes[0]["size"] == sizes[1]["size"] and sizes[0]["sha256"] != sizes[1]["sha256"]


def test_metadata_alone_does_not_say_so():
    def blocks(bs, facts):
        fs = J._fs(J._deleted_image()[0])
        fs.fh.seek(facts["dir"] * bs)
        folder = bytearray(fs.fh.read(bs))
        folder[8] ^= 1
        return {1: J._descriptor(7, [facts["dir"], facts["table_block"]], bs), 2: bytes(folder), 3: b"\2" * bs,
                4: J._commit(7, bs)}
    volume, _ = _dirty(blocks)
    note, problem = N.describe(volume, found := N.read(volume))
    assert found.blocks == 2 and not found.contents and problem and "data=journal" not in note


def test_a_fast_commit_counts_only_with_its_checksum_and_transaction():
    data, volume = _raw("ext4-cut-fast"), _open("ext4-cut-fast")
    found = N.read(volume)
    assert found.fast_commits and found.fast_inodes
    journal = jbd2.Journal.open(volume.fs, [])
    where = [b for start, count in volume.fs.get_inode(8).dataruns() for b in range(start, start + count)]
    at = where[journal.last + 1] * journal.block_size
    assert struct.unpack_from("<H", data, at)[0] == N.FC_TAG_HEAD
    for change in (at + 4 + 4, at + 4 + 8 + 10):                    # the transaction it is of; a byte its CRC covers
        broken = bytearray(data)
        broken[change] ^= 0xFF
        assert N.read(_open("ext4-cut-fast", broken)).fast_commits == 0


def test_a_fast_commit_of_an_earlier_transaction_does_not_count():
    """Its checksum good, only the number in its tail another."""
    from dissect.util import crc32c

    data, volume = _raw("ext4-cut-fast"), _open("ext4-cut-fast")
    journal = jbd2.Journal.open(volume.fs, [])
    where = [b for start, count in volume.fs.get_inode(8).dataruns() for b in range(start, start + count)]
    start = at = where[journal.last + 1] * journal.block_size
    while struct.unpack_from("<H", data, at)[0] != N.FC_TAG_TAIL:
        at += 4 + struct.unpack_from("<H", data, at + 2)[0]
    for change, count in ((0, N.read(volume).fast_commits), (1, 0)):
        struct.pack_into("<I", data, at + 4, struct.unpack_from("<I", data, at + 4)[0] + change)
        struct.pack_into("<I", data, at + 8, N._raw_crc(crc32c, bytes(data[start:at + 8]), 0))
        assert N.read(_open("ext4-cut-fast", data)).fast_commits == count


def test_a_transaction_not_committed_in_the_xfs_log_is_not_counted():
    found = N.Pending("pending")
    state = N._XfsState(None, None, found)
    for ordinal, committed in ((1, False), (2, True)):
        state.open[ordinal] = [("buffer", (512 * ordinal, 512), {})]
        state.held += 1
        state.end(types.SimpleNamespace(ordinal=ordinal, committed=committed, header=object(), lsn=5))
    assert found.transactions == 1 and list(state.buffers) == [(1024, 512)] and state.held == 0


# -- the XFS log's head ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["xfs-cut", "xfs-cut-v4", "xfs-log", "xfs-v4"])
def test_the_newest_record_is_found_without_reading_the_whole_log(name):
    fs = _open(name).fs
    geo, sb = X.Geometry(fs.sb), fs.sb
    at, size, taken = geo.fsb_to_byte(sb.sb_logstart), sb.sb_logblocks * sb.sb_blocksize, []

    def read(offset, length):
        taken.append(length)
        fs.fh.seek(at + offset)
        return fs.fh.read(length)
    log = L.Log(read, size, bytes(sb.sb_uuid), [])
    newest = max(log.records(), key=lambda r: r.lsn)
    taken.clear()
    found, goes_on = N._newest(log)
    assert found.lsn == newest.lsn and not goes_on
    assert sum(taken) <= 2 * N.HEAD_BACK * 512 + 64 * 512 + 2 * newest.nblocks * 512 + 1024


def test_a_newest_record_written_in_part_is_passed_by():
    volume, data = _open("xfs-cut"), _raw("xfs-cut")
    sb, geo = volume.fs.sb, X.Geometry(volume.fs.sb)
    at = geo.fsb_to_byte(sb.sb_logstart)
    log = L.Log(lambda o, n: bytes(data[at + o:at + o + n]), sb.sb_logblocks * sb.sb_blocksize, bytes(sb.sb_uuid), [])
    recs = sorted(log.records(), key=lambda r: r.lsn)
    data[at + recs[-1].block * 512 + 700] ^= 0xFF                   # its checksum no longer holds
    found, goes_on = N._newest(log)
    assert found.lsn == recs[-2].lsn and goes_on


def test_an_external_log_is_not_known():
    with lzma.open(FIXTURES / "xfs-log-extlog.img.xz") as f:
        f.seek(2048 * 512)
        volume = _volume(f.read(320 << 20), "xfs")
    found = N.read(volume)
    note, problem = N.describe(volume, found)
    assert found.state == "unknown" and problem and "on another device" in note
    assert volmeta.read(volume)["fields"].get("journal_clean") is None


# -- damaged journals -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", CUT)
def test_a_damaged_journal_never_raises_and_never_reads_as_clean(name):
    volume, data = _open(name), _raw(name)
    if name.startswith("xfs"):
        sb = volume.fs.sb
        places = [(X.Geometry(sb).fsb_to_byte(sb.sb_logstart), sb.sb_logblocks * sb.sb_blocksize)]
        places = [(places[0][0], 256 << 10)]
    else:
        places = [(b * volume.fs.block_size, n * volume.fs.block_size) for b, n in volume.fs.get_inode(8).dataruns()]
    rng = random.Random(name)
    for _ in range(40):
        broken = bytearray(data)
        for _ in range(rng.choice([1, 8, 200])):
            at, length = rng.choice(places)
            broken[at + rng.randrange(length)] = rng.choice([0, 0xFF, rng.randrange(256)])
        volume = _open(name, broken)
        found = N.read(volume)
        assert found.state in ("pending", "unknown")
        N.describe(volume, found)
    at, length = places[0]
    broken = bytearray(data)
    broken[at:at + length] = bytes(length)
    if not name.startswith("xfs"):
        assert N.read(_open(name, broken)).state == "unknown" and _problems(_open(name, broken))


def test_a_transaction_that_names_blocks_past_the_end_is_said():
    volume, _ = _dirty(lambda bs, facts: {1: J._descriptor(7, [0xFFFFFFF0], bs), 2: b"\1" * bs, 3: J._commit(7, bs)})
    found = N.read(volume)
    assert not found.blocks and "past the volume's end" in found.damaged[0] and _problems(volume)


def test_what_is_kept_is_bounded(monkeypatch):
    monkeypatch.setattr(N, "MAX_BLOCKS", 3)
    for name in ("xfs-cut", "ext4-cut"):
        volume = _open(name)
        found = N.read(volume)
        assert found.at_least and found.blocks + found.inodes <= 3
        assert "at least" in N.describe(volume, found)[0]


# -- where it shows -------------------------------------------------------------------------------------------------

@pytest.fixture
def cut_disk(env, tmp_path):
    path = tmp_path / "cut.img"
    path.write_bytes(bytes(_raw("xfs-cut")))
    return path


def test_volinfo_gives_the_figures(cut_disk, capsys):
    cli.main(["volinfo", "--json", str(cut_disk)])
    meta = json.loads(capsys.readouterr().out)
    found = N.read(_open("xfs-cut"))
    assert meta["fields"]["journal_clean"] is False
    assert meta["fields"]["journal_transactions_to_replay"] == found.transactions
    assert meta["fields"]["journal_blocks_not_in_place"] == found.blocks
    assert meta["fields"]["journal_inodes_not_in_place"] == found.inodes
    note, = [n for n in meta["notes"] if "log was not replayed" in n]
    assert f"{found.blocks} blocks and {found.inodes} inodes of them not in place" in note


def test_the_index_info_ls_find_and_an_export_say_it(cut_disk, tmp_path, capsys):
    cli.main(["index", str(cut_disk)])
    problem, = json.loads(json.loads(capsys.readouterr().out)["problems"])
    assert problem.startswith("the log was not replayed")
    cli.main(["info", str(cut_disk)])
    assert f"      note: {problem}" in capsys.readouterr().out.splitlines()
    for command in (["ls", str(cut_disk), "/d"], ["find", str(cut_disk), "*.txt"]):
        cli.main(command)
        said = capsys.readouterr()
        line, = [text for text in said.err.splitlines() if "problem" in text]
        assert "1 problem noted when it was indexed" in line and "`cdexp info " in line and "not replayed" not in said.err
        assert "deleted.txt" in said.out                            # still listed: it is evidence
    out = tmp_path / "out"
    cli.main(["cp", "-r", str(cut_disk), "/d", "-o", str(out)])
    assert "1 problem noted when it was indexed" in capsys.readouterr().err
    with open(out / "cdexp-manifest.csv", newline="", encoding="utf-8") as f:
        notes = [row["notes"] for row in csv.DictReader(f)]
    assert len(notes) > 1 and problem in notes[0]
    assert all("1 problem noted when the volume was indexed, given in the first row" in n for n in notes[1:])


def test_a_volume_without_problems_says_nothing(env, tmp_path, capsys):
    path = tmp_path / "clean.img"
    path.write_bytes(bytes(_raw("xfs-v5")))
    cli.main(["ls", str(path), "/"])
    cli.main(["info", str(path)])
    cli.main(["cp", "-r", str(path), "/times", "-o", str(tmp_path / "out")])
    said = capsys.readouterr()
    assert "noted when" not in said.err and "note: " not in said.out
    assert "noted when" not in (tmp_path / "out" / "cdexp-manifest.csv").read_text(encoding="utf-8")


def test_info_makes_no_folder_for_a_disk_never_indexed(cut_disk, env, capsys):
    before = sorted(cli.CACHE.rglob("*"))
    cli.main(["info", str(cut_disk)])
    assert sorted(cli.CACHE.rglob("*")) == before and "note: " not in capsys.readouterr().out


def test_many_problems_are_counted_and_the_first_given():
    lines = cli.problem_lines([f"p\x1b{n}" for n in range(cli.MAX_PROBLEMS_SHOWN + 5)])
    assert len(lines) == cli.MAX_PROBLEMS_SHOWN + 1 and "\x1b" not in "".join(lines) and "5 more" in lines[-1]


def test_an_index_from_before_is_built_again(cut_disk, capsys):
    cli.main(["index", str(cut_disk)])
    path = cli._index_path(str(cut_disk), disk.open_source(str(cut_disk)), "0")
    capsys.readouterr()
    built = index.open_index(path)
    assert built.complete
    built.db.execute("UPDATE meta SET value = '3' WHERE key = 'unix_reader'")
    built.db.commit()
    assert not built.complete
    built.db.close()


def test_the_volume_list_and_an_export_of_the_gui_say_it(cut_disk, tmp_path, server):
    from test_gui import vol_url

    server.json("POST", "/api/disks", {"name": "x", "url": str(cut_disk)}, expect=201)
    before, _ = server.json("GET", "/api/disks/x")["volumes"]
    assert before["indexed"] is False and "problems" not in before and "journal_not_replayed" not in before
    job = server.json("POST", vol_url("x", "0", "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    volume, _ = server.json("GET", "/api/disks/x")["volumes"]
    assert volume["indexed"] is True and volume["problem_count"] == 1 and volume["journal_not_replayed"] is True
    assert volume["problems"][0].startswith("the log was not replayed")
    out = tmp_path / "exported"
    job = server.json("POST", vol_url("x", "0", "export"), {"paths": ["/d"], "output": str(out)}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    with open(out / "cdexp-manifest.csv", newline="", encoding="utf-8") as f:
        notes = [row["notes"] for row in csv.DictReader(f)]
    assert volume["problems"][0] in notes[0] and all("1 problem noted" in n for n in notes)


@pytest.mark.parametrize("name", ["xfs-cut", "ext4-cut"])
def test_a_source_that_does_not_answer_is_no_damaged_journal(name, monkeypatch):
    """An index that kept "could not be read" would say it for good, of a volume that is whole. Damage stays a note."""
    from cdexp.blob import RemoteError

    volume = _open(name)

    def fails(exc):
        def read(_fs):
            raise ValueError("a parser's own words") from exc
        monkeypatch.setattr(N, "_xfs" if name.startswith("xfs") else "_ext", read)

    fails(RemoteError("no answer"))
    with pytest.raises(ValueError):
        N.read(volume)
    with pytest.raises(ValueError):
        _problems(volume)
    fails(OSError(5, "Input/output error"))
    assert N.read(volume).state == "unknown" and "could not be read" in _problems(volume)[0]


def test_a_failed_read_taken_for_damage_inside_is_not(monkeypatch):
    from cdexp import unread
    from cdexp.blob import RemoteError

    def swallows(_fs):
        unread.met(RemoteError("no answer"))
        return N.Pending()
    monkeypatch.setattr(N, "_xfs", swallows)
    with pytest.raises(RemoteError):
        N.read(_open("xfs-cut"))


@pytest.mark.parametrize("name,said", [("xfs-cut", True), ("ext4-cut", True), ("xfs-v5", False), ("ext4-metadata", False)])
def test_the_index_says_it_first_and_for_a_program(name, said, tmp_path, monkeypatch):
    """After thirty other notes it was counted in the volume list and not shown, which gives the first twenty."""
    builder = "_build_xfs" if name.startswith("xfs") else "_build_ext"
    real = getattr(index, builder)

    def noisy(volume, disk_, idx, log):
        return real(volume, disk_, idx, log) | {"problems": json.dumps([f"odd {n}" for n in range(30)])}
    monkeypatch.setattr(index, builder, noisy)
    path = tmp_path / "v.img"
    path.write_bytes(_raw(name))
    opened = cli.open_any(str(path))
    volume = disk.get_volume(opened, "0")
    built = index.build_index(volume, opened, tmp_path / "i.sqlite", lambda _line: None)
    problems = built.problems()
    assert len(problems) == 30 + said and problems[0].startswith(("the log was", "the journal needs") if said else "odd 0")
    assert json.loads(built.meta()["journal_not_replayed"]) is said
    built.db.close()
    opened.close()


def test_what_is_not_known_is_neither_yes_nor_no():
    assert N.verdict(N.Pending("unknown", "why")) is None and N.verdict(None) is False and N.verdict(N.Pending()) is False
    assert N.verdict(N.Pending("pending")) is False         # all in place already
