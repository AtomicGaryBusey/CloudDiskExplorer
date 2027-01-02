"""index.build_index closes its connection when the build fails: a GUI job runs it in a long-lived server, and on
Windows an open SQLite connection keeps the index file locked."""

import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

from cdexp import index


def test_a_failed_build_closes_its_connection(tmp_path, monkeypatch):
    made = []
    real = index.Index

    def recording(path):
        made.append(real(path))
        return made[-1]

    def failing(volume, disk, idx, log):
        raise RuntimeError("the volume could not be walked")

    monkeypatch.setattr(index, "Index", recording)
    monkeypatch.setattr(index, "_build_walk", failing)
    volume = SimpleNamespace(fs_type="unknown-fs", label="0")
    with pytest.raises(RuntimeError, match="could not be walked"):
        index.build_index(volume, None, tmp_path / "index.db", log=lambda *_: None)
    assert len(made) == 1 and [p.name for p in tmp_path.iterdir()] == ["index.db.lock"]     # (that one stays)
    with pytest.raises(sqlite3.ProgrammingError):       # "Cannot operate on a closed database."
        made[0].db.execute("SELECT 1")


def test_a_name_that_is_not_utf8_never_fails_a_build(tmp_path):
    """The engineering review's D-1004 (2026-12-15): a squashfs, qnxfs or ufs name with a byte that is not UTF-8
    reaches the index as a lone surrogate (surrogateescape), and SQLite refused it, failing the whole volume's build.
    Every row's path, parent, name and link are escaped where they are stored, as _walk escaped its own."""
    from cdexp.index import Index

    lone, lone2 = chr(0xDCFF), chr(0xDCFE)          # what surrogateescape makes of the bytes FF and FE
    back = chr(92)
    bad = f"bad{lone}{lone2}name"
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 1, 0), (f"/d{lone}", "/", f"d{lone}", "dir", 0, 2, 0),
                (f"/d{lone}/{bad}", f"/d{lone}", bad, "file", 3, 3, 0, None, None, None, None, None, None,
                 f"/x{lone}")])
    ix._finish({})
    shown_dir, shown_bad = f"/d{back}uDCFF", f"bad{back}uDCFF{back}uDCFEname"
    assert sorted(r["path"] for r in ix.db.execute("SELECT path FROM entries")) == ["/", shown_dir,
                                                                                f"{shown_dir}/{shown_bad}"]
    (child,) = ix.children(shown_dir)
    assert child["name"] == shown_bad and child["link"] == f"/x{back}uDCFF"


def test_a_case_insensitive_lookup_folds_more_than_ascii(tmp_path):
    """The engineering review's D-1005 (2026-12-15): an NTFS or FAT path lookup ignoring case used SQLite's NOCASE,
    which folds ASCII only, so /CAFÉ.TXT never found Café.txt. Names are compared upper-cased one character to one
    now, as NTFS's upcase table does; ß, whose upper case is two letters, stays as it is."""
    from cdexp.index import Index

    index = Index(tmp_path / "i.sqlite")
    blank = (None,) * 7
    index._insert([("/", None, "", "dir", 0, 5, 0, *blank),
                   ("/Données", "/", "Données", "dir", 0, 30, 0, *blank),
                   ("/Données/Café.txt", "/Données", "Café.txt", "file", 4, 31, 0, *blank),
                   ("/Données/Straße.txt", "/Données", "Straße.txt", "file", 4, 32, 0, *blank),
                   ("/Données/Ωmega.txt", "/Données", "Ωmega.txt", "file", 4, 33, 0, *blank),
                   ("/Données/ßs.txt", "/Données", "ßs.txt", "file", 4, 34, 0, *blank)])
    index._finish({"fs_type": "ntfs"})
    assert [r["ref"] for r in index.lookup_all("/DONNÉES/CAFÉ.TXT", case_insensitive=True)] == [31]
    assert [r["ref"] for r in index.lookup_all("/données/ωMEGA.TXT", case_insensitive=True)] == [33]
    assert [r["ref"] for r in index.lookup_all("/DONNÉES/STRAßE.TXT", case_insensitive=True)] == [32]
    assert index.lookup_all("/DONNÉES/STRASSE.TXT", case_insensitive=True) == []     # NTFS does not fold ß to SS
    # the same length, and equal only if ß became SS: another file, not this one
    assert index.lookup_all("/DONNÉES/Sß.TXT", case_insensitive=True) == []
    assert [r["ref"] for r in index.lookup_all("/DONNÉES/ßS.TXT", case_insensitive=True)] == [34]
    # our commit security review of 6ec96e3a: ſ and ı are not S and I (Python's upper() says they are; NTFS does not
    # take a name outside ASCII to one in it), so these name no file here
    assert index.lookup_all("/DONNÉES/ſtraße.txt", case_insensitive=True) == []
    assert index.lookup_all("/DONNÉES/CAFÉ.TXT") == []                               # case kept where asked
    index.db.close()


def test_many_look_alike_folders_do_not_hide_the_match(tmp_path):
    """Our commit security review of 4a5ddb40: the folded lookup followed at most 64 folders at each depth, so a
    volume with many folders folding to one name could hide the one holding the file. Every one is followed."""
    from cdexp.index import Index

    index = Index(tmp_path / "i.sqlite")
    blank = (None,) * 7
    rows = [("/", None, "", "dir", 0, 5, 0, *blank)]
    variants = sorted({"".join(c.upper() if (n >> i) & 1 else c for i, c in enumerate("données"))
                       for n in range(128)})
    assert len(variants) > 64
    for ref, name in enumerate(variants, 100):
        rows.append((f"/{name}", "/", name, "dir", 0, ref, 0, *blank))
    last = variants[-1]
    rows.append((f"/{last}/Été.txt", f"/{last}", "Été.txt", "file", 4, 999, 0, *blank))
    first = variants[0]
    rows.append((f"/{first}/été.txt", f"/{first}", "été.txt", "file", 4, 1000, 0, *blank))
    index._insert(rows)
    index._finish({"fs_type": "ntfs"})
    # both, in the order every lookup gives (deleted, ref), not by path, where the other sorts first
    assert [r["ref"] for r in index.lookup_all("/DONNÉES/ÉTÉ.TXT", case_insensitive=True)] == [999, 1000]
    index.db.close()


def test_numbers_past_64_bits_a_lone_surrogate_and_a_folder_live_and_deleted(tmp_path):
    """The engineering review's D-502 (2026-12-15):
    - a ref or size of 2^63 or more (a crafted ReFS object ID packs past it) raised OverflowError and aborted the whole
      build; a ref is kept exactly as text, as a time is, and such a size is stored unknown and counted;
    - lookup of a path holding a lone surrogate raised UnicodeEncodeError (lookup_all already answered nothing);
    - walk listed a live and a deleted folder at one path twice, so every child came twice."""
    from cdexp.index import Index

    index = Index(tmp_path / "i.sqlite")
    blank = (None,) * 7
    index._insert([("/", None, "", "dir", 0, 5, 0, *blank),
                   ("/big", "/", "big", "file", 1 << 64, 1 << 70, 0, *blank),
                   ("/d", "/", "d", "dir", 0, 6, 0, *blank),
                   ("/d", "/", "d", "dir", 0, 7, 1, *blank),
                   ("/d/f", "/d", "f", "file", 1, 8, 0, *blank)])
    info = {"fs_type": "refs"}
    index._finish(info)
    big = index.lookup("/big")
    # as the largest INTEGER, which every size cap refuses (NULL passed `(size or 0) > cap`: our commit security
    # review of 35f2091a)
    assert big["size"] == (1 << 63) - 1 and int(big["ref"]) == 1 << 70 and info["sizes_unknown"] == 1
    assert index.lookup("/bad\udcff") is None
    assert [r["path"] for r in index.walk("/")].count("/d/f") == 1
    index.db.close()


def test_times_and_refs_past_64_bits_are_read_back_exactly(tmp_path):
    """A time outside 1677-2262 or a ref of 2^63 or more was meant to be kept as decimal text, but the INTEGER
    column's affinity turned the text into a float: on a Windows 11 volume, `stat` showed 9999-12-31T23:59:59 (set by
    SetFileTime) as 23:59:58.999986176 and 1601-01-01T00:00:00.0000001 as a whole second, and two refs past 2^63 that
    round to one float named one file. The exact values are kept in `exact` and given back by every lookup."""
    from cdexp.index import Index

    index = Index(tmp_path / "i.sqlite")
    y9999, first_tick = 253_402_300_799_000_000_000, -11_644_473_599_999_999_900   # ns since 1970
    a, b = (1 << 70) + 1, (1 << 70) + 3                                            # one float, two files
    blank = (None,) * 4
    index._insert([("/", None, "", "dir", 0, 5, 0, None, None, None, None, *blank),
                   ("/a", "/", "a", "file", 1, a, 0, y9999, first_tick, 1_000, None, *blank),
                   ("/b", "/", "b", "file", 1, b, 0, None, None, None, None, *blank)])
    index._finish({"fs_type": "ntfs"})
    row = index.lookup("/a")
    assert (row["btime"], row["mtime"], row["ctime"], row["ref"]) == (y9999, first_tick, 1_000, a)
    assert [r["btime"] for r in index.children("/") if r["name"] == "a"] == [y9999]
    assert index.lookup_ref(a)["path"] == "/a" and index.lookup_ref(b)["path"] == "/b"
    assert index.lookup_ref((1 << 70) + 2) is None
    index.db.close()


def test_an_index_made_before_the_exact_column_opens_and_is_built_again(tmp_path):
    """Schema 21 and before: `entries` has no `exact`, and the script run at every open failed on its index over it."""
    import re

    from cdexp import index as I

    path = tmp_path / "old.db"
    script, columns = re.subn(r"added INTEGER,(.*)\n +exact TEXT.*\n", r"added INTEGER\1\n", I.SCHEMA)
    script, indexes = re.subn(r"CREATE INDEX IF NOT EXISTS entries_exact .*\n", "", script)
    assert (columns, indexes) == (1, 1)
    old = sqlite3.connect(path)
    old.executescript(script + "INSERT INTO entries (path, name, kind) VALUES ('/a', 'a', 'file');"
                      "INSERT INTO meta VALUES ('complete', '1'), ('schema', '21'), ('fs_type', 'ntfs');")
    old.close()
    for _ in range(2):
        opened = I.open_index(path)
        assert not opened.complete                      # built again, not refused
        assert [(r["path"], r["exact"]) for r in opened.db.execute("SELECT * FROM entries")] == [("/a", None)]
        opened.db.close()


def test_every_reader_version_an_index_is_checked_for_can_be_met(tmp_path):
    """A version compared in `complete` but not read there kept its volumes from ever being complete."""
    import re

    from cdexp import index as I

    source = Path(I.__file__).read_text(encoding="utf-8")
    kinds = {"exfat": "exfat", "fat": "fat", "udf": "udf", "jffs2": "jffs2", "qnx": "qnx", "ufs": "ufs", "btrfs": "btrfs", "unix": "ext",
             "f2fs": "f2fs", "reiserfs": "reiserfs", "erofs": "erofs", "folder": "erofs", "apple": "hfs",
             "optical": "iso9660", "vss": "ntfs", "ntfs": "ntfs", "refs": "refs", "replay": "ext",
             "xfs_replay": "xfs", "xfs": "xfs", "ext": "ext", "archive": "archive"}
    versions = {key: getattr(I, f"{key.upper()}_READER") for key in kinds}
    assert set(re.findall(r'meta\.get\("(\w+)_reader"\)', source)) == set(kinds)
    for key, fs_type in kinds.items():
        opened = I.Index(tmp_path / f"{key}.db")
        with opened.db:
            opened.db.executemany("INSERT INTO meta VALUES (?, ?)", [
                ("complete", "1"), ("schema", I.SCHEMA_VERSION), ("fs_type", fs_type), ("corrupt_records", "1"),
                ("volume", {"vss": "1@vss1", "replay": "1@replayed", "xfs_replay": "1@replayed"}.get(key, "1"))] + [(f"{k}_reader", v) for k, v in versions.items()])
        assert opened.complete, key
        with opened.db:
            opened.db.execute("UPDATE meta SET value = 'older' WHERE key = ?", (f"{key}_reader",))
        assert not opened.complete, key
        opened.db.close()


def test_ref_paths_gives_refs_past_64_bits_exactly_on_any_connection(tmp_path):
    """index.ref_paths: a ref past 2^63 is exact also where the connection has no row factory to restore it."""
    from cdexp.index import Index, ref_paths

    index = Index(tmp_path / "i.sqlite")
    crafted = (1 << 80) | 7
    index._insert([("/", None, "", "dir", 0, 0x600 << 32, 0), ("/x", "/", "x", "dir", 0, crafted, 0)])
    assert index.db.row_factory is None                        # not built yet: plain tuples
    assert ref_paths(index.db, "kind = 'dir'") == {0x600 << 32: "/", crafted: "/x"}
    index.db.close()


def test_the_journals_note_comes_before_the_builds_warnings(tmp_path, monkeypatch):
    """A list that shows the first few problems must not leave out that most of the files can be missing."""
    import json
    import lzma
    from pathlib import Path

    from cdexp import disk, index

    build = index._build_ext

    def warns(volume, disk, idx, log):
        log("warning: 3 of something could not be read")
        return {**build(volume, disk, idx, log), "problems": json.dumps(["the reader's own"])}

    monkeypatch.setattr(index, "_build_ext", warns)
    image = tmp_path / "cut.img"
    image.write_bytes(lzma.decompress((Path(__file__).parent / "fixtures" / "kernel-ext4-cut.img.xz").read_bytes()))
    source = disk.open_source(str(image))
    built = index.build_index(disk.get_volume(source, "0"), source, tmp_path / "i.sqlite", log=lambda *_: None)
    try:
        first, *rest = built.problems()
        assert "journal" in first and rest == ["3 of something could not be read", "the reader's own"]
    finally:
        built.db.close()
        source.close()
