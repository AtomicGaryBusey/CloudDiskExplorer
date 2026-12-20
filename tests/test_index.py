"""cdexp/index.py: the index database's own indexes."""
from cdexp.index import Index


def test_a_name_is_found_through_its_own_index(tmp_path):
    """The owner's lifecycle choice of 2026-12-19: find's `name LIKE` scanned every entry (353 ms for an exact name on
    the Windows 10 image's 268,816). An index on name, case-insensitive as LIKE is, serves an exact name or a prefix,
    and is made for an index opened that had none."""
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 1, 0), ("/a", "/", "a", "dir", 0, 2, 0),
                ("/a/WHOIS.EXE", "/a", "WHOIS.EXE", "file", 1, 3, 0)])
    ix._finish({})
    assert [r["path"] for r in ix.find("whois.exe")] == ["/a/WHOIS.EXE"]
    plan = " ".join(str(tuple(r)) for r in ix.db.execute(
        "EXPLAIN QUERY PLAN SELECT * FROM entries WHERE name LIKE ? ESCAPE '\\' ORDER BY path", ("whois.exe",)))
    assert "entries_name_nocase" in plan, plan
    ix.db.execute("DROP INDEX entries_name_nocase")       # an index made before it: opened, it gets one
    ix.db.commit()
    ix.db.close()
    again = Index(tmp_path / "i")
    names = [r[1] for r in again.db.execute("PRAGMA index_list(entries)")]
    again.db.close()
    assert "entries_name_nocase" in names
