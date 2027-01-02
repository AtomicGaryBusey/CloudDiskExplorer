"""YARA scanning (cdexp/yarascan.py; `cdexp yara`), with YARA-X. Checked against classic yara 4.2.3 (`yara -s -r`) on
an ext4 image of 941 files (Debian's /usr/bin and /usr/lib, its docs, two Windows PE launchers and made-up files):
the same 1,356 rule matches, counts and offsets (research log 87)."""

import json
import types

import pytest

pytest.importorskip("yara_x")

from cdexp import cli, files, ops, yarascan

from test_execution import _index

RULES = r'''
rule dock { strings: $a = "dock" nocase condition: $a }
rule exe_named { condition: extension == "exe" and filename startswith "tool" and filepath startswith "/Users/" }
rule tagged : evil sample { meta: author = "tests" score = 70 strings: $m = { 4D 5A } condition: $m at 0 }
rule many { strings: $x = "x" condition: #x > 50 }
'''


def _session(tmp_path, monkeypatch, contents):
    def stream(volume, disk, row):
        if row["path"].endswith("broken.txt"):
            raise files.ContentsUnavailable("not readable here")
        return iter([contents[row["path"]][:7], contents[row["path"]][7:]])      # in pieces, as volumes give them

    monkeypatch.setattr(files, "stream", stream)
    return types.SimpleNamespace(index=_index(tmp_path, contents), case_insensitive=True, disk=None,
                                 volume=types.SimpleNamespace(fs_type="ntfs", label="0"))


CONTENTS = {"/Users/a/notes.txt": b"meet at the DOCK at noon",
            "/Users/a/tool.EXE": b"MZ\x90\x00 a program",
            "/Users/a/other.exe": b"MZ\x90\x00 another",
            "/Windows/x.txt": b"x" * 1000,
            "/Users/a/broken.txt": b"dock"}


def test_the_yara_command(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, CONTENTS)
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "a.yar").write_text(RULES, encoding="utf-8")
    (rules / "notes.md").write_text("not rules", encoding="utf-8")                       # a folder gives its rule files only
    result = ops.run_yara(session, types.SimpleNamespace(rules=[str(rules)]), lambda m: None)
    rows = list(result.rows)
    got = sorted((r["path"], r["rule"]) for r in rows)
    assert got == [("/Users/a/notes.txt", "dock"), ("/Users/a/other.exe", "tagged"), ("/Users/a/tool.EXE", "exe_named"),
                   ("/Users/a/tool.EXE", "tagged"), ("/Windows/x.txt", "many")]
    dock = next(r for r in rows if r["rule"] == "dock")
    assert dock["matches"] == "$a@12+4 DOCK" and dock["count"] == 1 and len(dock["sha256"]) == 64
    assert json.loads(dock["matches_json"]) == [{"pattern": "$a", "offset": 12, "length": 4, "data": "DOCK"}]
    assert dock["namespace"] == str(rules / "a.yar")
    tagged = next(r for r in rows if r["rule"] == "tagged" and r["path"].endswith("tool.EXE"))
    assert tagged["tags"] == "evil sample" and json.loads(tagged["meta"]) == {"author": "tests", "score": 70}
    assert tagged["matches"] == "$m@0+2 MZ"
    many = next(r for r in rows if r["rule"] == "many")
    assert many["count"] == 1000 and many["matches"].endswith("; ... 980 more") and many["note"]
    assert result.summary["scanned"] == 4 and result.summary["unreadable"] == 1
    assert result.summary["files_matched"] == 4 and result.summary["matches"] == 5
    assert any("broken.txt: not readable here" in n for n in result.notes)

    some = list(ops.run_yara(session, types.SimpleNamespace(rules=[str(rules / "a.yar")], name="*.exe",
                                                            exclude=["*/other*"]), lambda m: None).rows)
    assert sorted(r["rule"] for r in some) == ["exe_named", "tagged"]
    sized = ops.run_yara(session, types.SimpleNamespace(rules=[str(rules)], max_size=100), lambda m: None)
    assert "/Windows/x.txt" not in {r["path"] for r in sized.rows} and sized.summary["too_big"] == 1


def test_rules_that_do_not_compile_or_are_missing(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {"/a.txt": b"a"})
    bad = tmp_path / "bad.yar"
    bad.write_text("rule x { condition: nothing_declared }", encoding="utf-8")
    with pytest.raises(SystemExit, match="do not compile"):
        ops.run_yara(session, types.SimpleNamespace(rules=[str(bad)]), lambda m: None)
    with pytest.raises(SystemExit, match="no such file"):
        ops.run_yara(session, types.SimpleNamespace(rules=[str(tmp_path / "none.yar")]), lambda m: None)
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(SystemExit, match="no rule files"):
        ops.run_yara(session, types.SimpleNamespace(rules=[str(empty)]), lambda m: None)


def test_includes_work_from_files_and_are_refused_in_rule_text(tmp_path):
    (tmp_path / "base.yar").write_text('rule base { strings: $a = "base" condition: $a }', encoding="utf-8")
    (tmp_path / "main.yar").write_text('include "base.yar"\nrule main { condition: base }', encoding="utf-8")
    rules, sources, _ = yarascan.compile_rules([str(tmp_path / "main.yar")])
    assert sources == 1 and [m["rule"] for m in yarascan.Scanner(rules).scan(b"the base", "/x")] == ["base", "main"]
    secret = tmp_path / "secret.txt"
    secret.write_text("rule leaked { condition: true }", encoding="utf-8")
    with pytest.raises(yarascan.RulesError, match="include"):
        yarascan.compile_rules(text=f'include "{secret}"\nrule x {{ condition: true }}')


def test_externals_are_set_for_each_file():
    rules, _, _ = yarascan.compile_rules(text='rule e { condition: filename == "a.tar.gz" and extension == "gz" and '
                                              'filepath == "/d/a.tar.gz" and filetype == "" }')
    scanner = yarascan.Scanner(rules)
    assert [m["rule"] for m in scanner.scan(b"", "/d/a.tar.gz")] == ["e"]
    assert scanner.scan(b"", "/d/b.zip") == []
    rules, _, _ = yarascan.compile_rules(text='rule n { condition: extension == "" }')
    assert yarascan.Scanner(rules).scan(b"", "/d/.profile")                  # a dot file has no extension


def test_shown_bytes_cannot_hide_in_text():
    assert yarascan.shown(b"ab\x00\\\x1b[31m\xff") == "ab\\x00\\x5c\\x1b[31m\\xff"


def test_a_slow_scan_stops_at_its_time_limit():
    rules, _, _ = yarascan.compile_rules(text='rule slow { condition: for all i in (0..filesize) : '
                                              '(for all j in (0..filesize) : (uint8(i) != 1 or uint8(j) != 2)) }')
    with pytest.raises(TimeoutError):
        yarascan.Scanner(rules, timeout=1).scan(bytes(200_000), "/x")


def test_cli_and_gui_registration():
    from cdexp.gui import analysis, server

    args = cli.build_parser().parse_args(["yara", "--rules", "r.yar", "--rules", "more", "--name", "*.exe",
                                          "--deleted", "only", "--timeout", "5", "d"])
    assert args.func is cli.cmd_yara and args.rules == ["r.yar", "more"] and args.timeout == 5
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["yara", "d"])                         # --rules is required
    assert analysis.KINDS["yara"][0] is None and "yara" in server.FEATURES
    opts = analysis.Analyses._options("yara", {"rules": RULES, "deleted": "only", "max_size": 10})
    assert opts.rules_text == RULES and opts.rules is None and opts.deleted == "only" and opts.max_size == 10
    for bad in ({}, {"rules": ""}, {"rules": "rule x { condition: nope }"}, {"rules": RULES, "max_size": 0},
                {"rules": 'include "/etc/passwd"\nrule x { condition: true }'}, {"rules": RULES, "timeout": 7200},
                {"rules": RULES, "deleted": "some"}, {"rules": ["rule x { condition: true }"]}):
        with pytest.raises(analysis.ApiError):
            analysis.Analyses._options("yara", bad)


def test_a_name_that_is_not_utf8_is_scanned():
    """The index keeps such a name's bytes as escaped text (index.py), so scans see that; a caller that passes the
    bytes as surrogates still gets a scan, with U+FFFD for them in the externals (YARA-X takes no surrogate)."""
    rules, _, _ = yarascan.compile_rules(text='rule n { condition: filename == "bad\\xef\\xbf\\xbdname.txt" }')
    path = b"/d/bad\xffname.txt".decode("utf-8", "surrogateescape")
    assert [m["rule"] for m in yarascan.Scanner(rules).scan(b"x", path)] == ["n"]
    from cdexp.gui import analysis

    with pytest.raises(analysis.ApiError, match="4 GiB"):
        analysis.Analyses._options("yara", {"rules": RULES, "max_size": 5 << 30})


def test_a_file_that_reads_longer_than_its_size_is_cut_off_while_read(tmp_path, monkeypatch):
    """The index says 4 bytes; the stream (crafted extents, a decompressor) gives far more. Reading stops once the
    total passes --max-size, before the rest is held."""
    session = _session(tmp_path, monkeypatch, {"/small.bin": b"tiny"})
    taken = []

    def endless(volume, disk, row):
        for _ in range(1000):
            taken.append(1)
            yield b"A" * 1024

    monkeypatch.setattr(files, "stream", endless)
    rules = tmp_path / "r.yar"
    rules.write_text("rule every_file { condition: true }", encoding="utf-8")
    result = ops.run_yara(session, types.SimpleNamespace(rules=[str(rules)], max_size=10_000), lambda m: None)
    assert list(result.rows) == [] and result.summary["unreadable"] == 1 and len(taken) == 10
    assert any("more than 10000 bytes, though its size is 4" in n for n in result.notes)


def test_a_folder_and_a_file_in_it_give_the_file_once_and_its_size_is_checked_first(tmp_path, monkeypatch):
    """The engineering review's D-215 (2026-12-15): "dir" and "dir/a.yar" named the same rule file twice, and yara-x
    refused its rules as duplicates; and a rule file was read whole before the total size was checked."""
    from pathlib import Path

    folder = tmp_path / "rules"
    folder.mkdir()
    (folder / "a.yar").write_text('rule a { strings: $a = "MZ" condition: $a }', encoding="utf-8")
    assert yarascan.rule_files([str(folder), str(folder / "a.yar"), str(folder / ".." / "rules" / "a.yar")]) \
        == [folder / "a.yar"]
    _rules, sources, _warnings = yarascan.compile_rules([str(folder), str(folder / "a.yar")])
    assert sources == 1
    monkeypatch.setattr(yarascan, "MAX_RULES_TEXT", 10)
    monkeypatch.setattr(Path, "read_bytes", lambda self: pytest.fail("read before its size was checked"))
    with pytest.raises(yarascan.RulesError, match="more than 10 bytes"):
        yarascan.compile_rules([str(folder)])


def test_under_without_its_leading_slash_is_the_roots_folder(tmp_path):
    """The engineering review's D-716: _selected_files matched `--under Users` as path = 'Users' or LIKE 'Users/%',
    and stored paths start with "/", so nothing was selected. A folder written without its "/" is the root's."""
    import types

    from cdexp import ops
    from cdexp.index import Index

    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert([("/", None, "", "dir", 0, 1, 0), ("/Users", "/", "Users", "dir", 0, 2, 0),
                ("/Users/a.txt", "/Users", "a.txt", "file", 1, 3, 0), ("/other.txt", "/", "other.txt", "file", 1, 4, 0)])
    ix._finish({})
    for under in ("Users", "/Users", "Users/", "/Users/"):
        picked = ops._selected_files(ix, types.SimpleNamespace(under=under))
        assert [r["path"] for r in picked] == ["/Users/a.txt"], under
    assert len(ops._selected_files(ix, types.SimpleNamespace(under=None))) == 2


@pytest.mark.parametrize("rule", [b'"ab\\\xe9cd"', b"/ab\\\xe9cd/"])
def test_a_backslash_before_such_a_byte_is_a_fault_and_no_other_word(tmp_path, rule):
    path = tmp_path / "a.yar"
    path.write_bytes(b"rule a { strings: $a = " + rule + b" condition: $a }")
    with pytest.raises(yarascan.RulesError, match="do not compile"):
        yarascan.compile_rules([str(path)])


@pytest.mark.parametrize("encode", [lambda text: text.encode("cp1251"), lambda text: "\ufeff".encode() + text.replace("Секрет", "secret").encode(),
                                    lambda text: b"\xff\xfe" + text.replace("Секрет", "secret").encode("utf-16-le")])
def test_rules_in_an_old_character_set_and_with_a_byte_order_mark(tmp_path, monkeypatch, encode):
    """A string of cp1251 finds the same bytes, as in YARA itself; it was made U+FFFD, and found nothing. A mark at the start was a syntax error."""
    session = _session(tmp_path, monkeypatch, {"/a.txt": "это Секрет".encode("cp1251"), "/b.txt": b"a secret"})
    rules = tmp_path / "a.yar"
    rules.write_bytes(encode('// примечание\nrule a { meta: d = "Секрет" strings: $a = "Секрет" condition: $a }'.replace("примечание", "x")))
    (row,) = ops.run_yara(session, types.SimpleNamespace(rules=[str(rules)]), lambda m: None).rows
    found = "/a.txt" if encode("я") == b"\xff" else "/b.txt"
    assert (row["path"], row["rule"]) == (found, "a") and "d" in json.loads(row["meta"])


def test_a_text_about_a_rule_in_an_old_character_set_can_be_read(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {"/a.txt": b"secret"})
    rules = tmp_path / "a.yar"
    rules.write_bytes('rule a { meta: author = "José" strings: $a = "secret" condition: $a }'.encode("cp1252"))
    (row,) = ops.run_yara(session, types.SimpleNamespace(rules=[str(rules)]), lambda m: None).rows
    assert json.loads(row["meta"])["author"] == "Jos\\xe9"
