"""`grep` and `free-search` look for a word in the character sets of the disk's own system, or in those that are named (cdexp/searchcodes.py)."""

import io
import types
import unicodedata

import pytest

import test_ansi as made
from cdexp import freesearch, grep, ops, searchcodes, textform
from test_gui import env, server, vol_url             # noqa: F401

PAGES = {"ansi": 1251, "oem": 866, "source": made.HIVE, "basis": "system"}
WORD = "Секрет"


def _session(tmp_path, monkeypatch, contents, pages=None, locale=None):
    session = made._session(tmp_path, monkeypatch, contents)
    session.code_pages, session.locale, session.matcher = lambda: pages, lambda: locale, lambda regex: regex
    session.volume.size = 1 << 20
    return session


def _grep(session, *texts, **more):
    result = ops.run_grep(session, types.SimpleNamespace(text=list(texts), **more), lambda *a: None)
    return sorted((row["path"], row["encoding"]) for row in result.rows), result


FILES = {f"/{n}.txt": ("до " + WORD + " и").encode(n.replace("_", "-")) for n in ("cp1251", "cp866", "koi8_r", "utf_8", "utf_16_le", "utf_16_be")}


def test_a_word_is_found_in_the_code_pages_of_the_windows(tmp_path, monkeypatch):
    found, result = _grep(_session(tmp_path, monkeypatch, FILES, PAGES, ("koi8-r", "/etc/locale.conf")), WORD)
    assert found == [("/cp1251.txt", "cp1251"), ("/cp866.txt", "cp866"), ("/koi8_r.txt", "koi8-r"), ("/utf_16_le.txt", "utf-16le"), ("/utf_8.txt", "utf-8")]
    assert result.summary["encodings"] == ["utf-8", "utf-16le", "cp1251", "cp866", "koi8-r"]
    assert f"text with letters outside ASCII was searched for as cp1251, cp866, koi8-r too: the code pages in {made.HIVE} and the character set in /etc/locale.conf" in result.notes


def test_the_context_is_in_the_same_character_set(tmp_path, monkeypatch):
    result = ops.run_grep(_session(tmp_path, monkeypatch, {"/a": FILES["/cp866.txt"]}, PAGES), types.SimpleNamespace(text=[WORD]), lambda *a: None)
    assert [row["context"] for row in result.rows] == [f"до [{WORD}] и"]


def test_named_ones_and_capitals(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, FILES, PAGES)
    found, result = _grep(session, WORD.upper(), encoding=["KOI8-R", "utf-16be", "utf-8"], ignore_case=True)
    assert [encoding for _, encoding in found] == ["koi8-r", "utf-16-be", "utf-16le", "utf-8"]
    assert "text was searched for as koi8-r, utf-16-be too, as asked" in result.notes
    assert _grep(session, WORD.upper(), encoding=["KOI8-R"])[0] == []


def test_ascii_alone_looks_nothing_up(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {"/a": b"secret"})
    session.code_pages = lambda: 1 / 0
    found, result = _grep(session, "secret")
    assert found == [("/a", "utf-8")] and result.summary["encodings"] == ["utf-8", "utf-16le"] and not any("searched for as" in note for note in result.notes)


def test_what_was_not_searched_is_said(tmp_path, monkeypatch):
    _, result = _grep(_session(tmp_path, monkeypatch, {"/a": b"x"}, {**PAGES, "ansi": 1252, "oem": 437}), WORD, "é")
    assert f"'{WORD}' was not searched for as cp1252, cp437, which have not all its letters" in result.notes and not any(note.startswith("'é'") for note in result.notes)
    (tmp_path / "b").mkdir()
    _, result = _grep(_session(tmp_path / "b", monkeypatch, {"/a": b"x"}), WORD)
    assert any("none is known of a system here: name those to search in (--encoding)" in note for note in result.notes)


@pytest.mark.parametrize(("name", "said"), [("klingon", "no character set"), ("iso-2022-jp", "no bytes of its own"), ("hz", "no bytes"), ("utf-7", "no bytes")])
def test_names_that_cannot_be_searched_in(name, said):
    with pytest.raises(ValueError, match=said):
        searchcodes.named(["cp1251", name])


def test_no_more_than_sixteen():
    with pytest.raises(ValueError, match="at most 16"):
        searchcodes.named([f"cp{n}" for n in range(1250, 1259)] + ["cp437", "cp850", "cp852", "cp855", "cp857", "cp860", "cp861", "cp862"])


@pytest.mark.parametrize(("codec", "word"), [("cp932", "機密ソース"), ("gb18030", "机密"), ("cp949", "비밀"), ("cp1258", "bí mật"), ("cp1255", "סוד"), ("cp1253", "μυστικός")])
def test_words_of_many_scripts_in_free_space(codec, word):
    raw = b"\x01\x02" + b"".join(searchcodes.written(forms, codec)[0] for forms in textform.forms(word, False)) + b"\x03"
    assert unicodedata.normalize("NFC", raw[2:-1].decode(codec)) == word
    regex, names, longest = freesearch.compile_patterns([word], [], True, [codec])
    match = regex.search(raw)
    assert names[match.lastgroup] == (word, codec) and match.start() == 2 and longest >= len(match.group())
    for cut in range(1, len(raw)):                      # also where a piece ends inside the word
        assert [hit["offset"] for hit in grep.search([raw[:cut], raw[cut:]], *grep.compile_search([word], [], [], True, [codec]))] == [2]


def test_a_word_with_one_letter_that_a_set_has_not():
    _, names, _ = freesearch.compile_patterns(["aé"], [], False, ["cp866", "cp1252"])
    assert list(names.values()) == [("aé", "utf-8"), ("aé", "utf-16le"), ("aé", "cp1252")]


def test_letters_that_one_sign_stands_for_keep_their_order():
    assert searchcodes.written(["FFI", "ffi"], "cp1252") == [b"FFI", b"ffi"]


def test_a_letter_written_as_another_one_is_not_searched_for():
    assert searchcodes.written(["¥"], "euc_jp") == [] and "¥".encode("euc_jp") == b"\\"          # it would find each backslash


def test_letters_that_are_longer_than_in_utf_8():
    raw = b"..." + ("Ł" * 9).encode("gb18030") + b"..."          # four bytes each
    for cut in range(1, len(raw)):
        assert [hit["offset"] for hit in grep.search([raw[:cut], raw[cut:]], *grep.compile_search(["Ł" * 9], [], [], False, ["gb18030"]))] == [3]


def test_free_space_is_searched_in_them_too(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, {"/a": b"x"}, PAGES)
    data = b"\0" * 100 + WORD.encode("cp866") + b"\0" * 100
    session.volume.fs_type, session.volume.fh = "ntfs", io.BytesIO(data)
    monkeypatch.setattr(freesearch, "free_space", lambda volume, notes: ([(0, len(data))], lambda offset: 0))
    result = ops.run_free_search(session, types.SimpleNamespace(text=[WORD, "é"]), lambda *a: None)
    assert [(row["offset"], row["encoding"]) for row in result.rows] == [(100, "cp866")] and result.summary["encodings"][2:] == ["cp1251", "cp866"]
    assert any("searched for as cp1251, cp866 too" in note for note in result.notes) and any(note.startswith("'é' was not searched for as") for note in result.notes)


def test_the_api(server, tmp_path):                                # noqa: F811
    from test_nameencoding import _fat

    path = _fat(tmp_path, b"A       TXT")
    data = path.read_bytes()
    path.write_bytes(data.replace(b"this is UPPER.TXT\n", "это Секрет.TXT\n".encode("cp1251").ljust(18), 1))
    assert path.read_bytes() != data
    server.json("POST", "/api/disks", {"name": "f", "url": str(path)}, expect=201)
    label = server.json("GET", "/api/disks/f")["volumes"][0]["label"]
    server.wait_job(server.json("POST", vol_url("f", label, "index"), {}, expect=202)["job"]["id"])
    for more, hits in (({}, 0), ({"encoding": ["windows-1251"]}, 1)):
        job = server.json("POST", vol_url("f", label, "analysis/grep"), {"text": [WORD], **more}, expect=202)["job"]
        done = server.wait_job(job["id"])
        assert done["status"] == "done", done
        assert server.json("GET", f"/api/jobs/{job['id']}/result")["summary"]["hits"] == hits
    for kind in ("grep", "free-search"):
        assert "klingon" in str(server.json("POST", vol_url("f", label, f"analysis/{kind}"), {"text": ["a"], "encoding": ["klingon"]}, expect=400))
