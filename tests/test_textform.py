"""A name or a word found in capitals of any script, and with its accents composed or decomposed."""
import io
import tarfile
import types
import unicodedata

import pytest

import test_archives
from cdexp import bounded, cli, freesearch, grep, index, textform
from cdexp.analyses import content

NFC, NFD = (lambda text: unicodedata.normalize("NFC", text)), (lambda text: unicodedata.normalize("NFD", text))


@pytest.mark.parametrize(("one", "other"), [("Привет", "ПРИВЕТ"), ("café", NFD("CAFÉ")), ("Straße", "STRASSE"), ("σας", "ΣΑΣ"), ("が", NFD("が")), ("한글", NFD("한글")), ("ŁÓDŹ", "łódź"), ("A", "a")])
def test_two_forms_of_one_text_have_one_key(one, other):
    assert textform.key(one) == textform.key(other)


@pytest.mark.parametrize(("one", "other"), [("café", "cafe"), ("й", "и"), ("か", "が"), ("a", "b")])
def test_other_letters_have_another(one, other):
    assert textform.key(one) != textform.key(other)


def _index(tmp_path, names, fs_type=None):
    tmp_path.mkdir(exist_ok=True)
    path = tmp_path / "a.tar"
    with tarfile.open(path, "w") as tar:
        for name in names:
            info = tarfile.TarInfo(name)
            info.size = 3
            tar.addfile(info, io.BytesIO(b"abc"))
    _, _, opened = test_archives._indexed(path, tmp_path)
    if fs_type:
        opened.db.execute("UPDATE meta SET value = ? WHERE key = 'fs_type'", (fs_type,))
        opened.db.commit()
    return opened


NAMES = ["Привет.doc", "ПРИВЕТ.DOC", "x/привет.doc", NFD("café.txt"), "CAFÉ.TXT", "cafe.txt", "Straße.txt", "plain.txt"]


@pytest.mark.parametrize(("pattern", "found"), [
    ("привет*", {"Привет.doc", "ПРИВЕТ.DOC", "привет.doc"}), ("*ИВЕТ.?oc", {"Привет.doc", "ПРИВЕТ.DOC", "привет.doc"}), ("café*", {NFD("café.txt"), "CAFÉ.TXT"}), (NFD("café.txt"), {NFD("café.txt"), "CAFÉ.TXT"}),
    ("STRAß?.txt", {"Straße.txt"}), ("stra?e.txt", {"Straße.txt"}), ("й*", set()), ("PLAIN*", {"plain.txt"}), ("*é*", {NFD("café.txt"), "CAFÉ.TXT"})])
def test_find_takes_every_form(tmp_path, pattern, found):
    opened = _index(tmp_path, NAMES)
    rows = [row["name"] for row in opened.find(pattern)]
    assert set(rows) == found and len(rows) == len(found)
    assert [row["path"] for row in opened.find(pattern)] == sorted(row["path"] for row in opened.find(pattern))
    assert not list(opened.find(pattern, only_deleted=True))


def test_two_searches_at_once(tmp_path):
    opened = _index(tmp_path, NAMES)
    first, second = opened.find("привет*"), opened.find("café*")
    got = [(next(first)["name"], next(second)["name"]) for _ in range(2)]
    assert all("ривет" in a.lower() and "caf" in b.lower() for a, b in got)


def test_the_files_that_a_content_search_selects(tmp_path):
    opened = _index(tmp_path, NAMES)
    def chosen(**opts):
        return {row["name"] for row in content._selected_files(opened, types.SimpleNamespace(**opts))}
    assert chosen(name="привет*") == {"Привет.doc", "ПРИВЕТ.DOC", "привет.doc"} and chosen(name="CAFÉ*") == {NFD("café.txt"), "CAFÉ.TXT"}
    assert chosen(name="*.TXT") == {n for n in NAMES if n.lower().endswith(".txt")}


def _paths(opened, path, **more):
    return [row["path"] for row in opened.lookup_all(path, **more)]


@pytest.mark.parametrize("fs_type", ["hfs", "apfs"])
def test_a_path_on_a_volume_of_a_mac(tmp_path, fs_type):
    opened = _index(tmp_path, [NFD("é") + "/" + NFD("café.txt"), "ü.txt"], fs_type)
    stored = "/" + NFD("é/café.txt")
    assert _paths(opened, "/é/café.txt") == _paths(opened, stored) == _paths(opened, "/é/" + NFD("café.txt")) == [stored]
    assert _paths(opened, NFD("/ü.txt")) == ["/ü.txt"]
    assert _paths(opened, "/É/CAFÉ.txt", case_insensitive=True) == [stored] and _paths(opened, "/É/CAFÉ.txt") == []
    assert _paths(opened, "/é/cafè.txt", case_insensitive=True) == []
    opened = _index(tmp_path / "other", [NFD("é.txt")], fs_type)
    assert _paths(opened, "/é.txt") == ["/" + NFD("é.txt")] and _paths(opened, "/É.txt") == [] and _paths(opened, "/É.txt", case_insensitive=True) == ["/" + NFD("é.txt")]


def test_elsewhere_the_two_forms_are_two_names_and_it_is_said(tmp_path):
    opened = _index(tmp_path, [NFD("café.txt")])
    assert _paths(opened, "/café.txt", case_insensitive=True) == [] and opened.other_form("/café.txt")["path"] == "/" + NFD("café.txt")
    assert opened.other_form("/cafè.txt") is None and opened.other_form("/cafe.txt") is None and opened.other_form("/\ud800é") is None
    session = types.SimpleNamespace(index=opened, volume=None)
    said = cli.Session._not_found(session, "/café.txt")
    assert said.startswith("not found: /café.txt (") and f"Give it as @{opened.other_form('/café.txt')['ref']}" in said
    assert cli.Session._not_found(session, "/é.txt") == "not found: /é.txt"


def _hits(data, *texts, ignore_case=True, tool=grep):
    if tool is grep:
        return [(hit["offset"], hit["encoding"]) for hit in grep.search([data], *grep.compile_search(list(texts), [], [], ignore_case))]
    regex, names, longest = freesearch.compile_patterns(list(texts), [], ignore_case)
    assert all(len(match.group()) <= longest for match in regex.finditer(data))
    return [(match.start(), names[match.lastgroup][1]) for match in regex.finditer(data)]


@pytest.mark.parametrize("tool", [grep, freesearch])
@pytest.mark.parametrize(("text", "data"), [("пароль", "ПАРОЛЬ"), ("ПАРОЛЬ", "Пароль"), ("café", NFD("CAFÉ")), (NFD("café"), "café"), ("straße", "STRASSE"), ("straße", "STRAẞE"), ("σας", "ΣΑΣ"), ("ΣΑΣ", "σας"),
                                            ("한글", NFD("한글")), ("10 µm", "10 μm"), ("密码", "密码"), ("Łódź 7", NFD("łÓDŹ 7")), ("ế", "Ế"), ("ế", NFD("Ế")), ("😀a", "😀A")])
def test_a_text_is_found_in_every_form(tool, text, data):
    for codec, name in (("utf-8", "utf-8"), ("utf-16-le", "utf-16le")):
        assert _hits(b"\0\0" + data.encode(codec) + b"\0\0", text, tool=tool) == [(2, name)]


@pytest.mark.parametrize(("regex", "ignore_case", "said"), [("парол.", True, True), ("парол.", False, False), ("passw.", True, False)])
def test_a_regular_expression_says_what_it_does_not_ignore(tmp_path, regex, ignore_case, said):
    opened = _index(tmp_path, ["a.txt"])
    session = types.SimpleNamespace(index=opened, volume=types.SimpleNamespace(fs_type="ext"), matcher=lambda r: r)
    result = content.run_grep(session, types.SimpleNamespace(regex=[regex], ignore_case=ignore_case, name="none"), lambda *_: None)
    list(result.rows or ())
    assert any("only the case of ASCII letters is ignored" in note for note in result.notes) is said


def test_without_the_option_capitals_differ_and_accents_do_not():
    assert _hits("ПАРОЛЬ".encode(), "пароль", ignore_case=False) == [] and _hits("CAFÉ".encode(), "café", ignore_case=False) == []
    assert _hits(NFD("café").encode(), "café", ignore_case=False) == _hits("café".encode(), NFD("café"), ignore_case=False) == [(0, "utf-8")]
    assert _hits(b"cafe", "café") == _hits("cafè".encode(), "café") == []


def test_a_form_that_is_longer_is_found_across_two_pieces():
    data = b"-" * 200 + NFD("ééé").encode() + b"-" * 200
    for cut in range(195, 215):
        regex, names, overlap = grep.compile_search(["ééé"], [], [], False)
        assert [hit["offset"] for hit in grep.search([data[:cut], data[cut:]], regex, names, overlap)] == [200], cut


def test_an_export_says_that_only_the_form_of_an_accent_differs(tmp_path):
    from cdexp import files

    composed, decomposed = "/a/caf\u00e9.txt", "/a/cafe\u0301.txt"
    taken = {tmp_path / composed[1:]: composed}
    said = files._clash_reason(tmp_path / decomposed[1:], decomposed, taken)
    assert said == f"renamed: {composed} has the same name with its accents stored in another form (the output folder does not tell the two apart)"
    assert "already in the output folder" in files._clash_reason(tmp_path / "a/cafe.txt", "/a/cafe.txt", taken)
    assert files._clash_reason(tmp_path / "a/CAF\u00c9.txt", "/a/CAF\u00c9.txt", taken).startswith("renamed: case collision with")


BOTH = [("STRASSE", "Straße"), ("straße", "STRASSE"), ("ẞ", "ss"), ("ẞ", "Ss"), ("i\u0307", "İ"), ("İ", "i\u0307"), ("FI", "ﬁ"), ("office", "oﬃce"), ("office", "oﬀice"), ("oﬃce", "ofﬁce"), ("s", "ſ"), ("k", "\u212a"),
        ("\u212b", "Å"), ("Å", "\u212b"), ("σας", "ΣΑΣ"), ("µ", "Μ"), ("é", NFD("É"))]


@pytest.mark.parametrize(("one", "other"), [pair for a, b in BOTH for pair in ((a, b), (b, a))])
def test_what_has_one_key_is_found_from_each_side(tmp_path, one, other):
    """From the engineering review of 2027-01-02: one of two such words was found with the other, and not the other with it."""
    assert textform.key(one) == textform.key(other)
    for codec in ("utf-8", "utf-16-le"):
        regex, _, longest = freesearch.compile_patterns([one], [], True)
        raw = b"\x01\x02" + other.encode(codec) + b"\x03\x04"
        assert (found := regex.search(raw)) and found.start() == 2 and longest >= len(other.encode(codec)) and found.group() in (other.encode(codec), other.encode())
        assert [hit["offset"] for hit in grep.search([raw], *grep.compile_search([one], [], [], True))] == [2]
    opened = _index(tmp_path, [f"x{other}.txt", "other.txt"])
    assert [row["name"] for row in opened.find(f"x{one}.*")] == [f"x{other}.txt"] and opened.other_form(f"/x{one}.txt")["name"] == f"x{other}.txt"
    assert [row["name"] for row in content._selected_files(opened, types.SimpleNamespace(name=f"*{one}.txt"))] == [f"x{other}.txt"]


@pytest.mark.parametrize("sign", ["\u212b", "\u212a", "\u2126", "\uf900", "Å", "é", NFD("é")])
def test_a_sign_finds_itself_with_its_case_kept(sign):
    regex, *_ = freesearch.compile_patterns([f"a{sign}b"], [], False)
    assert regex.search(f"a{sign}b".encode()) and not regex.search(f"A{sign}b".encode())


def test_with_the_case_kept_no_other_letter_is_found():
    regex, *_ = freesearch.compile_patterns(["Kiss"], [], False)
    assert regex.search(b"Kiss") and not any(regex.search(text.encode()) for text in ("kiss", "Kiß", "\u212aiss", "Kiſs"))
    regex, *_ = freesearch.compile_patterns(["Å"], [], False)
    assert regex.search("\u212b".encode())         # the same letter to Unicode
    regex, *_ = freesearch.compile_patterns(["é"], [], False)
    assert not regex.search("É".encode()) and not regex.search(b"e")


@pytest.mark.parametrize(("pattern", "name", "found"), [("stra?e", "Straße", True), ("stra??e", "Straße", True), ("stra???e", "Straße", False), ("?", "é", True), ("?", NFD("é"), True), ("??", "ab", True)])
def test_one_sign_of_a_pattern(pattern, name, found):
    assert textform.matches(pattern, name) is found


def test_what_ascii_alone_can_match():
    assert [textform.other_than_ascii(p) for p in ("plain.com", "*.EXE", "k*", "Setup", "é", "*ﬁ*", "off", "FLY", "if")] == [False, False, True, True, True, True, True, True, False]


def test_many_names_of_an_export_that_clash_are_told_apart_at_once(tmp_path, monkeypatch):
    """Each clash looked through every name written before: 20,000 pairs of a crafted image took many minutes."""
    from cdexp import files

    taken, keys = files.Taken({tmp_path / "manifest": "cdexp's own manifest"}), []
    key = textform.key
    for n in range(300):
        taken[tmp_path / f"caf\u00e9{n}"] = f"/caf\u00e9{n}"
    monkeypatch.setattr(textform, "key", lambda text: keys.append(text) or key(text))
    assert "/caf\u00e97 has the same name with its accents stored" in files._clash_reason(tmp_path / "cafe\u03017", "/cafe\u03017", taken)
    taken[tmp_path / "\u00c9T\u00c9"] = "/\u00c9T\u00c9"
    assert "/\u00c9T\u00c9 has the same output name" in files._clash_reason(tmp_path / "e\u0301te\u0301", "/other", taken)           # both at once
    assert "case collision with /caf\u00e98" in files._clash_reason(tmp_path / "CAF\u00c98", "/CAF\u00c98", taken)
    assert "already in the output folder" in files._clash_reason(tmp_path / "cafe7", "/cafe7", taken) and len(keys) < 10
    assert files._clash_reason(tmp_path / "MANIFEST", "/MANIFEST", taken) == "renamed: that output name is cdexp's own manifest's"
