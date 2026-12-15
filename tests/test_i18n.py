"""Names in every script, built into a zip at test time (the owner's goal, 2026-12-14: forensic work meets every
script, emoji explicitly). The 36 names are the Windows x64 session's set from its Unicode check of stable-20261214b:
accents, scripts left to right and right to left, CJK (Ext-B too), Korean and "cafe" in NFC and NFD side by side,
math and fullwidth forms, combining marks, a bidi override and invisible characters, emoji of every construction, and
names Windows refuses. Each is written with escapes, since NFD forms and invisible characters do not survive a
copy and paste. Every name lists, is found and exports with its own content on every platform."""

import contextlib
import io
import unicodedata
import zipfile

import pytest

from cdexp import cli

N = unicodedata.normalize
NAMES = {
    "latin": "\u00c5ngstr\u00f6m na\u00efve fa\u00e7ade.txt",
    "eszett": "Stra\u00dfe.txt",
    "turkish": "\u0130stanbul \u0131.txt",
    "greek": "\u0395\u03bb\u03bb\u03b7\u03bd\u03b9\u03ba\u03ac.txt",
    "cyrillic": "\u041f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440.txt",
    "arabic": "\u0645\u0631\u062d\u0628\u0627 \u0628\u0627\u0644\u0639\u0627\u0644\u0645.txt",
    "hebrew": "\u05e9\u05dc\u05d5\u05dd \u05e2\u05d5\u05dc\u05dd.txt",
    "devanagari": "\u0928\u092e\u0938\u094d\u0924\u0947 \u0926\u0941\u0928\u093f\u092f\u093e.txt",
    "thai": "\u0e2a\u0e27\u0e31\u0e2a\u0e14\u0e35\u0e0a\u0e32\u0e27\u0e42\u0e25\u0e01.txt",
    "chinese_s": "\u4e2d\u6587\u6587\u4ef6.txt",
    "chinese_t": "\u7e41\u9ad4\u4e2d\u6587.txt",
    "japanese": "\u65e5\u672c\u8a9e\u30d5\u30a1\u30a4\u30eb.txt",
    "halfwidth": "\uff8a\uff9d\uff76\uff78\uff76\uff85.txt",
    "korean": "\ud55c\uad6d\uc5b4 \ud30c\uc77c.txt",
    "korean_nfd": N("NFD", "\ud55c\uad6d\uc5b4") + " NFD.txt",
    "cafe_nfc": "caf\u00e9.txt",
    "cafe_nfd": "cafe\u0301.txt",
    "cjk_ext_b": "\U0002070e\U00020731.txt",
    "math": "\U0001d573\U0001d58a\U0001d591\U0001d591\U0001d594.txt",
    "fullwidth": "\uff26\uff35\uff2c\uff2c\uff0etxt",
    "zalgo": "Z\u0334\u0322a\u0335l\u0337g\u0338o.txt",
    "rlo_spoof": "invoice\u202etxt.exe",
    "zwsp": "zero\u200bwidth.txt",
    "bom_in_name": "\ufeffbom.txt",
    "emoji": "\U0001f642 smile.txt",
    "zwj": "family \U0001f468\u200d\U0001f469\u200d\U0001f467.txt",
    "flag": "flag \U0001f1fa\U0001f1e6.txt",
    "skin": "wave \U0001f44b\U0001f3ff.txt",
    "keycap": "1\ufe0f\u20e3 keycap.txt",
    "emoji15": "shaking \U0001fae8.txt",
    "rainbow_flag": "\U0001f3f3\ufe0f\u200d\U0001f308.txt",
    "win_illegal": "a:b?c*d<e>f|g.txt",
    "trailing_dot": "trailing dot.",
    "reserved": "CON.txt",
    "long_cjk": "\u957f" * 80 + ".txt",
    "long_emoji": "\U0001f600" * 60 + ".txt",
}
NESTED = "\u6587\u4ef6\u5939 \U0001f4c1/\u5d4c\u5957 \U0001f680.txt"


@pytest.fixture()
def names_zip(tmp_path):
    path = tmp_path / "names.zip"
    with zipfile.ZipFile(path, "w") as z:      # Python sets the UTF-8 flag on each member
        for key, name in NAMES.items():
            z.writestr(name, f"{key}: {name}\n")
        z.writestr(NESTED, "nested\n")
    return path


def _run(*argv) -> str:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        cli.main(list(argv))
    return out.getvalue()


def test_the_names_are_what_they_say():
    # the set itself: the pairs that must differ do, and nothing was normalised on the way in
    assert NAMES["cafe_nfc"] != NAMES["cafe_nfd"] and unicodedata.normalize("NFC", NAMES["cafe_nfd"]) == NAMES["cafe_nfc"]
    assert NAMES["korean_nfd"] != unicodedata.normalize("NFC", NAMES["korean_nfd"])
    assert "\u202e" in NAMES["rlo_spoof"] and "\u200b" in NAMES["zwsp"] and NAMES["bom_in_name"][0] == "\ufeff"
    assert len(NAMES) == 36 and len(NAMES["long_cjk"].encode("utf-8")) == 244


def test_every_name_is_listed_and_found_as_cdexp_shows_it(names_zip):
    found = _run("find", str(names_zip), "*")
    listed = _run("ls", str(names_zip), "/")
    for key, name in NAMES.items():
        assert cli._shown("/" + name, path=True) in found, key
        assert cli._shown(name) in listed, key
    assert cli._shown("/" + NESTED, path=True) in found
    # what a terminal cannot be trusted with is escaped, never printed raw: the override and the invisible characters
    assert "\u202e" not in found and "\u200b" not in found and "\ufeff" not in found
    assert "invoice\\u202etxt.exe" in found


def test_every_name_reads_back_its_own_contents(names_zip, capsysbinary):
    for key, name in NAMES.items():
        cli.main(["cat", str(names_zip), "/" + name])
        assert capsysbinary.readouterr().out == f"{key}: {name}\n".encode("utf-8"), key


def test_every_name_exports_with_its_own_contents(names_zip, tmp_path):
    # where this machine's file system refuses a name or folds two into one (Windows' a:b and CON, NTFS and APFS
    # matching NFC with NFD), cdexp renames the copy and says so; no file is lost and none is overwritten
    out = tmp_path / "out"
    cli.main(["cp", "-r", "-o", str(out), str(names_zip), "/"])
    written = [p for p in out.rglob("*") if p.is_file() and not p.name.startswith("cdexp-manifest")]
    contents = sorted(p.read_text(encoding="utf-8") for p in written)
    assert contents == sorted([f"{key}: {name}\n" for key, name in NAMES.items()] + ["nested\n"])
