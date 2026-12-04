"""Java preferences in the registry (javaprefs.py), decoded as OpenJDK's WindowsPreferences does."""

from cdexp import javaprefs


def test_names_and_values_as_the_program_gave_them():
    assert javaprefs.decode("feeder.ip/Range") == "feeder.ipRange"
    assert javaprefs.decode("/I/P/Scan") == "IPScan" and javaprefs.decode("ipscan") == "ipscan"
    assert javaprefs.decode("a//b\\c") == "a\\b/c"                      # "//" a backslash; a backslash "/"
    assert javaprefs.decode("x/") == "x/" and javaprefs.decode("a/b") == "a/b"   # "/" before no capital: kept
    assert javaprefs.decode("a/u0041") == "a/u0041"                     # the /uXXXX escape is a value's only
    assert javaprefs.decode("/!abc") is None                            # the second encoding: not decoded
    assert javaprefs.decode("192.168.1.1 - 192.168.1.255", value=True) == "192.168.1.1 - 192.168.1.255"
    assert javaprefs.decode("/Range/u00e9 /C:\\x//y", value=True) == "Range\u00e9 C:/x\\y"
    assert javaprefs.decode("cut /u00", value=True) == "cut "           # a cut-off escape ends it, as in Java
    assert javaprefs.decode("/!abc", value=True) == "/!abc"             # values have no second encoding
    assert javaprefs.decode("/uzzzz", value=True) == "/uzzzz"


def test_only_keys_under_javasoft_prefs():
    assert javaprefs.is_prefs_path("Software\\JavaSoft\\Prefs\\ipscan")
    assert javaprefs.is_prefs_path("SOFTWARE/javasoft/prefs") and javaprefs.is_prefs_path("\\Software\\JavaSoft\\Prefs\\")
    assert not javaprefs.is_prefs_path("Software\\JavaSoft\\Java Runtime Environment")
    assert not javaprefs.is_prefs_path("Software\\JavaSoft\\PrefsX\\a")
