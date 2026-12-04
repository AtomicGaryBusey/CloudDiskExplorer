"""Names and values under a Java program's registry preferences (HKCU or HKLM \\Software\\JavaSoft\\Prefs).

java.util.prefs on Windows keeps each preferences node as a key and each preference as a string value, with the names
and values encoded so that upper case survives the registry's own case rule. Decoded as OpenJDK's
WindowsPreferences.toJavaName and toJavaValueString do (src/java.prefs/windows/classes/java/util/prefs/
WindowsPreferences.java, read 2026-12-04):

- "/" and an upper-case letter A to Z: that letter, in upper case (a letter written plain is lower case);
- "//": a backslash; a backslash: "/";
- in a value, "/u" and four hex digits: that character;
- a name beginning "/!" is in the second encoding (Base64 with an alphabet of Java's own, for names with characters
  outside ASCII): not decoded here, and said so.

The MCP server's eval round r1205 (item 10): an agent could not match `feeder.ipRange` against the name as stored,
`feeder.ip/Range`, and guessed at value names.
"""

from __future__ import annotations

PREFS = "\\javasoft\\prefs"
ALT64 = "/!"


def is_prefs_path(path: str) -> bool:
    """Whether a registry key path lies at or below a JavaSoft\\Prefs key."""
    lowered = "\\" + path.replace("/", "\\").strip("\\").lower() + "\\"
    return PREFS + "\\" in lowered


def decode(text: str, value: bool = False) -> str | None:
    """A stored name (or, with `value`, a stored value) as the Java program gave it; None for the second encoding."""
    if not value and text.startswith(ALT64):
        return None
    out, i = [], 0
    while i < len(text):
        ch = text[i]
        if ch == "/":
            after = text[i + 1] if i + 1 < len(text) else ""
            if value and after == "u":
                if len(text) < i + 6:
                    break                       # a cut-off escape ends the value, as in Java
                try:
                    out.append(chr(int(text[i + 2:i + 6], 16)))
                except ValueError:
                    out.append(text[i:i + 6])   # not hex digits: left as stored
                i += 6
                continue
            if "A" <= after <= "Z":
                out.append(after)
                i += 2
                continue
            if after == "/":
                out.append("\\")
                i += 2
                continue
        elif ch == "\\":
            ch = "/"
        out.append(ch)
        i += 1
    return "".join(out)
