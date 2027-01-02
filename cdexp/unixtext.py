"""Text files of a Linux or Unix system: logs, lists of accounts, settings.

They are UTF-8 today. One line of an older system, or what another computer sent to a server, can be in another character set. A line that is no UTF-8 is
read in the character set of the system's locale, where a file of the system names one other than UTF-8; else each byte that is wrong is given as \\xNN, as
names of files are, so that nothing is lost. It is decided line by line: a log holds lines of many programs.
"""

from __future__ import annotations

import contextvars
import functools
import re
from typing import NamedTuple

from . import codepages

PLACES = ("/etc/locale.conf", "/etc/default/locale", "/etc/sysconfig/i18n", "/etc/sysconfig/language", "/etc/environment")
SETTING = re.compile(rb"""^[ \t]{0,99}(?:export[ \t]{1,99})?(?:RC_)?(LC_ALL|LC_CTYPE|LANG)=(["']?)([^"'\s#;]{0,99})([ \t]?)""", re.MULTILINE)
CHARSET = re.compile(rb"[A-Za-z_]{1,32}\.([A-Za-z0-9_-]{1,32})")
MAX_SETTINGS = 1 << 20
SAID = "lines that are not UTF-8: "


LOCALES = re.compile(r"iso8859[-_][0-9]{1,2}|koi8[-_][rtu]|cp125[0-8]|cp874|kz1048|ptcp154|euc_jp|cp949|gb18030|big5hkscs|utf-8")


def _codec(label: str) -> str | None:
    """The codec of a locale's character set. Of one that no locale has, such as ISO-2022-JP or HZ, a few bytes that someone sent to a server would turn
    the ASCII text behind them in the line into other letters."""
    found = codepages.codec(re.sub(r"(?i)^iso-?8859-?(?=[0-9])", "iso-8859-", label))
    return found if found and LOCALES.fullmatch(found) else None


SYSTEMD_END = re.compile("\r\n\0?|\n\r\0?|\r\0|\n\0|[\n\r\0]")


def systemd_lines(text: str) -> list[str]:
    """The lines of a file as systemd reads its own (read_line): one ends at a newline, a carriage return or a NUL too, and different ones of them that
    follow each other are one end, of which a NUL is the last. Split at newlines alone, "# x\\rExecStart=..." was a comment, and systemd runs it."""
    return SYSTEMD_END.split(text)


def lines(text: str) -> list[str]:
    """The lines of a text file as the programs of a Unix read them. str.splitlines() ends one also at a form feed, U+0085, U+2028 and others, so that what
    someone sent to a server, or a name of an account, made lines of its own."""
    found = text.split("\n")
    return [line.removesuffix("\r") for line in (found if found[-1] else found[:-1])]


class Locale(NamedTuple):
    codec: str                          # of the system's locale
    source: str                         # the file that names it
    basis: str = "system"               # or "copy": perhaps not this system's own word, for the reason in `why`. Then it is a guess
    why: str = ""


def _not_roots(volume, row) -> str:
    """Why the file is perhaps not root's own word, by its owner and mode; "" where it is, or where the file system has neither."""
    from . import cli

    if getattr(volume, "fs_type", None) not in cli.POSIX_MODE_FS:
        return ""
    mode, uid = row["attributes"], cli._ntfs_extra(row).get("uid")
    if uid is None and volume.fs_type == "btrfs":           # its index has the mode only
        try:
            uid = volume.fs.entry(row["ref"]).uid
        except Exception:
            pass
    if uid or (mode or 0) & 0o022:
        return "accounts other than root can change that file"
    return "the owner or the mode of that file is not known" if uid is None or mode is None else ""


def _setting(data: bytes) -> bytes:
    """The name of the locale that a file sets, or b"". The strongest setting that is not empty decides, as in the system: with LC_ALL=C no LANG counts. Of
    one that is set twice the last counts, an empty one too. A quoted blank is a name that no locale has, and not empty."""
    named = {name: value or (b"?" if quote and blank else b"") for name, quote, value, blank in SETTING.findall(data)}
    return next((named[setting] for setting in (b"LC_ALL", b"LC_CTYPE", b"LANG") if named.get(setting)), b"")


def _named(data: bytes) -> str | None:
    """The codec that a file's settings name."""
    found = CHARSET.match(_setting(data))
    return _codec(found[1].decode("ascii")) if found else None


def of_volume(volume, disk, index) -> Locale | None:
    """The character set of a system's locale; None where no file of it names one. A file that only root can write comes before one that others can."""
    from . import files

    guess, other = None, None           # `other`: a file of root's own before this one, whose locale has no such character set
    for path in PLACES:
        for row in index.lookup_all(path):
            if row["deleted"] or row["kind"] != "file" or (row["size"] or 0) > MAX_SETTINGS:
                continue
            try:
                data = b"".join(files.stream(volume, disk, row))
            except Exception:
                continue
            codec, why = _named(data), _not_roots(volume, row)
            if not codec:
                other = other or (path if _setting(data) and not why else None)
                continue
            why = why or (f"{other} sets a locale that names no such character set" if other else "")
            if not why:
                return Locale(codec, path)
            guess = guess or Locale(codec, path, "copy", why)
    return guess


class Reader:
    """`find`: gives of_volume's answer. It is asked at the first line that is no UTF-8."""

    def __init__(self, find=lambda: None, heard=lambda text, codec, basis: text):
        self.find, self.heard, self.lines, self._found = find, heard, 0, ...         # heard: ansi.Page's

    def found(self) -> Locale | None:
        if self._found is ...:
            try:
                self._found = self.find()
            except Exception:
                self._found = None
        return self._found

    def text(self, data: bytes) -> str:
        try:
            return data.decode("utf-8")
        except ValueError:
            pass
        found = self.found()
        codec = found[0] if found else "utf-8"
        out = []
        for line in data.split(b"\n"):
            try:
                out.append(line.decode("utf-8"))
            except ValueError:
                self.lines += 1
                read = line.decode(codec, "backslashreplace")
                out.append(self.heard(read, codec, found.basis) if codec != "utf-8" else read)
        return "\n".join(out)

    def note(self) -> str | None:
        from .cli import _printable

        if not self.lines:
            return None
        found = self.found()
        return f"{SAID}{self.lines}, " + (
            f"read as {found.codec}, which is a guess: {_printable(found.source)} names it, and {found.why}" if found and found.codec != "utf-8" and found.basis != "system"
            else f"read as {found.codec}, the character set that {_printable(found.source)} names; what another computer sent can have another" if found and found.codec != "utf-8"
            else "each byte of them that is wrong is given as \\xNN; the system names no other character set")

    def tell(self, result, of_rows=lambda codec: {}) -> None:
        """Say it in an ops.Result: in its summary, `old_lines`, and in a note."""
        if self.lines:
            found = self.found()
            codec = found[0] if found and found[0] != "utf-8" else None
            result.summary["old_lines"] = {"lines": self.lines, "encoding": codec, "source": found and found[1], **({"basis": found.basis, **of_rows(codec)} if codec else {})}
            result.notes[:] = [*(note for note in result.notes if not note.startswith(SAID)), self.note()]


_reader: contextvars.ContextVar = contextvars.ContextVar("cdexp_unixtext", default=None)


def told(find):
    """`find(volume, disk, index)`, which gives findings with `notes` and may run in no analysis: the first of them has the note on such lines."""
    @functools.wraps(find)
    def finding(volume, disk, index):
        reader = Reader(lambda: of_volume(volume, disk, index))
        token = _reader.set(reader)
        try:
            found = find(volume, disk, index)
        finally:
            _reader.reset(token)
        if (note := reader.note()) and found:
            found[0].setdefault("notes", []).append(note)
        return found
    return finding


def text(data: bytes) -> str:
    """A text file's text, for the analysis, or the function in told(), that runs now."""
    from . import ansi

    try:
        return data.decode("utf-8")
    except ValueError:
        return (_reader.get() or ansi.page().unix).text(data)
