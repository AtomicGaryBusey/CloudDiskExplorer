"""Text files of a Linux or Unix system: logs, lists of accounts, settings.

They are UTF-8 today. One line of an older system, or what another computer sent to a server, can be in another character set. A line that is no UTF-8 is
read in the character set of the system's locale, where a file of the system names one other than UTF-8; else each byte that is wrong is given as \\xNN, as
names of files are, so that nothing is lost. It is decided line by line: a log holds lines of many programs.
"""

from __future__ import annotations

import contextvars
import functools
import re

from . import codepages

PLACES = ("/etc/locale.conf", "/etc/default/locale", "/etc/sysconfig/i18n", "/etc/sysconfig/language", "/etc/environment")
SETTING = re.compile(rb"""^[ \t]{0,99}(?:export[ \t]{1,99})?(?:RC_)?(LC_ALL|LC_CTYPE|LANG)=["']?[A-Za-z_]{1,32}\.([A-Za-z0-9_-]{1,32})""", re.MULTILINE)
MAX_SETTINGS = 1 << 20
SAID = "lines that are not UTF-8: "


def _codec(label: str) -> str | None:
    """A codec whose ASCII is ASCII: in no other could a line be told from the next one."""
    found = codepages.codec(label)
    sample = bytes(range(32, 127))
    try:
        return found if found and sample.decode(found) == sample.decode("ascii") else None
    except ValueError:
        return None


def of_volume(volume, disk, index) -> tuple[str, str] | None:
    """(the codec of a system's locale, the file that names it); None where no file of it names one."""
    from . import files

    for path in PLACES:
        for row in index.lookup_all(path):
            if row["deleted"] or row["kind"] != "file" or (row["size"] or 0) > MAX_SETTINGS:
                continue
            try:
                named = dict(SETTING.findall(b"".join(files.stream(volume, disk, row))))
            except Exception:
                continue
            for setting in (b"LC_ALL", b"LC_CTYPE", b"LANG"):
                if setting in named and (codec := _codec(named[setting].decode("ascii"))):
                    return codec, path
    return None


class Reader:
    """`find`: gives of_volume's answer. It is asked at the first line that is no UTF-8."""

    def __init__(self, find=lambda: None):
        self.find, self.lines, self._found = find, 0, ...

    def found(self) -> tuple[str, str] | None:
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
                out.append(line.decode(codec, "backslashreplace"))
        return "\n".join(out)

    def note(self) -> str | None:
        if not self.lines:
            return None
        found = self.found()
        return f"{SAID}{self.lines}, " + (
            f"read as {found[0]}, the character set that {found[1]} names; what another computer sent can have another" if found and found[0] != "utf-8"
            else "each byte of them that is wrong is given as \\xNN; the system names no other character set")

    def tell(self, result) -> None:
        """Say it in an ops.Result: in its summary, `old_lines`, and in a note."""
        if self.lines:
            found = self.found()
            result.summary["old_lines"] = {"lines": self.lines, "encoding": found[0] if found and found[0] != "utf-8" else None, "source": found and found[1]}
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
