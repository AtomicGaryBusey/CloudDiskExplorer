"""Texts that are not in Unicode and do not say their character set: those that a Windows program wrote in the system's ANSI code page (names in
shortcuts and in the Recycle Bin's INFO2, Outlook Express' lists, strings in event logs and in Internet Explorer's index).

The page is that of the Windows on the same volume, else of the one on another indexed volume of the disk, from its SYSTEM hive, else of a
copy of such a hive (a collection of files has one), which is a guess. It is looked up at the
first text with a letter outside ASCII, so that most runs never read a hive for it. With no such Windows the texts are read as Windows-1252, and the
result says that this is a guess. Either way the page is that of this system: a file that was made on another computer can have another.
"""

from __future__ import annotations

import collections
import contextlib
import contextvars
import json
import re
import types

from . import bounded, codepages, unixtext

META = "code_pages-3"               # a volume's own, kept in its index once found: a hive on a remote disk is a download
GUESS = "cp1252"
PAGES = {874, 932, 936, 949, 950, *range(1250, 1259), 65001}        # those that a Windows can have as its ANSI page: a value that says another is not followed
SURE = ("guessed", "copy", "system", "chosen")      # how certain a character set is, the least first
SAID = "texts that are not in Unicode: "
MAX_WORDS, MAX_WORD = 200_000, 1000         # words of such texts that are held to know the rows that have them, and the letters of one
MAX_LETTERS = 10_000_000                    # the letters of all of them
MAX_DEPTH = 20                              # lists and objects inside a row's value
WORD = re.compile("[0-9A-Za-z_\x80-\U0010ffff]+")


def of_volume(volume, disk, index) -> dict | None:
    """winsys.code_pages of the first Windows on a volume that has an ANSI page, with the hive's path as "source". "basis" is "system" for that
    of the Windows in use. It is "copy" for one in any other folder, which is taken only where there is none: everyone who can write a file can put it there,
    and a Windows.old too, as Windows lets every account make a folder at the top of a volume."""
    from . import timezone, winsys

    try:
        kept = index.meta().get(META)
    except Exception:
        kept = None
    if kept is not None:
        return json.loads(kept) or None
    found, whole = None, True
    for row in timezone.config_hives(index, "system")[0]:
        try:
            pages = winsys.code_pages(timezone.load_hive(volume, disk, index, row)[0])
        except Exception:
            whole = False           # perhaps not given this time: asked again in the next run
            continue
        if pages and pages["ansi"] in PAGES:
            found = {**pages, "source": row["path"], "basis": "system" if timezone.location(row["path"]) == "system" else "copy"}
            break
    if found or whole:
        try:
            index.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (META, json.dumps(found or {})))
            index.db.commit()
        except Exception:
            pass
    return found


def _words(text: str):
    """The words of a text that have a letter outside ASCII."""
    return () if text.isascii() else (word for word in WORD.findall(text) if not word.isascii())


def _texts(value, depth: int = 0, seen: set | None = None):
    """The texts in a row's value, those in lists and objects too. One that stands at many places is looked at once."""
    seen = set() if seen is None else seen
    if isinstance(value, str):
        yield value
    elif isinstance(value, (dict, list, tuple)) and depth < MAX_DEPTH and id(value) not in seen:
        seen.add(id(value))         # (the row holds it all this time)
        for one in value.values() if isinstance(value, dict) else value:
            yield from _texts(one, depth + 1, seen)


_asked: contextvars.ContextVar[Page | None] = contextvars.ContextVar("cdexp_ansi_page", default=None)


class Page:
    """The ANSI page for one run of an analysis, and how many texts were read in it."""

    def __init__(self, sessions):
        self.sessions = [one for one in sessions if hasattr(one, "code_pages")]
        self.texts, self._found = 0, ...
        self.unix = unixtext.Reader(self.sessions[0].locale if len(self.sessions) == 1 and hasattr(self.sessions[0], "locale") else lambda: None, self.heard)
        self.words, self.rows, self.letters = bounded.Table(MAX_WORDS), collections.Counter(), 0
        self.twice = False              # a word was read in two character sets: which of them a row with it has is not known

    def heard(self, text: str, codec: str, basis: str) -> str:
        """`text`, which was read in `codec`. Its words are held, as the rows are made from it in many ways after that."""
        for word in _words(text):
            held = self.words.get(word)
            if held is not None:
                if held != (codec, basis):
                    self.twice = True
                    if SURE.index(basis) < SURE.index(held[1]):         # the less certain one is said
                        self.words[word] = (codec, basis)
            elif len(word) > MAX_WORD or self.letters + len(word) > MAX_LETTERS:
                self.words.full = True
            elif self.words.put(word, (codec, basis)):
                self.letters += len(word)
        return text

    def marked(self, row):
        """A row of the result, with `text_encoding` and `text_encoding_basis` where a word in it was read from such a text in this run."""
        if self.words and isinstance(row, dict) and "text_encoding" not in row:
            for text in _texts(row):
                for word in _words(text):
                    if word in self.words:
                        codec, basis = self.words[word]
                        self.rows[codec] += 1
                        return {**row, "text_encoding": codec, "text_encoding_basis": basis}
        return row

    def of_rows(self, codec: str) -> dict:
        """What a summary says of the rows with such words."""
        return {"rows": self.rows[codec], **({"rows_not_whole": True} if self.words.full or self.twice else {})}

    def found(self) -> dict | None:
        if self._found is ...:
            self._found = None              # (the look-up itself reads no such text)
            if len(self.sessions) == 1:     # of two that are compared, whose text it is is not known here
                self._found = self.sessions[0].code_pages()
        return self._found

    def text(self, raw: bytes) -> str:
        found = self.found()
        self.texts += 1
        codec = codepages.number(found["ansi"]) if found else GUESS
        return self.heard(codepages.text(raw, codec), codec, found["basis"] if found else "guessed")

    def how(self) -> tuple[str, str]:
        """(the codec, where it is from in words)."""
        from .cli import _printable

        found = self.found()
        return (codepages.number(found["ansi"]) if found else GUESS,
                f"the ANSI code page of the Windows of {_printable(found['source'])}; a file from another computer can have another" if found and found["basis"] == "system"
                else f"which is a guess: it is that of the Windows of {_printable(found['source'])}, which can be another computer's" if found and "volume" in found
                else f"which is a guess: it is that of {_printable(found['source'])}, which is not the Windows in use" if found
                else "which is a guess: the code page of a Windows was not found here")

    def tell(self, result) -> None:
        """Say it in an ops.Result: in its summary, `old_texts`, and in a note."""
        self.unix.tell(result, self.of_rows)
        if not self.texts:
            return
        found, (codec, why) = self.found(), self.how()
        result.summary["old_texts"] = {"texts": self.texts, "encoding": codec, "basis": found["basis"] if found else "guessed", "source": found and found["source"], **self.of_rows(codec)}
        result.notes[:] = [*(note for note in result.notes if not note.startswith(SAID)), f"{SAID}{self.texts} read as {codec}, {why}"]


def page() -> Page:
    """That of the analysis that runs now."""
    from . import account

    run = account.current()
    while run is not None:
        if run.page is not None:
            return run.page
        run = run.outer
    return _asked.get() or Page(())


@contextlib.contextmanager
def reading(code_pages):
    """For what runs inside and is no analysis, such as `reg`: `code_pages` gives the pages of its disk (cli.Session.code_pages)."""
    token = _asked.set(Page([types.SimpleNamespace(code_pages=code_pages)]))
    try:
        yield
    finally:
        _asked.reset(token)


def text(raw: bytes) -> str:
    """A text in the system's ANSI code page, for the analysis that runs now."""
    return raw.decode("ascii") if raw.isascii() else page().text(raw)
