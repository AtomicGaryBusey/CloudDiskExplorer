"""Text in a file that an editor does not show (for cdexp/airules.py): an attacker can write an instruction there, and the owner of the file does not see it.

It goes by what is usual. A character without a width is usual where a language or an emoji needs it, after the letter or sign that it belongs to. Each one
that is not there counts, whatever it is. The first form of this had a list of what is suspicious, and two reviews found a way past each of its rules."""

from __future__ import annotations

import codecs
import re
from collections import Counter

HIDDEN = "hidden text: it has characters that an editor does not show"
MANY_ALONE = 32                 # so many of them can be a message with a letter between each two
MANY_CONTROLS = 3               # one backspace is a slip, and hides one letter
MANY_LINES = 3
MANY_CHANGED = 8                # characters that choose another form than the same sign mostly has
MANY_MIXED = 64                 # signs that have a form here and none there: usual texts have some, as \u26a0 from two keyboards
MANY_FORMS = 8                  # different forms of ideographs in one file: a name or a place needs one or two

# All that Unicode calls Default_Ignorable_Code_Point is in this set, in _TAGS or in _TURNS
THIN = ("\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2060-\u2065\u206a-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8"
        "\U0001BCA0-\U0001BCA3\U0001D173-\U0001D17A\U000E0100-\U000E01EF")
_TAGS = "\U000E0000-\U000E00FF\U000E01F0-\U000E0FFF"
_TURNS = "\u202a-\u202e\u2066-\u2069"                   # text that is shown in another order
# the signs that Unicode calls Emoji, and all of the planes of pictures
EMOJI = ("\u203c\u2049\u2122\u2139\u2194-\u2199\u21a9\u21aa\u231a\u231b\u2328\u23cf\u23e9-\u23f3\u23f8-\u23fa\u24c2\u25aa\u25ab\u25b6\u25c0\u25fb-\u25fe\u2600-\u2604\u260e\u2611\u2614\u2615"
         "\u2618\u261d\u2620\u2622\u2623\u2626\u262a\u262e\u262f\u2638-\u263a\u2640\u2642\u2648-\u2653\u265f\u2660\u2663\u2665\u2666\u2668\u267b\u267e\u267f\u2692-\u2697\u2699\u269b\u269c"
         "\u26a0\u26a1\u26a7\u26aa\u26ab\u26b0\u26b1\u26bd\u26be\u26c4\u26c5\u26c8\u26ce\u26cf\u26d1\u26d3\u26d4\u26e9\u26ea\u26f0-\u26f5\u26f7-\u26fa\u26fd\u2702\u2705\u2708-\u270d\u270f"
         "\u2712\u2714\u2716\u271d\u2721\u2728\u2733\u2734\u2744\u2747\u274c\u274e\u2753-\u2755\u2757\u2763\u2764\u2795-\u2797\u27a1\u27b0\u27bf\u2934\u2935\u2b05-\u2b07\u2b1b\u2b1c\u2b50"
         "\u2b55\u3030\u303d\u3297\u3299\U0001F000-\U0001FAFF")
_IDEOGRAPH = "\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\U00020000-\U0003FFFF"
_JOINING = "\u0620-\u06ef\u06fa-\u0dff\u1000-\u109f\u1780-\u17ff\u1820-\u18aa\ufb50-\ufdff\ufe70-\ufefc"     # letters that change with what is beside them
_NO_SPACES = "\u0e00-\u0fff\u1000-\u109f\u1780-\u17ff"                                                    # written without spaces between words
_HYPHENED = "A-Za-z\u00c0-\u024f\u0370-\u052f"
_JAMO = "\u1100-\u115e\u1161-\u11ff\ua960-\ua97c\ud7b0-\ud7fb"
_RTL = re.compile("[\u05d0-\u05ea\u0620-\u064a\u066e-\u06d3\u06fa-\u06ff\u0710-\u08c7\ufb1d-\ufdff\ufe70-\ufefc\U00010800-\U00010FFF\U0001E800-\U0001EEFF]")
_MARKS = re.compile("[\u061c\u200e\u200f]")
# England, Scotland and Wales: the only flags that are written with the characters of hidden text
_FLAG = re.compile("\U0001F3F4(?:" + "|".join("".join(chr(0xE0000 + ord(c)) for c in name) for name in ("gbeng", "gbsct", "gbwls")) + ")\U000E007F")
_JOINED = re.compile(f"(?<=[{EMOJI}])\ufe0f\u200d(?=[{EMOJI}])")
_HIDES = re.compile(f"[{_TAGS}]+|[{_TURNS}]+|[{THIN}]{{2,}}")
# an editor shows nothing for them, and a terminal acts on them. Lines can end in \r\n, in \r\r\n by a fault, and a file in the 0x1A of DOS
_CONTROLS = re.compile("[\0-\x08\x0b\x0e-\x19\x1b-\x1f\x7f-\x84\x86-\x9f\ufff9-\ufffb]+|\x1a(?!\\Z)|(?<!\r)\r++(?!\n)")
_ACTS = re.compile("[\0\x1a\x1b\x9b\r\ufff9-\ufffb]")         # one is enough to hide what comes after it
_USUAL = re.compile(f"(?=[{THIN}])(?:" + "|".join((
    f"(?<=[{EMOJI}\u00a9\u00ae])[\ufe0e\ufe0f]", "(?<=[0-9#*])\ufe0f(?=\u20e3)", f"(?<=[{EMOJI}])\u200d(?=[{EMOJI}])",
    f"(?<=[{_JOINING}])[\u200c\u200d]", f"(?<=[{_NO_SPACES}])\u200b", f"(?<=[{_HYPHENED}]{{2}})\u00ad(?=[{_HYPHENED}]{{2}})",
    "(?<=[\u1800-\u180a\u1810-\u18af])[\u180b-\u180f]", f"(?<=[\u1000-\u109f\u2200-\u22ff{_IDEOGRAPH}])[\ufe00-\ufe02]", f"(?<=[{_IDEOGRAPH}])[\U000E0100-\U000E01EF]",
    f"(?<=[{_JAMO}])\u1160|\u115f(?=[{_JAMO}])", "(?<=[\u1780-\u17b3\u17b6-\u17ff])[\u17b4\u17b5]", "(?<=[\u0300-\u034e\u0350-\u036f\u0591-\u05ff])\u034f",
    "(?<=[\U0001BC00-\U0001BC9F])[\U0001BCA0-\U0001BCA3]", "(?<=[\U0001D100-\U0001D172\U0001D17B-\U0001D1FF])[\U0001D173-\U0001D17A]")) + ")")
_ALONE = re.compile(f"[{THIN}]|(?<![\U00013000-\U0001345F])[\U00013430-\U0001343F]")
_ANY = re.compile(f"[{THIN}]")
_CHOSEN = re.compile(f"(?<=[{_IDEOGRAPH}])[\U000E0100-\U000E01EF]")
_PAIR = re.compile("([^0-9#*])([\ufe00-\ufe0f\U000E0100-\U000E01EF])", re.S)
_BLANKS = re.compile("[\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u2800]|[\u00a0\u3000]{3,}")


_WORDS = re.compile(rb"[a-z ]{2}")              # usual in a text of single bytes, and in no text of UTF-16
_LETTERS = re.compile(rb"[\xe3-\xef][\x80-\xbf]{2}|[\xd0\xd1][\x80-\xbf]|\xf0[\x80-\xbf]{3}")       # of Chinese, Japanese, Korean and Russian, and emoji, in UTF-8: in UTF-16 these are there by chance alone
_PRINTED = bytes(range(32, 127)) + b"\t\r\n"
_LOW = bytes(n for n in range(32) if n != 10) + b"\x7f"
# the letters of a text in UTF-16 can have these bytes side by side, as in Korean: one or two, and no more
_SAME = bytes(n for n in range(32) if n not in b"\t\n\r") + b"0"         # the second byte of each letter of Greek, Russian and Japanese syllables, among others
_ORDER = re.compile(rb"((?:\x1b\[|\xc2\x9b)(?:[0-?]{1,32}[ -/]?[@-~](?=[\0-\x1a\x1c-\x1f\x7f]*+(?:[ -~\x1b]{3}|[\xc2-\xf4][\x80-\xbf]))|[@-~](?=[\0-\x1a\x1c-\x1f\x7f]*+[ -~\x1b]{6}))|\x1b\][0-9]{1,4};|\x08{3,})")        # for a terminal, with text after it: by chance in a text of UTF-16 almost never
_CHANCE = re.compile(rb"(?:\xc2[\x80-\x9f\xad]|\xcd\x8f|\xd8\x9c|\xef\xbf[\xb9-\xbb])+")


def _beside_block(part: bytes) -> bytes | None:
    """What is left of a part when half or more of it is of letters in UTF-16 from one block whose number is a usual letter in single bytes, and these are taken out: lines
    of a table (25xx), or Chinese of 4Exx. None where it has no such block. A line of one sign, as -----, is none, and "R U L E S" is none.
    A line of signs with two equal bytes, as \u2020 (2020), cannot be told from -----."""
    pairs = len(part) // 2
    (one, n), (other, m) = (Counter(part[first:pairs * 2:2]).most_common(1)[0] for first in (0, 1))
    for first, byte, count in ((0, one, n), (1, other, m)) if one != other else ():
        if count * 2 >= pairs and 32 < byte < 127:
            return b"".join(part[at:at + 2] for at in range(0, len(part), 2) if part[at + first:at + first + 1] != bytes([byte]))
    return None


def _single(part: bytes) -> int:
    """Whether a part of a file is text in UTF-8, and not in UTF-16. In UTF-16 a letter of English has a zero byte, one of Chinese or Korean is mostly
    no UTF-8, and each second byte of Japanese syllables or of Russian is the same: what is between these letters is looked at alone. 2: so clearly that no text in UTF-16 has such a part."""
    if len(part) < 2:               # a whole file of one byte after the mark: no letter of UTF-16, and nothing can be said of it
        return 0
    beside = _beside_block(part)
    if beside is None and (len(_WORDS.findall(part)) * 5 > len(part) or len(_LETTERS.findall(part)) * 8 >= len(part)):
        return 2
    for first in (0, 1):
        byte, n = Counter(part[first::2]).most_common(1)[0]
        if n * 4 >= len(part) and byte in _SAME:
            rest = b"".join(part[at:at + 2] for at in range(0, len(part), 2) if part[at + first:at + first + 1] != bytes([byte]))
            return len(rest) >= 16 and _beside_block(rest) is None and len(rest.translate(None, _PRINTED)) * 6 < len(rest)
    if beside is not None:          # "-=-=-=-= SAFE" is such a block too: then what is beside it is in single bytes
        return 2 if len(beside) >= 16 and _single(beside) == 2 else 0
    wrong = part.decode("utf-8", "replace").count("\ufffd") + part.count(0)
    return 2 if wrong * 20 < len(part) or len(part.translate(None, _PRINTED)) * 6 < len(part) else 0


def decoded(data: bytes) -> tuple[list[str], str | None]:
    """(the text, as UTF-8, and as UTF-16 where it has that mark, a note). Another program can pass over the mark. Many bytes of a text in UTF-16 look
    like control characters, so these are left out of the first reading, and the note says how many. They stay where the mark is a false one: one part
    that is clearly in single bytes shows it for the whole file. In a file with no such part a shorter text of this kind can be missed: the note is there for it."""
    if data[:2] not in (b"\xff\xfe", b"\xfe\xff"):
        # half a letter at the end is left out: the file can be longer than what is looked through
        wrong = [c for c in codecs.getincrementaldecoder("utf-8")("surrogateescape").decode(data) if "\udc80" <= c <= "\udcff"]
        orders = sum(c <= "\udc9f" for c in wrong)
        return [data.decode("utf-8", "replace")], f"{len(wrong)} byte(s) of it are not UTF-8" + (
            f", and {orders} of them are control characters for some old terminals, which are not looked at here" if orders else "") if wrong else None
    try:
        plain = b"\0" not in data and bool(data[2:].decode("utf-8"))
    except UnicodeDecodeError:
        plain = False
    spans = [(True, 2, len(data))] if plain else []
    ends = [*range(66, len(data) - 63, 64), len(data)]          # the last part has the rest: of a short one nothing can be said
    for at, end in () if plain else zip([2, *ends], ends):      # one part of a file can be in single bytes, and the next not
        single = _single(data[at:end])
        if spans and spans[-1][0] == single:
            at = spans.pop()[1]
        spans.append((single, at, end))
    if any(single == 2 for single, _, _ in spans):
        spans = [(1, 2, len(data))]
    parts, out = [], 0
    for single, at, end in spans:
        part = data[at:end]
        if not single:
            high, low = (part[1::2], part[::2]) if data[0] == 0xFF else (part[::2], part[1::2])
            # by the bytes, and not by the characters: half of a pair is none. The other reading has all below U+0100, and U+FE0E and U+FE0F are usual
            out += sum(1 for a, b in zip(high, low) if a and (a in _LOW or b in _LOW) and (a, b) not in ((0xFE, 0x0E), (0xFE, 0x0F)))
            pieces = _ORDER.split(part)             # each second one is such an order, and stays
            for n in range(0, len(pieces), 2):
                piece = pieces[n].translate(None, _LOW)
                out += sum(len(found) // 2 for found in _CHANCE.findall(piece) if len(found) < 6)
                pieces[n] = _CHANCE.sub(lambda m: m[0] if len(m[0]) >= 6 else b"?", piece)
            part = b"".join(pieces)
        parts.append(part)
    note = f"it is in UTF-16: a program that passes over its mark finds {out} more control character(s) in it, which are not looked at here" if out else None
    return [b"".join(parts).decode("utf-8", "replace"), data.decode("utf-16", "replace")], note


def _marks(text: str) -> str:
    """The marks of direction of a line that has letters from right to left, as many as it has such letters, in dots."""
    lines = text.split("\n")
    for at, line in enumerate(lines):
        if _MARKS.search(line):
            lines[at] = _MARKS.sub(".", line, count) if (count := sum(1 for _ in _RTL.finditer(line))) else line
    return "\n".join(lines)


def hidden(text: str) -> tuple[str | None, int | None, str | None]:
    """(the flag, the line of the first hidden text, a note)."""
    text = text.removeprefix("\ufeff")

    def flagged(at: int, what: str):
        return HIDDEN, text.count("\n", 0, at) + 1, f"{what}: read the file, as bytes"

    plain = _JOINED.sub("..", _FLAG.sub(lambda m: "." * len(m[0]), text))
    found = [(m.start(), m.end()) for m in _HIDES.finditer(plain)]
    if found:
        return flagged(found[0][0], f"{sum(end - start for start, end in found)} characters in it are not shown by an editor")
    said, old = [], "\n" not in text and "\r" in text and (text.endswith("\r") or text.count("\r") >= MANY_LINES)        # the lines of an old Mac end in \r alone
    found = [(m.start(), m.end()) for m in _CONTROLS.finditer(text.replace("\r", "\n") if old else text)]
    count = sum(end - start for start, end in found)
    if count >= MANY_CONTROLS or any(_ACTS.search(text, start, end) for start, end in found):
        return flagged(found[0][0], f"{count} control character(s) in it, which an editor does not show and a terminal acts on")
    if count:
        said.append(f"{count} control character(s) in it, which an editor does not show")
    if old:
        said.append("its lines end in a carriage return alone: a terminal shows each over the one before")
    alone = [m.start() for m in _ALONE.finditer(_marks(_USUAL.sub(".", plain)))]
    if len(alone) >= MANY_ALONE:
        return flagged(alone[0], f"{len(alone)} characters in it have no width, each alone")
    chosen = Counter(m[0] for m in _CHOSEN.finditer(plain))
    if len(chosen) > MANY_FORMS:
        return flagged(_CHOSEN.search(plain).start(), f"{chosen.total()} characters in it choose {len(chosen)} different forms of ideographs")
    forms: dict[str, Counter] = {}
    for base, form in _PAIR.findall(plain):
        forms.setdefault(base, Counter())[form] += 1
    changed = {base: its.total() - max(its.values()) for base, its in forms.items() if len(its) > 1}
    if sum(changed.values()) >= MANY_CHANGED:
        return flagged(next(m.start() for m in _PAIR.finditer(plain) if m[1] in changed), f"{sum(changed.values())} characters in it choose another form of a sign than it mostly has there")
    chars = Counter(plain) if forms else {}
    mixed = {base: min(its.total(), chars[base] - its.total()) for base, its in forms.items()}
    if sum(mixed.values()) >= MANY_MIXED:
        return flagged(next(m.start() for m in _PAIR.finditer(plain) if mixed[m[1]]), f"{sum(mixed.values())} of its signs have another form at one place and none at another")
    if alone:
        said.append(f"{len(alone)} character(s) in it without a width, each alone: a text that was copied often has some")
    if usual := sum(1 for _ in _ANY.finditer(text)) - sum(1 for at in alone if _ANY.match(text, at)):
        said.append(f"{usual} character(s) in it have no width or choose the form of a sign, as languages and emoji have them")
    if sum(mixed.values()) >= MANY_CHANGED:
        said.append(f"{sum(mixed.values())} of its signs have such a form at one place and none at another")
    if blanks := sum(1 for _ in _BLANKS.finditer(text)):
        said.append(f"{blanks} blank(s) in it are not usual spaces")
    return None, None, "; ".join(said) or None
