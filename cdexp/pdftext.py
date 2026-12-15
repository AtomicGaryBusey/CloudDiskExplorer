"""A PDF's text, for doc-meta's text_preview: the strings its pages' content streams show ([ISO 32000-1] 9.4.3: Tj,
TJ, ' and "), in page order, decoded through each font's ToUnicode CMap (9.10.3) where it has one, else as
single-byte text (WinAnsiEncoding, or MacRomanEncoding where the font says so). The MCP server's round r1203: a PDF
gave its metadata and no text.

What is not read, and said in text_note where it leaves no text: a font of two-byte codes (Type0) with no ToUnicode
map (its codes are glyph numbers, which name no character), content streams under a filter other than FlateDecode,
form XObjects past MAX_FORM_DEPTH deep, and encrypted documents. Form XObjects a page draws (Do) are read with their
own resources, each once per page. A simple font's /Differences are not applied: a glyph
renamed there reads as its standard code's character.

Everything is bounded: pages walked (MAX_PAGES, each node once), objects parsed (MAX_DEPTH deep), bytes inflated
(the caller's budget, and MAX_CONTENT per stream), CMap entries (MAX_CMAP), and reading stops once `want`
characters are found.
"""

from __future__ import annotations

import hashlib
import re
import zlib

MAX_PAGES = 10_000
MAX_DEPTH = 32
MAX_CONTENT = 8 << 20           # bytes one content stream may inflate to
MAX_CMAP = 65_536               # code -> text entries in one font's map
MAX_STRING = 64 << 10           # bytes of one string kept
MAX_TOKENS = 2_000_000          # content-stream tokens read in all
MAX_FORM_DEPTH = 8              # form XObjects inside form XObjects
MAX_CONTENTS = 1_000            # content streams one page lists (each once)
MAX_MAPPED = 64                 # characters one code may map to (a ligature's few, in practice)
MAX_CODE = 4                    # bytes in one CMap code (9.7.6.2: one to four)
MAX_CMAP_TOTAL = 1_000_000      # CMap entries looked at in one document, all its fonts' maps together
MAX_FONTS = 1_000               # distinct fonts read in one document
MAX_FORMS = 10_000              # form XObjects read in all

WHITE = b" \t\r\n\f\x00"
DELIMS = b"()<>[]{}/%"


class Ref(tuple):
    """An indirect reference, (number, generation)."""


class Name(str):
    """A name object (/Font), without its slash."""


class Op(str):
    """A content-stream operator (Tj, BT, ...)."""


def _skip(data: bytes, i: int) -> int:
    while i < len(data):
        c = data[i]
        if c in WHITE:
            i += 1
        elif c == 0x25:                                    # % comment, to the end of its line
            while i < len(data) and data[i] not in b"\r\n":
                i += 1
        else:
            break
    return i


def _literal(data: bytes, i: int) -> tuple[bytes, int]:
    """A literal string from just after its '(': its bytes (escapes undone, at most MAX_STRING kept) and where it ends;
    the end is always found, however long the string."""
    out, depth = bytearray(), 1
    escapes = {0x6E: 0x0A, 0x72: 0x0D, 0x74: 0x09, 0x62: 0x08, 0x66: 0x0C}
    while i < len(data):
        c = data[i]
        if c == 0x5C and i + 1 < len(data):
            n = data[i + 1]
            if n in escapes:
                value, i = escapes[n], i + 2
            elif 0x30 <= n <= 0x37:
                j = i + 1
                while j < len(data) and j < i + 4 and 0x30 <= data[j] <= 0x37:
                    j += 1
                value, i = int(data[i + 1:j], 8) & 0xFF, j
            elif n in (0x0A, 0x0D):                        # a line continued
                i += 2 + (n == 0x0D and data[i + 2:i + 3] == b"\n")
                continue
            else:
                value, i = n, i + 2
            if len(out) < MAX_STRING:
                out.append(value)
            continue
        if c == 0x28:
            depth += 1
        elif c == 0x29:
            depth -= 1
            if depth == 0:
                return bytes(out), i + 1
        if len(out) < MAX_STRING:
            out.append(c)
        i += 1
    return bytes(out), i


def _hex(data: bytes, i: int) -> tuple[bytes, int]:
    end = data.find(b">", i)
    end = len(data) if end < 0 else end
    digits = re.sub(rb"[^0-9A-Fa-f]", b"", data[i:end][:2 * MAX_STRING])
    if len(digits) % 2:
        digits += b"0"
    return bytes.fromhex(digits.decode()), end + 1


def _token(data: bytes, i: int):
    """The next token from i: (value, end), the value one of bytes (a string), Name, int or float, a marker
    ("<<", ">>", "[", "]") as str, or an Op; (None, len) at the end."""
    i = _skip(data, i)
    if i >= len(data):
        return None, i
    c = data[i]
    if c == 0x28:
        return _literal(data, i + 1)
    if data.startswith(b"<<", i):
        return "<<", i + 2
    if data.startswith(b">>", i):
        return ">>", i + 2
    if c == 0x3C:
        return _hex(data, i + 1)
    if c in b"[]{}":
        return chr(c), i + 1
    if c == 0x2F:                                          # /Name, with #xx escapes
        j = i + 1
        while j < len(data) and data[j] not in WHITE and data[j] not in DELIMS:
            j += 1
        raw = re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), data[i + 1:j])
        return Name(raw.decode("latin-1")), j
    j = i
    while j < len(data) and data[j] not in WHITE and data[j] not in DELIMS:
        j += 1
    if j == i:                                             # a stray delimiter: ) > }
        return Op(chr(c)), i + 1
    word = data[i:j]
    if re.fullmatch(rb"[+-]?(\d+\.?\d*|\.\d+)", word):
        return (float(word) if b"." in word else int(word)), j
    return Op(word.decode("latin-1")), j


def parse(data: bytes, i: int = 0, depth: int = 0):
    """One object from i: (value, end). Dictionaries are dicts keyed by name, arrays lists, `N G R` a Ref."""
    value, i = _token(data, i)
    if depth > MAX_DEPTH:
        return None, len(data)
    if value == "<<":
        out = {}
        while True:
            key, i = parse(data, i, depth + 1)
            if key is None or key == ">>" or not isinstance(key, Name):
                return out, i
            item, i = parse(data, i, depth + 1)
            if item == ">>":
                return out, i
            out[str(key)] = item
    if value == "[":
        out = []
        while True:
            item, i = parse(data, i, depth + 1)
            if item is None or item == "]":
                return out, i
            out.append(item)
    if isinstance(value, int) and not isinstance(value, bool):
        second, j = _token(data, i)
        if isinstance(second, int):
            third, k = _token(data, j)
            if third == "R":
                return Ref((value, second)), k
    return value, i


def _resolve(value, body_of, depth: int = 0):
    """A Ref followed to its object (a few hops at most); anything else as it is."""
    while isinstance(value, Ref) and depth < 8:
        body = body_of(tuple(value))
        if body is None:
            return None
        value, _ = parse(body)
        depth += 1
    return value


def _stream(ref, body_of, budget: list, notes: set) -> bytes | None:
    """A stream object's data, inflated when it is FlateDecode; None with the reason in notes otherwise."""
    body = body_of(tuple(ref)) if isinstance(ref, Ref) else None
    if body is None:
        return None
    head, _ = parse(body)
    at = body.find(b"stream")
    if at < 0 or not isinstance(head, dict):
        return None
    start = at + 6
    start += 2 if body[start:start + 2] == b"\r\n" else 1 if body[start:start + 1] in (b"\n", b"\r") else 0
    end = body.rfind(b"endstream")
    raw = body[start:end if end > start else len(body)]
    filters = head.get("Filter")
    filters = [filters] if isinstance(filters, Name) else filters if isinstance(filters, list) else []
    if not filters:
        if budget[0] <= 0:
            notes.add("the inflation budget was used up: later pages' text not read")
            return None
        raw = raw[:min(MAX_CONTENT, budget[0])]
        budget[0] -= len(raw)               # stored streams count too (the commit security review)
        return raw
    if [str(f) for f in filters] != ["FlateDecode"]:
        notes.add("a content stream under " + "+".join(str(f) for f in filters) + " is not read")
        return None
    if budget[0] <= 0:
        notes.add("the inflation budget was used up: later pages' text not read")
        return None
    try:
        out = zlib.decompressobj().decompress(raw, min(MAX_CONTENT, budget[0]))
    except zlib.error:
        notes.add("a content stream did not inflate")
        return None
    budget[0] -= len(out)
    return out


def _cmap(data: bytes, allowance: list | None = None) -> dict:
    """A ToUnicode CMap's code -> text map: bfchar pairs and bfrange runs, codes of one to MAX_CODE bytes. Every
    entry looked at counts, stored or not, against MAX_CMAP and against `allowance` ([entries left], shared by the
    document's fonts), which it draws down (the commit security reviews of c6a82b24 and d9276322)."""
    out: dict = {}
    allowance = allowance if allowance is not None else [MAX_CMAP]
    limit = max(0, min(MAX_CMAP, allowance[0]))
    steps = 0
    try:
        def text(raw: bytes) -> str:
            raw = raw[:2 * MAX_MAPPED]
            return raw.decode("utf-16-be", "replace") if len(raw) % 2 == 0 else raw.decode("latin-1")

        for block in re.findall(rb"beginbfchar(.*?)endbfchar", data, re.S):
            pairs = re.findall(rb"<([0-9A-Fa-f\s]*)>\s*<([0-9A-Fa-f\s]*)>", block)
            for src, dst in pairs[:limit]:
                steps += 1
                if len(out) >= limit or steps > limit:
                    return out
                code = _hex(src + b">", 0)[0]
                # an empty code would match without moving on; a long one makes every decode try long slices
                if code and len(code) <= MAX_CODE:
                    out[code] = text(_hex(dst + b">", 0)[0])
        for block in re.findall(rb"beginbfrange(.*?)endbfrange", data, re.S):
            i = 0
            while len(out) < limit and steps < limit:
                lo, i = _token(block, i)
                hi, i = _token(block, i)
                if not isinstance(lo, bytes) or not isinstance(hi, bytes) or len(lo) != len(hi) or not lo \
                        or len(lo) > MAX_CODE:
                    break
                first, last = int.from_bytes(lo, "big"), int.from_bytes(hi, "big")
                dst, i = parse(block, i)
                count = min(max(0, last - first + 1), limit - len(out), limit - steps)
                if isinstance(dst, list):
                    count = min(count, len(dst))            # past the list, nothing is mapped: not walked
                steps += max(1, count)
                for n in range(count):
                    code = (first + n).to_bytes(len(lo), "big")
                    if isinstance(dst, list):
                        if n < len(dst) and isinstance(dst[n], bytes):
                            out[code] = text(dst[n])
                    elif isinstance(dst, bytes) and dst:
                        # the value counts on, as 9.10.3 says, within its own width (a crafted range past it wraps)
                        value = (int.from_bytes(dst, "big") + n) % (1 << (8 * len(dst)))
                        out[code] = text(value.to_bytes(len(dst), "big"))
        return out
    finally:
        allowance[0] -= steps


class _Font:
    """How one font's string bytes become text."""

    def __init__(self, font, body_of, budget: list, notes: set, shared: dict | None = None):
        self.map, self.widths, self.single, self.unreadable = None, (), "cp1252", False
        font = _resolve(font, body_of)
        if not isinstance(font, dict):
            return
        shared = shared if shared is not None else {"maps": {}, "allowance": [MAX_CMAP_TOTAL]}
        source = font.get("ToUnicode")
        key = tuple(source) if isinstance(source, Ref) else None
        if key is not None and key in shared["maps"]:
            self.map = shared["maps"][key]             # one stream, parsed once for every font naming it
        elif "ToUnicode" in font:
            data = _stream(source, body_of, budget, notes)
            if data:
                if shared["allowance"][0] <= 0:
                    notes.add(f"more than {MAX_CMAP_TOTAL} ToUnicode entries in all: later fonts' maps not read")
                self.map = _cmap(data, shared["allowance"])
                if key is not None:
                    shared["maps"][key] = self.map
        if self.map:
            self.widths = sorted({len(k) for k in self.map})    # 1 to MAX_CODE: _cmap keeps no other
        if not self.map and font.get("Subtype") == "Type0":
            self.unreadable = True                     # two-byte glyph codes, and nothing naming their characters
        encoding = _resolve(font.get("Encoding"), body_of)
        if isinstance(encoding, dict):
            encoding = encoding.get("BaseEncoding")
        if encoding == "MacRomanEncoding":
            self.single = "mac_roman"

    def text(self, raw: bytes) -> str:
        if self.unreadable:
            return ""
        if not self.map:
            return raw.decode(self.single, "replace")
        out, i, size = [], 0, 0
        while i < len(raw) and size < MAX_STRING:
            for width in self.widths:
                code = raw[i:i + width]
                if code in self.map:
                    out.append(self.map[code])
                    size += len(self.map[code])
                    i += width
                    break
            else:                                      # a code the map does not give: said, not dropped
                out.append("\ufffd")
                size += 1
                i += self.widths[0] if self.widths else 1
        return "".join(out)


def _typed(value, depth: int = 0) -> str:
    """An object as text that keeps its type: a name /X and a string (X) differ, as they do to a font."""
    if depth > MAX_DEPTH:
        return "..."
    if isinstance(value, dict):
        return "{" + ",".join(f"{_typed(k, depth + 1)}:{_typed(v, depth + 1)}" for k, v in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ",".join(_typed(v, depth + 1) for v in value) + "]"
    return f"{type(value).__name__}{value!r}"


def _pages(catalog: dict, body_of):
    """(page dictionary, its resources) in page order, each node once, inherited resources passed down."""
    root = _resolve(catalog.get("Pages"), body_of)
    stack = [(root, None, 0)]
    seen: set = set()
    visited = 0
    while stack and visited < MAX_PAGES:
        node, inherited, depth = stack.pop()
        if not isinstance(node, dict) or depth > MAX_DEPTH:
            continue
        visited += 1
        resources = node.get("Resources", inherited)
        if node.get("Type") == "Pages" or "Kids" in node:
            kids = node.get("Kids") if isinstance(node.get("Kids"), list) else []
            for kid in reversed(kids):
                if isinstance(kid, Ref) and kid in seen:
                    continue                           # a tree that comes back on itself: each node once
                if isinstance(kid, Ref):
                    seen.add(kid)
                stack.append((_resolve(kid, body_of), resources, depth + 1))
        else:
            yield node, resources


def text(catalog_body: bytes, body_of, budget: list, want: int) -> tuple[str | None, list[str]]:
    """The document's text, as far as `want` characters (a little more), and notes on what was not read."""
    notes: set = set()
    catalog, _ = parse(catalog_body)
    if not isinstance(catalog, dict):
        return None, ["the catalog could not be read"]
    out: list[str] = []
    fonts: dict = {}

    def newline():
        if out and not out[-1].endswith("\n"):
            out.append("\n")

    state = {"length": 0, "tokens": 0, "unreadable": 0, "forms": 0}
    shared = {"maps": {}, "allowance": [MAX_CMAP_TOTAL]}     # ToUnicode maps by stream, and the work left for them

    def font_of(font_dict: dict, name: str, keys: dict):
        """A font by the resource name a content stream gives it, cached by its object (a name means a different
        font on another page or in another form)."""
        value = font_dict.get(name)
        # an inline font by what it says, not the id() of the dict holding it: that dict is freed after its page or
        # form, and an id can be reused for a later one's, which would then decode with this font's map (the
        # engineering review's D-405). Two identical inline fonts decode the same, so sharing one is right
        if name not in keys:    # worked out once per name in a content stream, not at each Tf (our commit review)
            keys[name] = tuple(value) if isinstance(value, Ref) else \
                ("inline", hashlib.sha256(_typed(value).encode("utf-8", "replace")).hexdigest())
        key = keys[name]
        if key not in fonts:
            if len(fonts) >= MAX_FONTS:
                notes.add(f"more than {MAX_FONTS} fonts: the text of the rest is not read")
                blank = _Font(None, body_of, budget, notes)
                blank.unreadable = True
                return blank
            fonts[key] = _Font(value, body_of, budget, notes, shared)
            state["unreadable"] += fonts[key].unreadable
        return fonts[key]

    def show(piece: str):
        out.append(piece)
        state["length"] += len(piece)

    def run(data: bytes, resources, depth: int, forms_here: set):
        """One content stream's text; a form XObject it draws (Do) is read in turn, with its own resources, at most
        MAX_FORM_DEPTH deep and each form once per page."""
        resources = _resolve(resources, body_of)
        resources = resources if isinstance(resources, dict) else {}
        font_dict = _resolve(resources.get("Font"), body_of)
        font_dict = font_dict if isinstance(font_dict, dict) else {}
        keys: dict = {}         # this stream's font names to their cache keys
        font = None
        operands: list = []
        i = 0
        while i < len(data) and state["length"] < want and state["tokens"] < MAX_TOKENS:
            value, i = parse(data, i)
            state["tokens"] += 1
            if value is None:
                break
            if not isinstance(value, Op):
                operands.append(value)
                if len(operands) > 64:
                    del operands[0]
                continue
            op = str(value)
            if op == "ID":                             # an inline image's data, to its EI
                end = re.compile(rb"\sEI(?=[\s]|$)").search(data, i)
                i = end.end() if end else len(data)
            elif op == "Tf" and len(operands) >= 2 and isinstance(operands[-2], Name):
                font = font_of(font_dict, str(operands[-2]), keys)
            elif op in ("Tj", "'", '"') and operands and isinstance(operands[-1], bytes):
                if op != "Tj":
                    newline()
                show(font.text(operands[-1]) if font else operands[-1].decode("cp1252", "replace"))
            elif op == "TJ" and operands and isinstance(operands[-1], list):
                for item in operands[-1]:
                    if isinstance(item, bytes):
                        show(font.text(item) if font else item.decode("cp1252", "replace"))
                    elif isinstance(item, (int, float)) and item < -250:
                        out.append(" ")                # a gap wider than a quarter of the font size: a word space
            elif op in ("Td", "TD") and len(operands) >= 2 and operands[-1] not in (0, 0.0):
                newline()
            elif op in ("T*", "ET"):
                newline()
            elif op == "Do" and operands and isinstance(operands[-1], Name):
                xobjects = _resolve(resources.get("XObject"), body_of)
                ref = xobjects.get(str(operands[-1])) if isinstance(xobjects, dict) else None
                if not isinstance(ref, Ref) or tuple(ref) in forms_here:
                    pass                               # inline, unknown, or already read on this page
                elif depth >= MAX_FORM_DEPTH or state["forms"] >= MAX_FORMS:
                    notes.add(f"form XObjects past {MAX_FORM_DEPTH} deep or {MAX_FORMS} in all are not read")
                else:
                    forms_here.add(tuple(ref))
                    body = body_of(tuple(ref))
                    head = parse(body)[0] if body is not None else None
                    if isinstance(head, dict) and head.get("Subtype") == "Form":
                        state["forms"] += 1
                        form = _stream(ref, body_of, budget, notes)
                        if form:
                            run(form, head.get("Resources", resources), depth + 1, forms_here)
            operands = []

    for page, resources in _pages(catalog, body_of):
        if state["length"] >= want:
            break
        contents = page.get("Contents")
        if isinstance(contents, Ref):                  # one stream, or an array object of them
            body = body_of(tuple(contents))
            head = parse(body)[0] if body is not None else None
            refs = head if isinstance(head, list) else [contents]
        else:
            refs = contents if isinstance(contents, list) else []
        # each stream once, and at most MAX_CONTENTS (the commit security review: one stream listed thousands of
        # times was joined thousands of times)
        refs = list(dict.fromkeys(tuple(r) for r in refs if isinstance(r, Ref)))
        if len(refs) > MAX_CONTENTS:
            notes.add(f"a page lists more than {MAX_CONTENTS} content streams: the first {MAX_CONTENTS} read")
            refs = refs[:MAX_CONTENTS]
        run(b"\n".join(d for d in (_stream(Ref(r), body_of, budget, notes) for r in refs) if d), resources, 0,
            set())
        newline()
    tokens, unreadable_fonts = state["tokens"], state["unreadable"]
    if tokens >= MAX_TOKENS:
        notes.add(f"more than {MAX_TOKENS} content tokens: the rest not read")
    if unreadable_fonts:
        notes.add(f"{unreadable_fonts} font(s) of two-byte codes with no ToUnicode map: their text is not read")
    joined = "".join(out).strip()
    return joined or None, sorted(notes)
