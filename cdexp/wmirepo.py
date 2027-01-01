"""WMI event subscriptions, from the repository where Windows keeps them (`OBJECTS.DATA` in System32\\wbem\\Repository): a filter (an event
to wait for), a consumer (what to start then), and a binding of the two. They need no file of their own and no registry value.

The format is as python-cim describes it (Mandiant's flare-wmi, by Willi Ballenthin) and as cimreader does (Alexis Brignoni), with what
three published images show (Windows XP, 7 and 10). No code is theirs. A page is 8,192 bytes and begins with a table of its records; a
mapping file says which pages are in use. An instance begins with the hash of its class's name: SHA-256, or MD5 on Windows XP.

Read are the filters, the bindings and the five kinds of consumer that Windows brings, by the places that their classes give each
property; they are the same on all three images. Not read is the index (INDEX.BTR), so a record's namespace is not known."""

from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass, field

PAGE = 8192
MAX_PAGES = 1 << 17                 # 1 GiB of OBJECTS.DATA; a Windows 11 laptop has under 50 MiB
MAX_MAP = 16 << 20                  # bytes of one mapping file: 24 for each page
MAX_RECORD = 1 << 20                # bytes of one record: a script can be long
MAX_HELD = 16 << 20                 # characters of their texts in all: of those in use, and as many of those that are not
MAX_RECORDS = 10_000                # the same
AT_ONCE = 128                       # pages read at one time
MAX_ALIKE = 10                      # objects of one name: one for each namespace
NOT_MAPPED = 0x3FFFFFFF

FILTER, BINDING = "__EventFilter", "__FilterToConsumerBinding"
# the properties of each class, in their order: a text (s), a list (a), a number of 1, 2, 4 or 8 bytes, a switch (2)
CONSUMER = "MachineName:s MaximumQueueSize:4 CreatorSID:a Name:s "
CLASSES = {name: [tuple(p.split(":")) for p in text.split()] for name, text in {
    FILTER: "Name:s CreatorSID:a QueryLanguage:s Query:s EventNamespace:s EventAccess:s",
    BINDING: "Filter:s Consumer:s DeliveryQoS:4 DeliverSynchronously:2 MaintainSecurityContext:2 SlowDownProviders:2 CreatorSID:a",
    "CommandLineEventConsumer": CONSUMER + "ExecutablePath:s CommandLineTemplate:s UseDefaultErrorMode:2 CreateNewConsole:2 "
        "CreateNewProcessGroup:2 CreateSeparateWowVdm:2 CreateSharedWowVdm:2 Priority:4 WorkingDirectory:s DesktopName:s WindowTitle:s "
        "XCoordinate:4 YCoordinate:4 XSize:4 YSize:4 XNumCharacters:4 YNumCharacters:4 FillAttribute:4 ShowWindowCommand:4 "
        "ForceOnFeedback:2 ForceOffFeedback:2 RunInteractively:2 KillTimeout:4",
    "ActiveScriptEventConsumer": CONSUMER + "ScriptingEngine:s ScriptText:s ScriptFilename:s KillTimeout:4",
    "NTEventLogEventConsumer": CONSUMER + "UNCServerName:s SourceName:s EventID:4 EventType:4 Category:2 NumberOfInsertionStrings:4 "
        "InsertionStringTemplates:a NameOfRawDataProperty:s NameOfUserSIDProperty:s",
    "LogFileEventConsumer": CONSUMER + "Filename:s Text:s MaximumFileSize:8 IsUnicode:2",
    "SMTPEventConsumer": CONSUMER + "SMTPServer:s Subject:s FromLine:s ReplyToLine:s Message:s ToLine:s CcLine:s BccLine:s HeaderFields:a",
}.items()}
WIDTHS = {"s": 4, "a": 4, "2": 2, "4": 4, "8": 8}
HASHES = {make(name.upper().encode("utf-16-le"), usedforsecurity=False).hexdigest().upper().encode("utf-16-le"): name
          for name in CLASSES for make in (hashlib.sha256, hashlib.md5)}
ANY_HASH = re.compile(b"|".join(re.escape(h) for h in HASHES))
REFERENCE = re.compile(r"(?s)(?:[^\":]*:)?([^\":.=]{1,255})\.[^\"=]{1,255}=\"(.*)\"")


@dataclass
class Thing:
    """One instance: a filter, a consumer or a binding."""
    of: str
    values: dict
    written: int | None                     # nanoseconds since 1970
    sid: str | None
    live: bool                              # in the table of a page that is in use

    @property
    def name(self) -> str:
        return self.values.get("Name") or ""


@dataclass
class Found:
    things: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    whole: bool = True
    mapped: bool = True                     # which pages are in use is known

    def lost(self, text: str) -> None:
        self.whole = False
        if len(self.notes) < 20:
            self.notes.append(text)


def reference(text: str | None) -> tuple[str, str] | None:
    """(class, name) of the object that a binding names: `CLASS.Name="NAME"`, with or without a computer and a namespace before it."""
    got = REFERENCE.fullmatch(text or "")
    return (got[1], re.sub(r"\\(.)", r"\1", got[2], flags=re.DOTALL)) if got else None


def mapping(data: bytes) -> tuple[int, list[int]] | None:
    """(version, the page of the file that each page number is) of a mapping file: of its first mapping, which is OBJECTS.DATA's."""
    if len(data) < 24 or struct.unpack_from("<I", data)[0] != 0xABCD:
        return None
    for head, width in ((24, 24), (16, 4)):             # Windows Vista and later; Windows XP
        version, count = struct.unpack_from("<I", data, 4)[0], struct.unpack_from("<I", data, head - 4)[0]
        end = head + count * width
        if end + 8 > len(data):
            continue
        end += 4 + 4 * struct.unpack_from("<I", data, end)[0]
        if end + 4 <= len(data) and struct.unpack_from("<I", data, end)[0] == 0xDCBA:
            return version, [struct.unpack_from("<I", data, at)[0] & NOT_MAPPED for at in range(head, head + count * width, width)]
    return None


def table(page: bytes) -> dict[int, int]:
    """{where: size} of the records of a page; empty where it does not begin with a table."""
    records = {}
    for at in range(0, len(page) - 15, 16):
        number, where, size, check = struct.unpack_from("<4I", page, at)
        if not (number or where or size or check):
            return records
        if not number or not size or not 0 < where < PAGE:
            break
        records[where] = size
    return {}


def _text(region: bytes, at: int) -> str:
    if region[at] == 0:
        return region[at + 1:region.index(b"\0", at + 1)].decode("latin-1")
    if region[at] != 1:
        raise ValueError("a text of an unknown kind")
    end = at + 1
    while (end := region.index(b"\0\0", end)) - at - 1 & 1:
        end += 1
    return region[at + 1:end].decode("utf-16-le", "replace")


def decode(name: str, data: bytes, live: bool, hashed: int) -> Thing:
    """The instance that `data` begins with; ValueError, IndexError or struct.error where it is not one. `hashed`: bytes of its hash."""
    from .winsys import sid_text

    written, _, _, own, _ = struct.unpack_from("<QQIIB", data, hashed)
    at = hashed + 25
    properties = CLASSES[name]
    states = data[at:at + (2 * len(properties) + 7) // 8]
    at += len(states)
    slots = {}
    for i, (label, kind) in enumerate(properties):
        raw = int.from_bytes(data[at:at + WIDTHS[kind]], "little")
        at += WIDTHS[kind]
        if kind in "sa" and states[i // 4] >> 2 * (i % 4) & 3 == 0:         # set, and not the class's own default
            slots[label] = raw, kind
    at += max(4, struct.unpack_from("<I", data, at)[0])                     # its qualifiers
    if data[at] != 1:
        raise ValueError("it has properties of its own, which are not read")
    size = struct.unpack_from("<I", data, at + 1)[0] & 0x7FFFFFFF
    region = data[at + 5:at + 5 + size]
    if len(region) != size:
        raise ValueError("it is cut short")
    if _text(region, own).lower() != name.lower():
        raise ValueError("it is of another class")
    values, sid = {}, None
    for label, (raw, kind) in slots.items():
        if kind == "s":
            values[label] = _text(region, raw)
        elif label == "CreatorSID":
            count = struct.unpack_from("<I", region, raw)[0]
            got = sid_text(region[raw + 4:raw + 4 + min(count, 68)])
            sid = got[0] if got else None
    return Thing(name, values, (written - 116444736000000000) * 100 if written else None, sid, live)


def read(source, size: int, maps: list[tuple[str, bytes]]) -> Found:
    """The filters, consumers and bindings of an OBJECTS.DATA. `maps`: (name, contents) of its mapping files, of which the newest counts."""
    found = Found()
    good = [(got[0], name, got[1]) for name, data in maps if (got := mapping(data))]
    for name, data in maps:
        if name not in [n for _, n, _ in good]:
            found.lost(f"{name}: not read: it is not a whole mapping file")
    pages = max(good)[2] if good else []
    numbers = {page: number for number, page in enumerate(pages) if page != NOT_MAPPED}
    found.mapped = bool(good)
    if size > MAX_PAGES * PAGE:
        found.lost(f"not read: what is after its first {MAX_PAGES * PAGE >> 20} MiB")
    held, count, chunk = {True: 0, False: 0}, {True: 0, False: 0}, b""        # what is no longer in use must not push out what is
    for at in range(min(size // PAGE, MAX_PAGES)):
        if at % AT_ONCE == 0:
            source.seek(at * PAGE)
            chunk = source.read(AT_ONCE * PAGE)
        page = chunk[at % AT_ONCE * PAGE:][:PAGE]
        records = None
        for hit in ANY_HASH.finditer(page):
            if records is None:
                records = table(page)
            where = hit.start()
            live = where in records and (at in numbers or not good)
            length = records.get(where, PAGE - where)
            name = HASHES[hit[0]]
            if length > MAX_RECORD or held[live] >= MAX_HELD or count[live] >= MAX_RECORDS:
                found.lost(f"not read: {name} at byte {at * PAGE + where}: of {length} bytes, or after more of them than cdexp reads")
                continue
            count[live] += 1
            data = page[where:where + length]
            try:
                number = numbers.get(at)
                while len(data) < length:               # the rest is in the pages whose numbers follow
                    number = None if number is None else number + 1
                    if number is None or number >= len(pages) or pages[number] == NOT_MAPPED:
                        raise ValueError("the pages with the rest of it are not known")
                    source.seek(pages[number] * PAGE)
                    more = source.read(min(PAGE, length - len(data)))
                    if not more:
                        raise ValueError("the file ends before it does")
                    data += more
                thing = decode(name, data, live, len(hit[0]))
                held[live] += sum(map(len, thing.values.values()))      # as held: several properties can have one place
                found.things.append(thing)
            except (ValueError, IndexError, struct.error) as exc:
                if live:                                # what is left of a deleted one is often not whole
                    found.lost(f"not read: {name} at byte {at * PAGE + where}: {exc}")
    return found


def subscriptions(found: Found):
    """(consumer or None, binding or None, filter or None, what is to be said of it) for each thing that an event starts: of each binding
    in use; then of each consumer that no binding names; then of those that are in the file and no longer in use."""
    def named(live: bool) -> dict:
        names: dict = {}
        for thing in found.things:
            if thing.live == live and thing.of != BINDING:
                names.setdefault((thing.of.lower(), thing.name.lower()), []).append(thing)
        return names

    def put(values: dict) -> tuple:
        return tuple(sorted(values.items()))

    now, before = named(True), named(False)
    used = set()
    filters_of: dict = {}               # of each consumer, by all the bindings: the names of its filters
    for binding in found.things:
        of = reference(binding.values.get("Consumer")) if binding.of == BINDING else None
        if of and (by := reference(binding.values.get("Filter"))):
            filters_of.setdefault((of[0].lower(), of[1].lower()), {})[by[0].lower(), by[1].lower()] = None
    for binding in found.things:
        if binding.of != BINDING or not binding.live:
            continue
        said = []
        of, by = reference(binding.values.get("Consumer")), reference(binding.values.get("Filter"))
        key = (of[0].lower(), of[1].lower()) if of else None
        consumers, filters = now.get(key, []), now.get((by[0].lower(), by[1].lower()), []) if by else []
        used.add(key)
        if len(consumers) > 1 or len(filters) > 1:
            said.append(f"{max(len(consumers), 1)} consumers and {max(len(filters), 1)} filters have these names, in different namespaces: "
                        "which of them the binding means is not known")
        if not filters:
            said.append("its filter is not in the repository, or not read: when it starts is not known")
        if not consumers:
            said.append("its consumer is of a kind that is not read" if of and of[0].lower() not in {c.lower() for c in CLASSES}
                        else "its consumer is not in the repository, or not read")
        for consumer in consumers[:MAX_ALIKE] or [None]:
            yield consumer, binding, filters[:MAX_ALIKE], said
    for key, things in now.items():
        if key[0] != FILTER.lower() and key not in used:
            for consumer in things[:MAX_ALIKE]:
                yield consumer, None, [], ["no binding names it: as it is, nothing starts it"]
    for key, things in before.items():
        if key[0] == FILTER.lower():
            continue
        forms = {put(t.values) for t in now.get(key, [])}
        filters = [t for by in [*filters_of.get(key, ())][:MAX_ALIKE] for t in (now.get(by) or before.get(by, []))[:MAX_ALIKE]]
        for consumer in things:
            if put(consumer.values) in forms:
                continue                        # an older copy of one that is listed
            forms.add(put(consumer.values))
            yield consumer, None, filters[:MAX_ALIKE], ["no longer in use: from a part of the repository that Windows has freed"
                                                        + (", and its consumer of this name has other values now" if key in now else "")]
