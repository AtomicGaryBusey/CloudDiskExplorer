"""Archives as browsable volumes: zip, tar (plain, gzip, bzip2, xz), single gzip/bzip2/xz files, 7z, cab, rar, and
AFF4 logical images (aff4l.py: a zip whose files are described in its information.turtle).

A Zstandard-compressed tar (.tar.zst) or file is read too, with Python 3.14's compression.zstd or the zstandard
package. An archive in a blob (or a local file) opens like a disk image: one volume, "0", whose tree is the archive's
file list. Listing reads only the archive's own index where it has one (zip, 7z, cab: at the end or the
start) and the member headers otherwise (tar, rar), through the same range reads and page cache as disk
images. A member stored without compression is read straight from its bytes; a compressed one is
decompressed from the start of its stream (zip, cab, non-solid rar: the member; 7z: its "folder", which in a
solid archive holds many files; tar.gz: the whole tar, with zlib states kept every 16 MiB so later reads
restart close by).

Member names come from the evidence and may be hostile. They are kept as stored where possible: "/" (and
"\\" for formats written on Windows) separate components, empty and "." components are dropped, a ".."
component is shown as "\\x2E\\x2E" (it never climbs out of the tree), and a leading "/" or drive letter (only
before a separator: "C:/x" or "C:\\x", not "a:b.txt") is kept as a note in the member's details. When the same path is stored more than once, the last copy (the one an
extraction keeps) has the name and earlier copies are named "NAME;1", "NAME;2", ... in archive order.
Directories that have no entry of their own are made up from the paths below them.
"""

from __future__ import annotations

import io
import os
import struct
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..account import NOT_READ
from ..names import mode_text
from ..unread import unanswered
from .stream import ArchiveError, Decompressed

FORMAT_NAMES = {"zip": "zip", "tar": "tar", "gzip": "gzip", "bzip2": "bzip2", "xz": "xz", "zstd": "Zstandard", "7z": "7z",
                "cab": "cabinet (cab)", "wim": "Windows image (WIM)", "rar": "RAR", "aff4l": "AFF4 logical image (AFF4-L)", "ad1": "AD1 logical image (FTK Imager)", "l01": "L01 logical evidence file (EnCase)", "adf": "AmigaDOS volume (ADF, HDF)", "d64": "Commodore disk (D64, D71, D81)"}
IMPLIED_MAX = 64 << 20   # characters of path, over all the directories made up from the paths below them
LINKS_EXTERNAL = 16                 # symlink targets read through bsdtar or 7-Zip for a listing, at most
LINKS_EXTERNAL_ARCHIVE = 64 << 20   # and only from an archive no larger than this
# why an encrypted member is refused whose compression only bsdtar or 7-Zip decompresses: they get no password
UNDER_ENCRYPTION = "under encryption is not decompressed by cdexp: extract it with 7-Zip and its password"


@dataclass
class Member:
    stored: str                    # the name as the archive stores it (decoded)
    kind: str                      # file | dir | symlink | other
    size: int
    ref: int                       # stable key: a header offset or a position in the archive's index
    mtime: int | None = None       # ns since 1970
    atime: int | None = None
    ctime: int | None = None       # metadata change (tar, RAR 5 Unix) or None
    btime: int | None = None       # creation (zip NTFS extra, 7z, RAR)
    link: str | None = None        # symlink target, or the member a hard link names
    hardlink: bool = False
    attributes: int | None = None  # Windows/DOS attributes, when the archive records them
    mode: int | None = None        # Unix mode, when the archive records it
    backslash: bool = False        # "\\" separates components too
    info: dict = field(default_factory=dict)   # what `stat` shows: method, packed size, CRC, owner, ...
    # set by ArchiveFS.entries()
    path: str = ""
    name: str = ""
    deleted: bool = False
    runs: list = field(default_factory=list)


class damage:
    """Turns what a damaged or crafted archive makes the readers trip over into an ArchiveError."""

    def __enter__(self):
        return self

    def __exit__(self, kind, exc, tb):
        if kind is not None and kind is not ArchiveError and issubclass(
                kind, (struct.error, IndexError, KeyError, ValueError, OverflowError, EOFError, UnicodeError,
                       StopIteration, ZeroDivisionError, MemoryError)):
            raise ArchiveError(f"damaged archive ({kind.__name__}: {exc})") from exc
        return False


def room(size: int) -> None:
    """ArchiveError when `size` bytes more, unpacked into the temporary folder, would leave less than files.FREE_RESERVE free
    there, or when what is free cannot be told: an archive's word for a member's size could fill the disk. It is a look, not a
    reservation: what other programs write meanwhile is not counted."""
    import shutil
    import tempfile

    from ..files import FREE_RESERVE

    try:
        free = shutil.disk_usage(tempfile.gettempdir()).free
    except OSError as exc:
        raise ArchiveError(f"unpacking it takes {size} bytes in the temporary folder, and how much is free there cannot be "
                           f"told ({exc})") from exc
    if free < size + FREE_RESERVE:
        raise ArchiveError(f"unpacking it takes {size} bytes in the temporary folder, whose disk has {free} free "
                           f"({FREE_RESERVE} are kept free)")


def dos_time(date: int, time: int) -> int | None:
    """An MS-DOS date and time (local time of the machine that wrote it, no zone) as ns, taken as UTC."""
    try:
        return int(datetime(1980 + (date >> 9), (date >> 5) & 15, date & 31, time >> 11, (time >> 5) & 63,
                            (time & 31) * 2, tzinfo=timezone.utc).timestamp()) * 1_000_000_000
    except ValueError:
        return None


def filetime(value: int) -> int | None:
    return (value - 116444736000000000) * 100 if value else None


def _visible(name: str) -> str:
    """Names decoded with surrogateescape (bytes that are not UTF-8) shown as \\xNN, as for ext."""
    if any("\udc80" <= c <= "\udcff" for c in name):
        return name.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")
    return name


def split_name(stored: str, backslash: bool) -> tuple[list[str], str | None]:
    """Path components of a stored name, and a note when it was absolute or had a drive letter."""
    name = stored.replace("\\", "/") if backslash else stored
    note = None
    if name.startswith("/"):
        note = "stored with an absolute path"
    elif len(name) >= 3 and name[1] == ":" and name[0].isalpha() and name[2] == "/":
        # a drive only before a separator (C:/x, C:\x): "a:b.txt", a name a Unix tool stored, is a name (the owner's
        # choice, 2026-12-14, after Windows x64 saw it listed as /b.txt)
        note = f"stored with drive {name[:2]}"
        name = name[2:]
    parts = []
    for part in name.split("/"):
        if part in ("", "."):
            continue
        parts.append("\\x2E\\x2E" if part == ".." else _visible(part))
    return parts, note


class ArchiveFS:
    """One archive's file list. Subclasses list members (`_scan`) and open them (`_open`)."""

    kind = "archive"
    fs_type = "archive"

    def __init__(self, fh, wrapper: str | None = None):
        self.fh = fh
        self.wrapper = wrapper          # "gzip", "bzip2", "xz" around a tar
        self._members: list[Member] | None = None
        self.name_encoding: str | None = None           # the examiner's, for names that say none
        self._entries: list[Member] | None = None
        self._by_ref: dict[int, Member] = {}
        self._targets: dict[int, Member] | None = None     # link_targets
        self.problems: list[str] = []   # what stopped the listing early, and similar
        self.comment: str | None = None
        self.label = ""
        self.password: str | None = None   # from `cdexp unlock`: decrypts encrypted members
        self.passwords: list[str] = []      # all those given (a password file may hold several)

    # -- what subclasses provide ---------------------------------------------------------------------

    def _scan(self) -> list[Member]:
        raise NotImplementedError

    def _open(self, member: Member):
        raise NotImplementedError

    def _member_at(self, ref: int) -> Member | None:
        """One member from its ref without listing them all (tar, rar); None to use the full list."""
        return None

    def summary(self) -> str:
        return FORMAT_NAMES.get(self.kind, self.kind) + " archive"

    def _read_links(self, links: list[Member]) -> None:
        """Symlink targets (the members' contents) for the listing. One that only bsdtar or 7-Zip decompresses
        costs a run of the tool, which reads the whole archive: only LINKS_EXTERNAL of those, from an archive no
        larger than LINKS_EXTERNAL_ARCHIVE; the others are read when opened."""
        try:
            self.fh.seek(0, io.SEEK_END)
            size = self.fh.tell()
        except Exception:
            size = None
        budget = LINKS_EXTERNAL if size is not None and size <= LINKS_EXTERNAL_ARCHIVE else 0
        for m in links:
            try:
                try:
                    stream = self._open(m, external=False)
                except ArchiveError as exc:
                    if "not decompressed by cdexp itself" not in str(exc):
                        raise
                    if budget <= 0:
                        m.info.setdefault("note", "symlink target not read for the listing (it needs bsdtar or "
                                                  "7-Zip); opening the member reads it")
                        continue
                    budget -= 1
                    stream = self._open(m)
                try:
                    m.link = stream.read(m.size).decode("utf-8", "surrogateescape")
                finally:
                    close = getattr(stream, "close", None)      # an external tool's output is a temporary file:
                    if close is not None:                       # left open, one stayed for each such link read
                        close()
            except Exception as exc:
                if unanswered(exc):
                    m.info.setdefault("note", f"symlink target {NOT_READ}; opening the member reads it")

    # -- the listing -------------------------------------------------------------------------------------

    def members(self) -> list[Member]:
        if self._members is None:
            with damage():
                self._members = self._scan()
                self._name_together(self._members)
            self._by_ref = {m.ref: m for m in self._members}
        return self._members

    def read_names_as(self, encoding: str) -> None:
        """Read the names that say no character set in this one (nameencoding.apply)."""
        self.name_encoding, self._members, self._entries, self._by_ref = encoding, None, None, {}

    def _name_together(self, members: list[Member]) -> None:
        """Names in a character set that the archive does not name (info "_unnamed": their bytes, and the format's own code page), read with one another."""
        from .. import codepages

        unnamed = [m for m in members if "_unnamed" in m.info]
        if self.name_encoding:
            said = f"its name says no character set: read as {self.name_encoding}, which the examiner chose"
            read = [(codepages.text(m.info["_unnamed"][0], self.name_encoding), m.backslash, said, self.name_encoding) for m in unnamed]
        else:
            read = codepages.names([m.info["_unnamed"] for m in unnamed], [m.backslash for m in unnamed])
        for n, m in enumerate(unnamed):                 # `zip` is a module of this package here
            name, ends, said, codec = read[n]
            m.info["_read_as"] = {"text_encoding": codec, "text_encoding_basis": "chosen" if self.name_encoding else "guessed"}
            m.stored, m.backslash = name, ends
            m.info["note"] = f"{m.info['note']}; {said}" if m.info.get("note") else said
            if "_file_size" in m.info and not name.endswith(("/", "\\") if ends else "/"):
                m.kind, m.size = "file", m.info["_file_size"]           # a folder only by its name's end, which was half of a letter

    def entries(self) -> list[Member]:
        """The tree: every member with its path, plus directories implied by paths below them."""
        if self._entries is not None:
            return self._entries
        placed: dict[str, list[Member]] = {}
        order: list[str] = []
        for member in self.members():
            parts, note = split_name(member.stored, member.backslash)
            if note:
                member.info.setdefault("note", note)
            if not parts:
                if member.kind != "dir":
                    member.info.setdefault("note", "stored with an empty name")
                    parts = ["\\x00"]
                else:
                    continue   # "./": the archive root itself
            path = "/" + "/".join(parts)
            member.path, member.name = path, parts[-1]
            if path not in placed:
                placed[path] = []
                order.append(path)
            placed[path].append(member)
        out: list[Member] = []
        dirs = {p for p, ms in placed.items() if any(m.kind == "dir" for m in ms)}
        implied: set[str] = set()
        # Each implied directory is a path string of its own, so one deep path of n components makes n of them,
        # about n * n / 2 bytes in all: a 64 KiB name of 32,000 components would make a gigabyte.
        budget = IMPLIED_MAX
        for path in order:
            parent = path.rsplit("/", 1)[0]
            while parent and parent not in dirs and parent not in implied:
                budget -= len(parent)
                if budget < 0:
                    raise ArchiveError(f"the member paths imply more directories than cdexp lists (their paths "
                                       f"pass {IMPLIED_MAX} characters): paths thousands of components deep?")
                implied.add(parent)
                parent = parent.rsplit("/", 1)[0]
        for path in sorted(implied):
            name = path.rsplit("/", 1)[1]
            placed.setdefault(path, [])
            out.append(Member(stored="", kind="dir", size=0, ref=None, path=path, name=name,
                              info={"note": "no entry of its own in the archive (implied by the paths below it)"}))
        for path in order:
            # a member after the archive's end mark (tar) is no copy an extraction would keep: before the others
            ms = sorted(placed[path], key=lambda m: "_beyond" not in m.info)
            directories = [m for m in ms if m.kind == "dir"]
            others = [m for m in ms if m.kind != "dir"]
            if directories:
                keep = directories[-1]
                if len(directories) > 1:
                    keep.info["copies"] = f"{len(directories)} entries for this directory; the last one is shown"
                out.append(keep)
            is_dir = bool(directories) or path in implied
            for n, member in enumerate(others, 1):
                if is_dir or n < len(others):   # earlier copies, or a file where a directory is too
                    member.name = f"{member.name};{n}"
                    member.path = f"{path};{n}"
                    member.info["copies"] = (f"copy {n} of {len(others)} stored with this path" if not is_dir else
                                             "a directory has the same path")
                elif len(others) > 1:
                    member.info["copies"] = f"the last of {len(others)} stored with this path (the one extraction keeps)"
                out.append(member)
        self._entries = out
        return out

    # -- reading -----------------------------------------------------------------------------------------

    def entry(self, ref: int) -> Member:
        with damage():
            found = self._by_ref.get(ref) if self._members is not None else self._member_at(ref)
        if found is None or ("_unnamed" in found.info and self._members is None):       # its name is read with the others'
            self.members()
            found = self._by_ref.get(ref)
        if found is None:
            raise ArchiveError(f"no member {ref} in the archive")
        return found

    def lookup(self, path: str) -> Member | None:
        """A member by its path in the tree (no index needed)."""
        path = "/" + path.strip("/")
        for member in self.entries():
            if member.path == path:
                return member
        return None

    def open(self, member: Member):
        if member.kind == "dir":
            return io.BytesIO(b"")
        if member.hardlink and member.link is not None and "_holds_data" not in member.info:
            target = self.link_targets().get(member.ref)
            if target is None:
                raise ArchiveError(f"hard link to {member.link!r}, which is not in the archive")
            return self.open(target)
        if member.info.get("encrypted") and (self.password is None or not getattr(self, "decrypts", False)):
            if not getattr(self, "decrypts", False):
                raise ArchiveError(f"encrypted ({member.info['encrypted']}); not decrypted by cdexp")
            raise ArchiveError(f"encrypted ({member.info['encrypted']}): unlock the volume with its password "
                               f"(cdexp unlock -v VOLUME --password-file FILE)")
        with damage():
            return self._open(member)

    def link_targets(self, members: list[Member] | None = None) -> dict[int, Member]:
        """The member each hard link stands for, by the link's ref: the last one of that name before the link (an
        extraction links to what is there when it comes to the link), through other links; when there is none, the
        first after it. Names are compared as paths: "./a" is "a". `members`: the list, while _scan makes it."""
        if self._targets is None:
            targets: dict[int, Member] = {}
            last: dict[tuple, Member] = {}
            waiting: dict[tuple, list[Member]] = {}
            for m in self.members() if members is None else members:
                if m.kind == "dir":
                    continue
                own = tuple(split_name(m.stored, m.backslash)[0])
                if m.hardlink and m.link is not None:
                    named = tuple(split_name(m.link, m.backslash)[0])
                    if named not in last:
                        waiting.setdefault(named, []).append(m)
                        continue
                    targets[m.ref] = last[own] = last[named]
                else:
                    last[own] = m
                    for link in waiting.pop(own, ()):
                        targets[link.ref] = m
                        link.info.setdefault("note", "the member this hard link names is stored after it: extraction "
                                                     "in order would not find it")
            self._targets = targets
        return self._targets

    def volume_runs(self, member: Member) -> list[tuple[int, int]]:
        """(offset, length) ranges of the volume holding the member's bytes, after `open`: the data itself when
        stored, or its compressed bytes; [] when they are not the volume's own bytes."""
        return [(o, n) for o, n in member.runs if o is not None]

    def placed(self, member: Member) -> list[tuple[int, int]]:
        """The ranges volume_runs gives after `open`, found without opening the member, as that can decompress it; []
        where only that tells (files.fetch_ranges)."""
        return []

    def packed_at(self, member: Member) -> tuple | None:
        """Where it lies in data that is decompressed from a start before it, with other files: (which, at what byte). None
        for a member that is read by itself."""
        return None

    def reading_order(self, items: list, member=lambda item: item) -> list:
        """`items` in the order in which reading them all costs least: the files of a solid block one after the other as they
        lie in it, or each one before the last read has it decompressed again from its start; else as they are. `member`
        gives an item's Member."""
        places = [self.packed_at(member(item)) for item in items]
        if not any(places):
            return items
        return [items[n] for n in sorted(range(len(items)), key=lambda n: places[n] or (-1, 0))]

    def details(self, member: Member) -> list[tuple[str, str]]:
        """Archive facts about one member, for `stat` and the GUI."""
        out = []
        if member.stored:
            parts, _ = split_name(member.stored, member.backslash)
            if member.stored.rstrip("/") != "/".join(parts) or member.stored.startswith("/"):
                out.append(("stored name", repr(member.stored)))
            if "_unnamed" in member.info:           # so that it can be read in the right character set by hand
                out.append(("name's bytes", member.info["_unnamed"][0][:1000].hex(" ")))
        for key, label in (("method", "compression"), ("packed", "packed size"), ("crc32", "CRC-32"), ("sha1", "SHA-1"),
                           ("encrypted", "encrypted"), ("solid", "solid"), ("mode", "mode"), ("owner", "owner"),
                           ("host", "made on"), ("time", "times from"), ("comment", "comment"), ("note", "note"), ("caution", "caution"), ("copies", "copies"),
                           ("cut", "cut short"),
                           ("offset", "data offset"), ("stream_offset", "data offset in the decompressed tar"),
                           ("volumes", "stored"), ("entry", "entry"), ("short", "short name"), ("links", "hard links"), ("attributes", "attributes"),
                           ("ltree", "ltree"), ("split", "split")):
            if member.info.get(key) not in (None, ""):
                value = member.info[key]
                if key == "crc32":
                    value = f"{value:08x}"
                elif key == "mode":
                    value = f"{mode_text(value)} ({value & 0o7777:04o})"
                out.append((label, str(value)))
        if member.hardlink:
            out.append(("hard link to", member.link))
        return out

    def describe(self) -> str:
        text = self.summary()
        if self._members is not None:
            text += f", {len(self._members)} member{'' if len(self._members) == 1 else 's'}"
        if self.label:
            text += f", label {self.label!r}"
        return text


def recognize(fh) -> str | None:
    """The archive format of the data at the start of `fh`, from its signature; None if none."""
    try:
        fh.seek(0)
        head = fh.read(512)
    except Exception as exc:
        if unanswered(exc) is not None:         # no answer, which is no "none"
            raise
        return None
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"ADLOGICALIMAGE\0\0"):     # an AD1's segments joined (ad1.Ad1Stream)
        return "ad1"
    if head.startswith(b"MSCF\0\0\0\0"):
        return "cab"
    if head.startswith(b"MSWIM\0\0\0"):
        return "wim"
    if head.startswith((b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")):
        return "rar"
    if head.startswith(b"\x1f\x8b\x08"):
        return "gzip"
    if head.startswith(b"BZh") and head[3:4].isdigit() and head[4:10] in (b"1AY&SY", b"\x17rE8P\x90"):
        return "bzip2"
    if head.startswith(b"\xfd7zXZ\0"):
        return "xz"
    if head.startswith(b"\x28\xb5\x2f\xfd"):
        return "zstd"
    from .stream import past_skippable, zstd_skippable

    if zstd_skippable(head):            # pzstd writes a skippable frame before every frame, the first one too
        try:
            fh.seek(past_skippable(fh, 0))
            if fh.read(4) == b"\x28\xb5\x2f\xfd":
                return "zstd"
        except Exception:
            pass
    from .tar import is_tar

    if len(head) == 512 and is_tar(head):
        return "tar"
    from .zip import find_end

    starts = head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"))
    ends = find_end(fh) is not None
    if not (starts and ends):      # asked before a ZIP is looked for from the end, where one can be a file on the disk
        from .retro import is_adf, is_d64   # no magic at the start: their exact sizes and structures decide

        if is_adf(fh):
            return "adf"
        if is_d64(fh):
            return "d64"
    if starts or ends:
        from ..aff4 import is_logical

        return "aff4l" if is_logical(fh) else "zip"
    return None


SFX_SCAN = 4 << 20   # how far into a program to look for a 7z or RAR archive appended to it


def _valid_7z(fh, at: int) -> bool:
    fh.seek(at)
    head = fh.read(32)
    return len(head) == 32 and zlib.crc32(head[12:32]) == struct.unpack_from("<I", head, 8)[0]


def _valid_rar(fh, at: int) -> bool:
    """A RAR signature followed by a main header whose CRC checks out (an SFX module may carry the bare
    signature as a constant)."""
    fh.seek(at)
    head = fh.read(64)
    if head.startswith(b"Rar!\x1a\x07\x01\x00"):
        from .rar import _vint

        try:
            size, body = _vint(head, 12)
        except ArchiveError:
            return False
        fh.seek(at + 12)
        block = fh.read(body - 12 + size)
        return zlib.crc32(block) == struct.unpack_from("<I", head, 8)[0]
    if head.startswith(b"Rar!\x1a\x07\x00") and len(head) >= 14:
        crc, kind, _, size = struct.unpack_from("<HBHH", head, 7)
        if kind != 0x73 or size < 7:
            return False
        fh.seek(at + 9)
        return zlib.crc32(fh.read(size - 2)) & 0xFFFF == crc
    return False


def locate(fh) -> tuple[str, int] | None:
    """(format, offset) of the archive in `fh`: at the start, or appended to a Windows or ELF program (a
    self-extracting 7z or RAR; a self-extracting zip is found from its end, at offset 0)."""
    kind = recognize(fh)
    if kind is not None:
        return kind, 0
    try:
        fh.seek(0)
        if not fh.read(4).startswith((b"MZ", b"\x7fELF")):
            return None
        fh.seek(0)
        data = fh.read(SFX_SCAN)
    except Exception:
        return None
    found = []
    for signature, name, valid in ((b"7z\xbc\xaf\x27\x1c", "7z", _valid_7z), (b"Rar!\x1a\x07", "rar", _valid_rar)):
        at = data.find(signature, 1)
        while at >= 0:
            if valid(fh, at):
                found.append((at, name))
                break
            at = data.find(signature, at + 1)
    if not found:
        return None
    at, name = min(found)
    return name, at


def open_archive(fh, kind: str | None = None, name_hint: str | None = None, password=None) -> ArchiveFS:
    """`password`: a password, or a list of them (tried in order where the format allows: zip and RAR members,
    7z and RAR file lists)."""
    passwords = [password] if isinstance(password, str) else list(password or [])
    with damage():
        fs = _open_archive(fh, kind, name_hint, passwords or None)
    fs.passwords = passwords
    if getattr(fs, "password", None) is None or fs.password not in passwords:
        fs.password = passwords[0] if passwords else None
    return fs


def _open_archive(fh, kind: str | None, name_hint: str | None, password: str | None = None) -> ArchiveFS:
    if kind is None:
        found = locate(fh)
        if found is not None and found[1]:   # appended to a program: read it from where it starts
            from ..disk import SubFile

            fh.seek(0, io.SEEK_END)
            end = fh.tell()
            return _open_archive(SubFile(fh, found[1], end - found[1]), found[0], name_hint, password)
        kind = found[0] if found else None
    if kind is None:
        raise ArchiveError("not a recognized archive")
    if kind == "zip":
        from .zip import ZipFS

        return ZipFS(fh, password=password)
    if kind == "aff4l":
        from .aff4l import Aff4LogicalFS

        return Aff4LogicalFS(fh)
    if kind == "ad1":
        from .ad1fs import Ad1FS

        return Ad1FS(fh)
    if kind == "l01":
        from .l01fs import L01FS

        return L01FS(fh)
    if kind == "tar":
        from .tar import TarFS

        return TarFS(fh)
    if kind in ("gzip", "bzip2", "xz", "zstd"):
        from .stream import FACTORIES
        from .tar import SingleFS, TarFS, is_tar

        from .stream import (BZIP2_INDEX_MIN, GZIP_INDEX_MIN, XZ_INDEX_MIN, ZSTD_INDEX_MIN, IndexedBzip2, IndexedGzip,
                             IndexedXz, IndexedZstd, indexed_gzip_available, past_skippable)

        fh.seek(0, io.SEEK_END)
        if kind == "gzip" and fh.tell() >= GZIP_INDEX_MIN and indexed_gzip_available():
            stream = IndexedGzip(fh)   # its seek points are saved, so reopening does not decompress it all again
        elif kind == "bzip2" and fh.tell() >= BZIP2_INDEX_MIN:
            stream = IndexedBzip2(fh)  # read by its blocks: a member late in the archive costs its own blocks only
        elif kind == "xz" and fh.tell() >= XZ_INDEX_MIN:
            stream = IndexedXz(fh)     # placed by the streams' own indexes, read by their blocks
        elif kind == "zstd" and fh.tell() >= ZSTD_INDEX_MIN:
            stream = IndexedZstd(fh)   # a file of several frames, read by its frames
        else:
            first = past_skippable(fh, 0) if kind == "zstd" else 0     # pzstd's skippable frames before the first
            stream = Decompressed(fh, first, None, FACTORIES[kind], multi=kind, partial=True)
        stream.seek(0)
        head = stream.read(512)
        if len(head) == 512 and is_tar(head):
            return TarFS(stream, wrapper=kind, outer=fh)
        return SingleFS(fh, stream, kind, name_hint)
    if kind == "7z":
        from .sevenzip import SevenZipFS

        return SevenZipFS(fh, password=password)
    if kind == "cab":
        from .cab import CabFS

        return CabFS(fh)
    if kind == "wim":
        from .wim import WimFS

        return WimFS(fh)
    if kind == "rar":
        from .rar import RarFS

        return RarFS(fh, password=password)
    if kind == "adf":
        from .retro import AmigaFS

        return AmigaFS(fh)
    if kind == "d64":
        from .retro import CbmFS

        return CbmFS(fh)
    raise ArchiveError(f"unknown archive kind {kind}")


def source_name(fh) -> str | None:
    """The file name of the source under a volume (a local path or a URL's last component), if known."""
    from .stream import root_of

    root, _ = root_of(fh)
    for attr in ("path", "url", "name"):
        value = getattr(root, attr, None)
        if isinstance(value, str) and value:
            if "://" in value:
                return value.split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1] or None
            return os.path.basename(value.rstrip(os.sep + "/")) or None      # a Windows path's name too
    return None


def details_for(fs: ArchiveFS, row) -> list[tuple[str, str]]:
    """`cdexp stat`'s archive lines for an index row (the GUI shows the same)."""
    if row["ref"] is None:
        member = fs.lookup(row["path"]) if row["path"] != "/" else None
        return fs.details(member) if member is not None else []
    return fs.details(fs.entry(row["ref"]))


def check_password(fs: ArchiveFS) -> str:
    """Check fs.password against the archive: decrypt the start of the first encrypted member (and, for a small one,
    its CRC-32). Returns what was checked; raises ArchiveError when the password is wrong or nothing is encrypted."""
    if not getattr(fs, "decrypts", False):
        raise ArchiveError(f"cdexp does not decrypt {FORMAT_NAMES.get(fs.kind, fs.kind)} archives")
    members = [m for m in fs.entries() if m.info.get("encrypted") and m.kind == "file" and m.ref is not None]
    if not members:
        if getattr(fs, "header_encrypted", False):
            return "the encrypted file list decrypts"
        raise ArchiveError("nothing in this archive is encrypted")
    member = members[0]   # the first in archive order: in a solid archive, the one that needs no other
    with damage():
        with fs.open(member) as stream:         # a RAR member's temporary file: closed once read
            data = stream.read(min(member.size, 1 << 20))
    crc = member.info.get("crc32")
    if len(data) == member.size and crc is not None and zlib.crc32(data) != crc:
        raise ArchiveError(f"wrong password: {member.path} decrypts to data that fails its CRC-32")
    return f"{member.path} decrypts" + (" and matches its CRC-32" if len(data) == member.size and crc is not None else "")
