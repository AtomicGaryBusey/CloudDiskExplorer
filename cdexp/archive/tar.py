"""tar archives (POSIX ustar and pax, GNU and old V7 tar), plain or inside gzip, bzip2 or xz; and single compressed
files (a .gz, .bz2 or .xz that is not a tar).

Headers are parsed by Python's tarfile module (long names, pax records, GNU and pax sparse maps); member data
is read here, from its place in the tar stream. In an uncompressed tar that is the archive's own bytes; in a
compressed one it is the decompressed stream (see stream.Decompressed). Listing a compressed tar reads, and
decompresses, the whole archive once. A member's `ref` is the offset of its first header block in the tar stream,
so one member can be opened without listing the others.

Times: modified from the header; accessed, changed and created from pax records when present (GNU tar --posix,
bsdtar), with their fractions of a second.
"""

from __future__ import annotations

import io
import stat
import tarfile

from . import ArchiveError, ArchiveFS, Member, source_name
from .. import seeking

DUMPDIR, CONTINUED, VOLUME = b"D", b"M", b"V"       # GNU tar's incremental, multi-volume and label members
KINDS = {tarfile.DIRTYPE: "dir", tarfile.SYMTYPE: "symlink", tarfile.LNKTYPE: "file", DUMPDIR: "dir"}
TYPE_NAMES = {tarfile.CHRTYPE: "character device", tarfile.BLKTYPE: "block device", tarfile.FIFOTYPE: "FIFO",
              tarfile.CONTTYPE: "contiguous file", VOLUME: "volume label, not a file",
              DUMPDIR: "directory of an incremental archive (its list of names is stored with it)"}
MODE_TYPES = {"dir": stat.S_IFDIR, "symlink": stat.S_IFLNK, "file": stat.S_IFREG}
SPECIAL_MODES = {tarfile.CHRTYPE: stat.S_IFCHR, tarfile.BLKTYPE: stat.S_IFBLK, tarfile.FIFOTYPE: stat.S_IFIFO}


def is_tar(block: bytes) -> bool:
    """A tar header: a name, and a checksum that matches (unsigned or signed, as old tars wrote it)."""
    if len(block) < 512 or block[0] == 0:
        return False
    stored = block[148:156].replace(b"\0", b" ").strip()
    try:
        value = int(stored, 8)
    except ValueError:
        return False
    plain = block[:148] + b" " * 8 + block[156:512]
    unsigned = sum(plain)
    signed = sum((b - 256) if b > 127 else b for b in plain)
    return value in (unsigned, signed)


def _ns(value) -> int | None:
    """A tar or pax time (seconds, maybe with a fraction, maybe text) as ns."""
    if value is None:
        return None
    try:
        text = str(value)
        whole, _, fraction = text.partition(".")
        ns = int(whole) * 1_000_000_000
        if fraction:
            digits = (fraction + "000000000")[:9]
            ns += -int(digits) if text.startswith("-") else int(digits)
        return ns
    except ValueError:
        try:
            return int(float(value) * 1_000_000_000)
        except (TypeError, ValueError):
            return None


RECORD_MAX = 64 << 20   # the most tarfile may read at once: a GNU long name or a pax header (with a sparse map)


RESYNC_MAX = 16 << 20   # the most of an archive looked through, in all, for headers after damaged ones; and the longest
                        # run of zeros after an archive's end that is read past
PROBLEMS_KEPT = 20      # places where the listing met damage named one by one; the others are counted
# what tarfile lets out for a header it cannot take, its own errors apart
BAD_HEADER = (tarfile.TarError, ArchiveError, EOFError, ValueError, IndexError, KeyError, OverflowError, RecursionError)


class _Headers(io.RawIOBase):
    """The tar stream as tarfile sees it. tarfile reads only headers, but a GNU long name or pax header as long as
    its header says, in one read: refused past RECORD_MAX, so a few hundred compressed bytes that claim a
    gigabyte-long name cannot make it decompress all of that into memory."""

    def __init__(self, stream):
        self.stream = stream
        self.taken = 0          # bytes read so far

    def readable(self):
        return True

    def seekable(self):
        return True

    def seek(self, offset, whence=io.SEEK_SET):
        return self.stream.seek(offset, whence)

    def tell(self):
        return self.stream.tell()

    def read(self, n=-1):
        if n is None or n < 0 or n > RECORD_MAX:
            raise ArchiveError(f"a tar header record of {n} bytes (more than cdexp reads, {RECORD_MAX})")
        data = self.stream.read(n)
        self.taken += len(data)
        if n == tarfile.BLOCKSIZE and len(data) == n:
            _refuse_long_record(data)
        return data

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)


LONG_RECORDS = {tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.XHDTYPE, tarfile.XGLTYPE,
                tarfile.SOLARIS_XHDTYPE}


def _refuse_long_record(block: bytes) -> None:
    """A header block whose record (a GNU long name or link, a pax header) declares more than RECORD_MAX: refused as
    it is read, before its data. tarfile from Python 3.13.6 and 3.12.12 reads such a record in small pieces and joins
    them (_safe_read), so the cap on one read no longer met it: an 80 MiB long name took 168 MB (Python 3.13.18,
    Windows 11 ARM64 and its python.org build, 2026-12-02)."""
    if block[156:157] not in LONG_RECORDS:
        return
    try:
        size = tarfile.nti(block[124:136])
    except (tarfile.InvalidHeaderError, ValueError):
        return                                  # tarfile says what is wrong with it
    if size > RECORD_MAX:
        raise ArchiveError(f"a tar long-name or pax record declares {size} bytes, more than cdexp reads ({RECORD_MAX})")


GNU_MAGIC = b"ustar  \0"
NUMBERS = (("mode", 100, 8), ("uid", 108, 8), ("gid", 116, 8), ("mtime", 136, 12), ("device major", 329, 8),
           ("device minor", 337, 8))      # a header's number fields the reading of its member does not depend on


class _Info(tarfile.TarInfo):
    """tarfile's member, with its header block kept. Two methods are tarfile's own inner ones: a Python that renames
    them only loses what is put right here."""

    header = b""        # the member's own header block (not that of a long name or pax record in front of it)
    unread = ()         # header fields that hold no number
    holds_data = False  # a hard link with the file's contents in it
    fields = {}         # what that block says, under the names pax records have

    @classmethod
    def frombuf(cls, buf, encoding, errors):
        return cls._read(super().frombuf, buf, encoding, errors)

    @classmethod
    def _frombuf(cls, buf, encoding, errors, **options):    # what newer Pythons call for each header
        return cls._read(super()._frombuf, buf, encoding, errors, **options)

    @classmethod
    def _read(cls, parse, buf, encoding, errors, **options):
        unread = []
        try:
            info = parse(buf, encoding, errors, **options)
        except tarfile.InvalidHeaderError:
            # A number that is none in a header whose checksum holds: tarfile refuses the member for it. Only the
            # size matters to reading it.
            if not is_tar(buf):
                raise
            mended = bytearray(buf)
            for name, at, length in NUMBERS:
                try:
                    tarfile.nti(buf[at:at + length])
                except tarfile.HeaderError:
                    unread.append(name)
                    mended[at:at + length] = bytes(length)
            mended[148:156] = b"%06o\0 " % (sum(mended[:148]) + 8 * 32 + sum(mended[156:512]))
            info = parse(bytes(mended), encoding, errors, **options)
        info.unread = unread
        info.header = bytes(buf)
        if buf[257:265] == GNU_MAGIC and buf[345]:
            # GNU's own header has no name prefix: its incremental archives keep the access and change times there,
            # which tarfile puts in front of the name as a folder
            info.name = tarfile.nts(buf[0:100], encoding, errors)
            if info.isdir():
                info.name = info.name.rstrip("/")
        info.fields = {key: getattr(info, key) for key in tarfile.PAX_FIELDS}
        return info

    def _apply_pax_info(self, pax_headers, encoding, errors):
        """The records without those that say nothing: an empty value (which takes a global record back) and a size,
        time or number that is none leave the header's own field; there tarfile takes 0 or no name (a size of 0 then
        loses the members after it)."""
        kept = {}
        for key, value in pax_headers.items():
            if key in self.fields and (value == "" or key == "mtime" and _ns(value) is None
                                       or key in ("size", "uid", "gid") and not value.isdecimal()):
                if key != "size" or not self.sparse:    # over a global record's, already put in
                    setattr(self, key, self.fields[key])
            else:
                kept[key] = value
        # a sparse member's size is the file's, not that of the data stored for it, whichever record comes last
        for key in ("GNU.sparse.size", "GNU.sparse.realsize"):
            if key in kept:
                kept[key] = kept.pop(key)
        super()._apply_pax_info(kept, encoding, errors)
        if "size" in pax_headers and "size" not in kept:
            # A newer tarfile (Python 3.13.17 and 3.14.10; not 3.12.16) looks for the next header by this record, not by
            # the size put in here: 0 for one that is no number, so the member's data was read as headers.
            del pax_headers["size"]


def _header_time(info, at: int) -> int | None:
    """A time GNU's own header keeps where ustar has its name prefix (12 characters; blank when not recorded)."""
    field = info.header[at:at + 12]
    if info.header[257:265] != GNU_MAGIC or not field.strip(b"\0 "):
        return None
    try:
        return _ns(tarfile.nti(field))
    except tarfile.HeaderError:
        return None


def _backwards(info: tarfile.TarInfo, before: int, after: int) -> bool:
    """A header whose size is negative (or a sparse run's), or after which the stream does not move forward."""
    return info.size < 0 or after <= before or any(n < 0 or o < 0 for o, n in (info.sparse or ()))


class TarFS(ArchiveFS):
    kind = "tar"

    def __init__(self, stream, wrapper: str | None = None, outer=None):
        super().__init__(stream, wrapper)
        self.outer = outer      # the compressed file, when `stream` decompresses it
        try:
            stream.seek(0)
            self.tar = tarfile.TarFile(fileobj=_Headers(stream), mode="r", tarinfo=_Info)
        except ArchiveError as exc:
            raise ArchiveError(f"not a readable tar: {exc}") from None
        except BAD_HEADER as exc:
            stream.seek(0)
            if not is_tar(stream.read(tarfile.BLOCKSIZE)):
                raise ArchiveError(f"not a readable tar: {exc}") from None
            # its first header is one, but the record in it is damaged: the listing says so and goes on after it
            self.tar = tarfile.TarFile(fileobj=io.BytesIO(bytes(1024)), mode="r", tarinfo=_Info)
            self.tar.fileobj = _Headers(stream)

    def summary(self) -> str:
        return "tar archive" + (f" ({self.wrapper}-compressed)" if self.wrapper else "")

    def describe(self) -> str:
        text = super().describe()
        stream = self.fh
        if self.wrapper and self._members is not None:
            members = getattr(stream, "members", 1)
            if members > 1:
                text += f", {members} concatenated {self.wrapper} streams"
        return text

    def _member(self, info: tarfile.TarInfo) -> Member:
        pax = info.pax_headers or {}
        if info.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not info.size and \
                (pax.get("path") or info.name).endswith("/"):
            info.type = tarfile.DIRTYPE         # tars older than POSIX marked a directory by its name's slash alone
        # a type tar does not know is an ordinary file, as POSIX has it and the tar programs extract it
        kind = KINDS.get(info.type, "other" if info.type in SPECIAL_MODES or info.type == VOLUME else "file")
        m = Member(stored=info.name.rstrip("/") + "/" if kind == "dir" else info.name, kind=kind,
                   size=info.size if kind == "file" and not info.islnk() else 0, ref=info.offset)
        m.mtime = _ns(pax.get("mtime", None if "mtime" in info.unread else info.mtime))
        m.atime = _ns(pax.get("atime")) if "atime" in pax else _header_time(info, 345)
        m.ctime = _ns(pax.get("ctime")) if "ctime" in pax else _header_time(info, 357)
        m.btime = _ns(pax.get("LIBARCHIVE.creationtime"))
        # the type is the header's own: some writers put the whole st_mode in the mode field, type bits too
        m.mode = info.mode & 0o7777 | SPECIAL_MODES.get(info.type, MODE_TYPES.get(kind, 0))
        m.info["mode"] = m.mode
        owner = info.uname or str(info.uid)
        group = info.gname or str(info.gid)
        m.info["owner"] = f"{owner} ({info.uid}):{group} ({info.gid})"
        m.info["stream_offset" if self.wrapper else "offset"] = info.offset_data
        unread = [name for name in info.unread if name not in pax and (m.kind == "other" or "device" not in name)]
        if unread:
            m.info["caution"] = f"its header holds no number for its {', '.join(unread)}"
        if info.issym():
            m.link = info.linkname
        elif info.islnk():
            m.link, m.hardlink = info.linkname, True
            if info.holds_data:
                m.size, m.info["_holds_data"] = info.size, True
        if info.type in TYPE_NAMES:
            m.info["note"] = TYPE_NAMES[info.type] + (f" {info.devmajor},{info.devminor}" if info.ischr() or info.isblk() else "")
        elif info.type == CONTINUED:
            m.info["note"] = "the rest of a file that starts in an earlier volume of a multi-volume archive"
            try:
                m.info["note"] += f": from its byte {tarfile.nti(info.header[369:381])}"
            except tarfile.HeaderError:
                pass
        elif kind == "file" and not info.isreg() and not info.islnk():
            m.info["note"] = f"member type {info.type!r}, unknown to cdexp: read as an ordinary file"
        if info.sparse:
            m.info["method"] = f"sparse ({len(info.sparse)} data runs)"
            m.runs, at = [], info.offset_data
            for _, n in info.sparse:
                m.runs.append((at, n))
                at += n
            m.info["_sparse"] = info.sparse
        attrs = pax.get("SCHILY.fflags") or pax.get("LIBARCHIVE.xattr.user.DOSATTRIB")
        if attrs:
            m.info["comment"] = f"flags {attrs}"
        return m

    def _next(self) -> tarfile.TarInfo | None:
        """tarfile's next member, with the stream left where the member after it starts."""
        info = self.tar.next()
        if info is not None and info.sparse and "size" in info.pax_headers:
            # A pax "size" (GNU tar writes one past 8 GiB) is that of the data stored; tarfile moved on by the size of
            # the whole file, holes and all.
            stored = sum(length for _, length in info.sparse)
            self.tar.offset = info.offset_data + -(-stored // tarfile.BLOCKSIZE) * tarfile.BLOCKSIZE
        if info is not None and info.islnk() and info.size > 0:
            # A hard link may hold the file's contents again (POSIX lets a pax archive), or
            # give the file's size and hold nothing (old tars): it holds them when what follows is no header, and a
            # header or the end follows them.
            after = info.offset_data + -(-info.size // tarfile.BLOCKSIZE) * tarfile.BLOCKSIZE
            if not self._member_ends(info.offset_data) and self._member_ends(after):
                info.holds_data = True
                self.tar.offset = after
        return info

    def _member_ends(self, offset: int) -> bool:
        """Whether a header, a zero block or the end of the stream is at `offset`."""
        self.fh.seek(offset)
        block = self.fh.read(tarfile.BLOCKSIZE)
        return not block.strip(b"\0") or is_tar(block)

    def _scan(self) -> list[Member]:
        out = []
        tar = self.tar
        tar.fileobj.seek(0)
        tar.offset = 0
        tar.members = []
        tar.firstmember = None
        self._left, self._damaged, self._beyond, self._searched = RESYNC_MAX, 0, False, None
        while True:
            before, taken, why = tar.offset, tar.fileobj.taken, None
            try:
                info = self._next()
            except BAD_HEADER as exc:
                info, why = None, str(exc)
            # A negative size (base-256) sends Python's tarfile back to the same header, over and over
            # (CVE-2025-8194, fixed in 3.13.6 and 3.12.12): the stream must move forward.
            if info is not None and _backwards(info, before, tar.offset):
                info, why = None, "a header with a negative size"
            if info is None:
                self._left -= tar.fileobj.taken - taken
                found = self._resume(before, why)
                if found is None:
                    break
                tar.offset = found
                tar.fileobj.seek(found)
                continue
            if info.type == VOLUME:
                self.label = self.label or info.name
            m = self._member(info)
            if self._beyond:
                m.info["_beyond"] = True
                m.info["caution"] = ("stored after the archive's end mark, where tar and bsdtar stop (GNU tar's "
                                     "--ignore-zeros reads on)")
            elif self._searched is not None:
                m.info["caution"] = (f"found by looking for headers after the damaged one at tar offset {self._searched}:"
                                     " it may be from inside that member's contents")
            out.append(m)
        tar.members = []   # not kept twice
        if self.wrapper and self.fh.cut:
            self.problems.append(f"the {self.wrapper} data is cut short: it ends before its end mark, after {self.fh.size} "
                                 f"bytes of the tar; members may be missing")
        for m in out:
            cut = self._cut(m)
            if cut:
                m.info["cut"] = cut
        if self._damaged > PROBLEMS_KEPT:
            self.problems.append(f"{self._damaged - PROBLEMS_KEPT} more damaged headers")
        if not out and self._damaged:
            raise ArchiveError(f"not a readable tar: {self.problems[0]}")
        targets = self.link_targets(out)
        for m in out:
            if m.hardlink and "_holds_data" not in m.info:   # its contents are the target's
                target = targets.get(m.ref)
                m.size = target.size if target is not None else 0
                if target is not None and "cut" in target.info:
                    m.info["cut"] = target.info["cut"]
        listed = getattr(self.fh, "listed", None)   # an indexed gzip stream saves its index now
        if listed is not None:
            listed()
        return out

    def _cut(self, member: Member) -> str | None:
        """What to say of a member whose data runs past the archive's end, or None. A compressed tar's end is asked
        for only where it is cut: `cut` is known once it was listed, or a read came that far."""
        if self.wrapper:
            end = self.fh.size if self.fh.cut else None
        else:
            end = self.fh.seek(0, io.SEEK_END)
        start = member.info.get("offset", member.info.get("stream_offset"))
        stored = sum(n for _, n in member.info["_sparse"]) if "_sparse" in member.info else member.size
        if end is None or start is None or start + stored <= end or (member.hardlink and "_holds_data" not in member.info):
            return None
        return f"only {max(0, end - start)} of its {stored} bytes are here: the archive ends inside it"

    def _damage(self, text: str) -> None:
        self._damaged += 1
        if self._damaged <= PROBLEMS_KEPT:
            self.problems.append(text)

    def _resume(self, offset: int, why: str | None) -> int | None:
        """What is at `offset`, where no member could be read (`why`: tarfile's reason, if it gave one): the offset of
        the header to go on from, or None at the end. A problem is noted unless the archive simply ends there."""
        try:
            self.fh.seek(offset)
            block = self.fh.read(tarfile.BLOCKSIZE)
            if not block.strip(b"\0"):
                if not block:
                    if why:
                        self._damage(f"listing stopped at tar offset {offset}: {why}")
                    return None
                return self._past_end(offset)
            if len(block) < tarfile.BLOCKSIZE:
                self._damage(f"listing stopped at tar offset {offset}: the archive is cut short inside a header")
                return None
            what, size = why or "not a valid header there", None
            try:
                size = tarfile.nti(block[124:136])
                if size < 0:
                    # Python's tarfile from 3.13.6 and 3.12.12 ends the listing silently at one: say so
                    what, size = "a header with a negative size", None
            except tarfile.HeaderError:
                pass
            if block[156:157] in LONG_RECORDS and is_tar(block):
                what = f"a long-name or pax record that cannot be read ({what}): the next member's name may be cut short"
            name = block[:100].split(b"\0")[0]
            if name.isascii() and name.decode("ascii").isprintable():
                what += f" (its name field reads {name.decode('ascii')!r})"
            found = None
            if size is not None:    # the next header is most likely where this one's size says, if one is there
                after = offset + tarfile.BLOCKSIZE + -(-size // tarfile.BLOCKSIZE) * tarfile.BLOCKSIZE
                self.fh.seek(after)
                if is_tar(self.fh.read(tarfile.BLOCKSIZE)):
                    found = after
            if found is None:
                found = self._search(offset + tarfile.BLOCKSIZE)
                if found is not None and self._searched is None:
                    self._searched = offset
        except ArchiveError as exc:
            self._damage(f"the tar stream is damaged after offset {offset}: {exc}")
            return None
        if found is None:
            self._damage(f"listing stopped at tar offset {offset}: {what}"
                         + ("" if self._left > 0 else f"; cdexp looks for the next header in {RESYNC_MAX >> 20} MiB"))
        else:
            self._damage(f"damaged at tar offset {offset}: {what}; the listing goes on at the next header, at {found}")
        return found

    def _search(self, at: int) -> int | None:
        """The next header at or after `at`, a block at a time, within what is left of RESYNC_MAX."""
        count = 8 << 10         # little at first: the next header is often near, and read again after it
        while self._left > 0:
            self.fh.seek(at)
            piece = self.fh.read(count)
            for i in range(0, len(piece) - tarfile.BLOCKSIZE + 1, tarfile.BLOCKSIZE):
                if self._left <= 0:
                    return None
                self._left -= tarfile.BLOCKSIZE
                if piece[i] and is_tar(piece[i:i + tarfile.BLOCKSIZE]):
                    return at + i
            if len(piece) < count:
                return None
            at, count = at + count, 256 << 10
        return None

    def _past_end(self, at: int) -> int | None:
        """The header of another archive after the zero blocks at `at` that end this one (`cat a.tar b.tar`), or
        None: tar programs stop at the zeros, so what follows would be missed without a word."""
        start, count = at, 8 << 10
        while at - start < RESYNC_MAX:
            self.fh.seek(at)
            piece = self.fh.read(count)
            zeros = len(piece) - len(piece.lstrip(b"\0"))
            if zeros < len(piece):
                at += zeros // tarfile.BLOCKSIZE * tarfile.BLOCKSIZE
                self.fh.seek(at)
                if not is_tar(self.fh.read(tarfile.BLOCKSIZE)):
                    return None
                if not self._beyond:
                    self.problems.append(f"the archive ends at tar offset {start}, and more members follow, from "
                                         f"{at} (another archive joined to it?): tar and bsdtar do not list them")
                self._beyond = True
                self.tar.pax_headers = {}       # the first archive's global records are not this one's
                return at
            if len(piece) < count:
                return None
            at, count = at + count, 256 << 10
        return None

    def _member_at(self, ref: int) -> Member | None:
        tar = self.tar
        try:
            tar.fileobj.seek(ref)
            tar.offset = ref
            tar.firstmember = None
            info = self._next()
        except BAD_HEADER:
            return None
        finally:
            tar.members = []
        if info is None or info.offset != ref or _backwards(info, ref, tar.offset):
            return None
        return self._member(info)

    def _open(self, member: Member):
        from ..optical import RunStream as Runs

        class RunStream(Runs):
            @property
            def cut(stream):        # asked when a read came to the end: a compressed tar's is known then
                return self._cut(member)

        sparse = member.info.get("_sparse")
        start = member.info.get("offset", member.info.get("stream_offset"))
        if sparse:
            runs, position, packed = [], 0, start
            for offset, length in sparse:
                if offset > position:
                    runs.append((None, offset - position))
                runs.append((packed, length))
                packed += length
                position = offset + length
            if member.size > position:
                runs.append((None, member.size - position))
            return RunStream(self.fh, runs, member.size)
        member.runs = [(start, member.size)]
        return RunStream(self.fh, member.runs, member.size)

    def volume_runs(self, member: Member) -> list[tuple[int, int]]:
        # in a compressed tar the runs are places in the decompressed stream, not the volume
        return [] if self.wrapper else super().volume_runs(member)

    def placed(self, member: Member) -> list[tuple[int, int]]:
        if self.wrapper:
            return []
        self._open(member)          # reads nothing: a tar's member is a range of it
        return self.volume_runs(member)


GZIP_HEADER_READ = 80 << 10     # an extra field is up to 64 KiB, and the name and comment come after it


class SingleFS(ArchiveFS):
    """A .gz, .bz2 or .xz file holding one file (not a tar): one member, named from the gzip header or the source."""

    def __init__(self, fh, stream, kind: str, name_hint: str | None = None):
        super().__init__(fh, kind)
        self.kind = kind
        self.stream = stream
        self.name = None
        self.header_mtime = None
        if kind == "gzip":
            self._gzip_header()
        if not self.name:
            hint = name_hint or source_name(fh) or "contents"
            for ext in {"gzip": (".gz", ".z"), "bzip2": (".bz2",), "xz": (".xz",), "zstd": (".zst", ".zstd")}[kind]:
                if hint.lower().endswith(ext) and len(hint) > len(ext):
                    hint = hint[:-len(ext)]
                    break
            else:
                hint = "contents"
            self.name = hint

    @staticmethod
    def _text(raw: bytes) -> str:
        """The format says ISO 8859-1, but gzip stores a name's bytes as the system has them: UTF-8 when they are."""
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("latin-1")

    def _gzip_header(self) -> None:
        self.fh.seek(0)
        head = self.fh.read(GZIP_HEADER_READ)
        flags = head[3]
        mtime = int.from_bytes(head[4:8], "little")
        self.header_mtime = mtime * 1_000_000_000 if mtime else None
        at = 10
        if flags & 4:   # FEXTRA
            at += 2 + int.from_bytes(head[at:at + 2], "little")
        if flags & 8:   # FNAME, ISO 8859-1
            end = head.find(b"\0", at)
            if end > at:
                self.name = self._text(head[at:end]).replace("/", "_")
                at = end + 1
        if flags & 16:  # FCOMMENT
            end = head.find(b"\0", at)
            if end > at:
                self.comment = self._text(head[at:end])

    def summary(self) -> str:
        return f"{self.kind}-compressed file"

    def _scan(self) -> list[Member]:
        m = Member(stored=self.name, kind="file", size=self.stream.size, ref=1, mtime=self.header_mtime)
        if self.stream.cut:
            m.info["cut"] = (f"the {self.kind} data ends before its end mark: its first {m.size} bytes are here, and the "
                             f"size of the whole is not known")
            self.problems.append(f"cut short: {m.info['cut']}")
        m.info["method"] = self.kind
        self.fh.seek(0, io.SEEK_END)
        m.info["packed"] = self.fh.tell()
        if self.comment:
            m.info["comment"] = self.comment
        if self.stream.members > 1:
            m.info["note"] = f"{self.stream.members} concatenated {self.kind} streams"
        if self.stream.trailing:
            self.problems.append(f"{self.stream.trailing} bytes after the compressed data")
        return [m]

    def _open(self, member: Member):
        self.stream.seek(0)
        view = _View(self.stream)
        view.cut = member.info.get("cut")
        return view


class _View(io.RawIOBase):
    """Its own position over a shared Decompressed stream (several readers of one member)."""

    def __init__(self, stream):
        self.stream, self.pos = stream, 0
        self.size = stream.size

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size, offset, whence)
        return self.pos

    def readinto(self, buffer):
        self.stream.seek(self.pos)
        data = self.stream.read(len(buffer))
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)
