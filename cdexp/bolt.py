"""bolt databases (bbolt, go.etcd.io/bbolt), read only: the one file Docker keeps its volumes in and containerd its
containers, images and snapshots; Podman's was one before SQLite.

The file is pages of one size. Pages 0 and 1 are the two meta pages: each names the root bucket, the pages in use and the
number of the transaction that wrote it, and ends with a checksum. A transaction writes changed pages to free places,
never over ones in use, and then one meta page, in turn. So the file of a machine that was running, or lost its
power, holds a complete state: that of the valid meta page with the higher transaction. A bucket is a B+ tree of
branch and leaf pages; a leaf's value can be a bucket itself, a small one with its page inside the value.

Nothing read here is trusted. A page must be one of those in use, lie inside the file, carry its own number and be the kind the
place asks for; its count, and each key's and value's place, must lie inside it, each after the one before, as bbolt writes
them; a page, and each that it runs over into, belongs to one bucket and is read once in it. So no page can lead back to itself, and
no byte is given twice. What fails is left out and kept in `problems`: with any there, what was read is
not all the database holds (`whole` is False), and whoever lists it must say so.

Pages freed since are not read: they can hold keys that were removed. `freed` is how many the file says there are."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .bounded import Notes
from .unread import failed_because, unanswered

MAGIC, VERSION = 0xED0CDAED, 2
BRANCH, LEAF, META, FREELIST = 0x01, 0x02, 0x04, 0x10
IS_BUCKET = 0x01                # a leaf element's flag
NO_FREELIST = (1 << 64) - 1     # the free pages are not written down (NoFreelistSync)
MAX_BOLT = 1 << 30              # bytes of a bolt database read
MAX_BOLT_PAGE = 64 << 20        # bytes of one page of it, with those it runs over into
MAX_BOLT_DEPTH = 32             # pages from a bucket's root to a leaf, and buckets in one another
MAX_BOLT_KEYS = 5_000_000       # keys of one database read
MAX_BOLT_GIVEN = 512 << 20      # bytes of keys and values of one database given, each time that they are asked for
_PAGE, _META = struct.Struct("<QHHI"), struct.Struct("<IIIIQQQQQQ")
_LEAF, _BRANCH = struct.Struct("<IIII"), struct.Struct("<IIQ")
_BUCKET = struct.Struct("<QQ")


class NotBolt(ValueError):
    """Not a bolt database, or one with no meta page that can be used."""


@dataclass(frozen=True)
class Meta:
    page: int
    page_size: int
    root: int
    freelist: int
    pages: int              # the first page number past those in use
    txid: int


def _fnv64a(data: bytes) -> int:
    value = 0xCBF29CE484222325
    for byte in data:
        value = (value ^ byte) * 0x100000001B3 & 0xFFFFFFFFFFFFFFFF
    return value


def _meta(raw: bytes, number: int) -> Meta | str:
    """The meta page in `raw`, or why it is not one."""
    if len(raw) < _PAGE.size + _META.size:
        return "the file ends before it"
    magic, version, page_size, _flags, root, _seq, freelist, pages, txid, checksum = _META.unpack_from(raw, _PAGE.size)
    if magic != MAGIC:
        return "no bolt magic number"
    if version != VERSION:
        return f"version {version}, where {VERSION} is known"
    if _fnv64a(raw[_PAGE.size:_PAGE.size + _META.size - 8]) != checksum:
        return "its checksum is wrong"
    if page_size < 512 or page_size > 1 << 24 or page_size & page_size - 1:
        return f"a page size of {page_size}"
    if not 2 <= root < pages:
        return f"its root page {root} is not one of the {pages} in use"
    return Meta(number, page_size, root, freelist, pages, txid)


class Bolt:
    def __init__(self, fh, size: int):
        self.fh, self.size = fh, size
        self.problems = Notes(50)       # what could not be read
        self.said: list[str] = []       # what the reader should know, with nothing lost
        self._owner: dict[int, tuple] = {}
        self._keys = self._given = 0
        if size > MAX_BOLT:
            raise NotBolt(f"{size} bytes, over the {MAX_BOLT} read of a bolt database")
        self.meta = self._choose()
        self.freed = self._freed()
        self.root = Bucket(self, (), self.meta.root, None)

    @property
    def whole(self) -> bool:
        return not self.problems

    def _at(self, at: int, length: int) -> bytes:
        self.fh.seek(at)
        return self.fh.read(length)

    def _choose(self) -> Meta:
        need = _PAGE.size + _META.size
        first = _meta(self._at(0, need), 0)
        if isinstance(first, Meta):
            second = _meta(self._at(first.page_size, need), 1)
        else:                           # the page size is in the damaged one: the second is where a size puts it
            second = "none found at any page size"
            for shift in range(9, 17):
                found = _meta(self._at(1 << shift, need), 1)
                if isinstance(found, Meta) and found.page_size == 1 << shift:
                    second = found
                    break
        good = [m for m in (first, second) if isinstance(m, Meta)]
        if not good:
            raise NotBolt(f"no usable meta page (the first: {first}; the second: {second})")
        if len(good) == 1:
            number, why = (1, second) if good[0].page == 0 else (0, first)
            self.said.append(f"meta page {number} cannot be used ({why}): read by the other one, which can be one "
                             f"transaction older than the last")
        return max(good, key=lambda m: m.txid)

    def _freed(self) -> int | None:
        """The pages freed and not used again, None where the file does not say or it cannot be read."""
        if self.meta.freelist == NO_FREELIST:
            return None
        try:
            raw, count = self.page(self.meta.freelist, FREELIST, owner=("the free pages",))
        except ValueError as exc:
            self.said.append(f"its list of free pages cannot be read: {exc}")
            return None
        if count == 0xFFFF:             # too many for the field: the first number is the count
            count = struct.unpack_from("<Q", raw, _PAGE.size)[0] if len(raw) >= _PAGE.size + 8 else 0
        return count if count < self.meta.pages else None

    def page(self, number: int, *kinds: int, owner: tuple, seen: set | None = None) -> tuple[bytes, int]:
        """A page's bytes, those it runs over into included, and its count. All of them are `owner`'s from now on, and are added to
        `seen`: one that is another's, or seen before, is wrong, and then nothing is read but the page's head."""
        size = self.meta.page_size
        if not 2 <= number < self.meta.pages:
            raise ValueError(f"page {number} is not one of the {self.meta.pages} in use")
        at = number * size
        if at + size > self.size:
            raise ValueError(f"page {number} is past the end of the file")
        own, flags, count, over = _PAGE.unpack(self._exact(at, _PAGE.size, number))
        if own != number:
            raise ValueError(f"page {number} says it is page {own}")
        if flags not in kinds:
            raise ValueError(f"page {number} is of the kind {flags:#x}, not the one expected")
        length = (over + 1) * size
        if number + over >= self.meta.pages or at + length > self.size:
            raise ValueError(f"page {number} runs over {over} more, past those in use or the end of the file")
        if length > MAX_BOLT_PAGE:
            raise ValueError(f"page {number} is {length} bytes, over the {MAX_BOLT_PAGE} read of one")
        for one in range(number, number + over + 1):
            if seen is not None:
                if one in seen:
                    raise ValueError(f"page {one} is named twice")
                seen.add(one)
            if self._owner.setdefault(one, owner) != owner:
                raise ValueError(f"page {one} is another bucket's too, or the list of free pages")
        return self._exact(at, length, number), count

    def _exact(self, at: int, length: int, number: int) -> bytes:
        try:
            raw = self._at(at, length)
        except Exception as exc:
            if unanswered(exc):
                raise
            raise ValueError(f"page {number} could not be read: {failed_because(exc)}") from exc
        if len(raw) != length:
            raise ValueError(f"page {number} could not be read whole")
        return raw

    def counted(self, size: int) -> bool:
        """Whether one more key, of `size` bytes with its value, is still within the limits."""
        if self._keys >= MAX_BOLT_KEYS or self._given + size > MAX_BOLT_GIVEN:
            if self._keys >= 0:         # (said once)
                self.problems.append(f"more than {MAX_BOLT_KEYS} keys, or {MAX_BOLT_GIVEN} bytes of them and their values: the rest are not read")
            self._keys = self._given = -1
        if self._keys < 0:
            return False
        self._keys += 1
        self._given += size
        return True


def _shown(path: tuple) -> str:
    return "/".join(part[:80].decode("utf-8", "backslashreplace")[:80] for part in path) or "the root"


class Bucket:
    def __init__(self, db: Bolt, path: tuple, root: int, inline: bytes | None):
        self.db, self.path, self._root, self._inline = db, path, root, inline

    def items(self):
        """(key, value) of the bucket, in its order: a value is bytes, or a Bucket."""
        db, named = self.db, set()          # the buckets given in this pass
        try:
            if self._inline is not None:
                if len(self._inline) < _PAGE.size:
                    raise ValueError("the page inside its value is cut short")
                _own, flags, count, _over = _PAGE.unpack_from(self._inline)
                if flags != LEAF:
                    raise ValueError(f"the page inside its value is of the kind {flags:#x}, not a leaf")
                yield from self._leaf(self._inline, count, "the page inside its value", named)
                return
        except ValueError as exc:
            db.problems.append(f"bucket {_shown(self.path)}: {exc}")
            return
        seen: set = set()
        stack = [(self._root, 1)]
        while stack:
            number, depth = stack.pop()
            try:
                if depth > MAX_BOLT_DEPTH:
                    raise ValueError(f"page {number} is more than {MAX_BOLT_DEPTH} pages deep")
                raw, count = db.page(number, BRANCH, LEAF, owner=self.path, seen=seen)
                if _PAGE.unpack_from(raw)[1] == LEAF:
                    yield from self._leaf(raw, count, f"page {number}", named)
                else:
                    stack.extend((child, depth + 1) for child in reversed(self._branch(raw, count, number)))
            except ValueError as exc:
                db.problems.append(f"bucket {_shown(self.path)}: {exc}")

    def _branch(self, raw: bytes, count: int, number: int) -> list[int]:
        if _PAGE.size + count * _BRANCH.size > len(raw):
            raise ValueError(f"page {number} counts {count} pages below it, more than it has room for")
        return [_BRANCH.unpack_from(raw, _PAGE.size + i * _BRANCH.size)[2] for i in range(count)]

    def _leaf(self, raw: bytes, count: int, where: str, named: set):
        db, table = self.db, _PAGE.size + count * _LEAF.size
        if table > len(raw):
            raise ValueError(f"{where} counts {count} keys, more than it has room for")
        end = table                     # of what was given last
        for i in range(count):
            at = _PAGE.size + i * _LEAF.size
            flags, pos, ksize, vsize = _LEAF.unpack_from(raw, at)
            start = at + pos
            if start < table or start + ksize + vsize > len(raw):
                db.problems.append(f"bucket {_shown(self.path)}: key {i} of {where} lies outside it")
                if not db.counted(0):
                    return
                continue
            if start < end:
                db.problems.append(f"bucket {_shown(self.path)}: key {i} of {where} lies over one before it")
                if not db.counted(0):
                    return
                continue
            end = start + ksize + vsize
            if not db.counted(ksize + vsize):
                return
            key, value = raw[start:start + ksize], raw[start + ksize:start + ksize + vsize]
            if not flags & IS_BUCKET:
                yield key, value
                continue
            path = (*self.path, key)
            # A page is its bucket's by the bucket's name: a hundred thousand of one name, each naming the same long page, read it as
            # often. (Not "each key is above the last", as bbolt writes them: one damaged key would then hide all that follow.)
            if key in named:
                db.problems.append(f"bucket {_shown(path)}: named twice; the second is not read")
                continue
            named.add(key)
            if len(value) < _BUCKET.size or len(path) > MAX_BOLT_DEPTH:
                db.problems.append(f"bucket {_shown(path)}: " + ("its value is cut short" if len(path) <= MAX_BOLT_DEPTH
                                                                else f"more than {MAX_BOLT_DEPTH} buckets deep"))
                continue
            root = _BUCKET.unpack_from(value)[0]
            yield key, Bucket(db, path, root, None if root else value[_BUCKET.size:])

    def values(self) -> dict[bytes, bytes]:
        """The keys whose value is bytes."""
        return {key: value for key, value in self.items() if not isinstance(value, Bucket)}

    def buckets(self):
        return ((key, value) for key, value in self.items() if isinstance(value, Bucket))

    def bucket(self, *path: bytes) -> Bucket | None:
        """The bucket at `path` below this one, None where there is none."""
        found = self
        for name in path:
            found = next((value for key, value in found.items() if key == name and isinstance(value, Bucket)), None)
            if found is None:
                return None
        return found


def go_time(raw: bytes | None):
    """The nanoseconds since 1970 of a time in Go's binary form (time.Time's MarshalBinary), None for Go's zero time
    or no value. ValueError for one that is not such a time. The offset it was written with changes nothing: the seconds are UTC's."""
    if not raw:
        return None
    if raw[0] not in (1, 2) or len(raw) != (15 if raw[0] == 1 else 16):
        raise ValueError(f"not a time of Go's: {raw[:16].hex()}")
    seconds, nanoseconds = struct.unpack_from(">qI", raw, 1)
    if nanoseconds >= 10 ** 9:
        raise ValueError(f"not a time of Go's: {raw[:16].hex()}")
    if seconds == 0:
        return None
    return (seconds - 62135596800) * 10 ** 9 + nanoseconds      # Go counts from the year 1


def varint(raw: bytes) -> int:
    """A signed number as Go's binary.PutVarint writes it."""
    value = uvarint(raw)
    return value >> 1 ^ -(value & 1)


def uvarint(raw: bytes) -> int:
    value = 0
    for i, byte in enumerate(raw[:10]):
        value |= (byte & 0x7F) << 7 * i
        if byte < 0x80:
            return value
    raise ValueError(f"not a number of Go's: {raw[:10].hex()}")
