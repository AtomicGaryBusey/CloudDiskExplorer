"""ReiserFS 3.5 and 3.6, read: its tree's files and folders, their times, owners and contents. Written from the
format's descriptions (Florian Buchholz's "The structure of the Reiser file system"; Gerson Kurz's rfstool notes),
with Linux's fs/reiserfs headers (GPL-2) as reference only: no code is taken from them.

The superblock is at 64 KiB (at 8 KiB in 3.5's original layout). Everything else is one balanced tree from
s_root_block: internal nodes (level 2 and up: keys, then a block pointer more than keys) and leaves (level 1: item
heads from the front, item bodies from the back). Every object's items share a key prefix (dir_id, objectid): its
stat data (mode, owner, size, times), a directory's entries, a file's direct items (bytes held in the leaf: a small
file, or a large one's tail) and indirect items (the block numbers of its data). A key's offset and type are a 3.5
key's two 32-bit fields (type 0 stat data, 0xFFFFFFFE indirect, 0xFFFFFFFF direct, 500 directory) or a 3.6 key's
64-bit field (type in its top 4 bits: 0, 1 indirect, 2 direct, 3 directory); the item head's version says which.
File offsets in keys start at 1. The root directory's key is (1, 2).

The whole tree is walked from the root, bounded (MAX_NODES nodes, MAX_ITEMS items): no key comparisons are needed,
and a damaged node is skipped with a note rather than ending the walk; objects that no name leads to are listed at the root. The journal's committed transactions (a
descriptor block ending "ReIsErLB", the logged blocks, a commit block with the same transaction ID and length) give
earlier copies of leaves: `history` lists the objects whose stat data they hold and the live tree does not (deleted
files). Transactions Linux would replay at its next mount are not put in place here, but said (`_find_pending`). Not read yet: deleted items left in free blocks outside the journal, and 3.6's extended attributes (kept as
files under a hidden .reiserfs_priv folder, which is listed as it is).
"""

from __future__ import annotations

import bisect
import heapq
import io
import stat as statmod
import struct
from dataclasses import dataclass, field

from . import bounded
from .names import entry_name, escape_component
from .unread import IN_PART, NO_DOT, damage

SUPERBLOCK_AT = (0x10000, 0x2000)
MAGICS = {b"ReIsErFs": "3.5", b"ReIsEr2Fs": "3.6", b"ReIsEr3Fs": "3.6 (journal on another device)"}
ROOT = (1, 2)
ROOT_PARENT = (0, 1)                # what the root directory's ".." names
SAVED = 0xFFFFFFFF                  # the first part of the keys of Linux's own notes on files to be freed or cut
MAX_NODES = 2_000_000
MAX_ITEMS = 20_000_000
MAX_DEPTH = 64
MAX_FILE_RUNS = 1_000_000
MAX_HISTORY_OBJECTS = 1_000_000     # objects and names `history` keeps from the journal's copies
MAX_FREE_SCAN = 1 << 24             # free blocks `history` reads looking for stale leaves (64 GiB of 4 KiB blocks)
FREE_RUN = 256                      # free blocks read at once
TYPE_STAT, TYPE_INDIRECT, TYPE_DIRECT, TYPE_DIRECTORY = 0, 1, 2, 3
LOST_PART = "a part of the tree that can hold entries of it could not be read: names in it can be missing"
NO_STAT = "its stat data was not found in the tree: its kind, size and times are not known"
NO_NAME = "no folder has an entry for it, as where a part of the tree is damaged: its name and its place are not known"
OUT_OF_PLACE = ("no folder has an entry for it, and it lies where the tree's keys do not lead to it: it can be left from an "
                "earlier state of the volume")
UNLINKED = "it has no links left: it was deleted while a program had it open, and never freed"
V1_TYPES = {0: TYPE_STAT, 0xFFFFFFFE: TYPE_INDIRECT, 0xFFFFFFFF: TYPE_DIRECT, 500: TYPE_DIRECTORY}


class ReiserError(Exception):
    pass


@dataclass
class Entry:
    path: str
    name: str
    kind: str                     # file | dir | symlink | other
    size: int
    ref: int = 0                  # dir_id << 32 | objectid
    runs: list = field(default_factory=list)   # (byte offset in the volume, length)
    btime: int | None = None
    mtime: int | None = None
    ctime: int | None = None
    atime: int | None = None
    link: str | None = None
    attributes: int | None = None  # the POSIX mode
    uid: int | None = None
    gid: int | None = None
    links: int | None = None
    deleted: bool = False
    note: str | None = None        # what is damaged or odd in it


def _ns(seconds: int | None) -> int | None:
    return seconds * 1_000_000_000 if seconds else None


def superblock(fh) -> dict | None:
    """The superblock's fields, or None when the volume holds none."""
    for at in SUPERBLOCK_AT:
        try:
            fh.seek(at)
            raw = fh.read(204)
        except (OSError, ValueError):
            continue
        if len(raw) < 204:
            continue
        magic = raw[52:64].split(b"\0", 1)[0]
        if magic not in MAGICS:
            continue
        (blocks, free, root, journal, journal_device, journal_size, *_rest) = struct.unpack_from("<11I", raw, 0)
        block_size, oid_max, oid_cur, state = struct.unpack_from("<4H", raw, 44)
        hash_code, = struct.unpack_from("<I", raw, 64)
        height, bitmaps, version = struct.unpack_from("<3H", raw, 68)
        label = raw[100:116].split(b"\0", 1)[0].decode("utf-8", "replace") if len(raw) >= 116 else ""
        return {"offset": at, "magic": magic.decode(), "version": MAGICS[magic], "block_count": blocks,
                "free_blocks": free, "root_block": root, "journal_block": journal, "journal_size": journal_size,
                "journal_device": journal_device,
                "block_size": block_size, "state": state, "hash": {1: "tea", 2: "yura (rupasov)", 3: "r5"}.get(
                    hash_code, f"unknown ({hash_code})"), "tree_height": height, "bitmaps": bitmaps,
                "fs_version": version, "label": label if at == 0x10000 else ""}
    return None


def is_reiserfs(fh) -> bool:
    return superblock(fh) is not None


def _key(raw: bytes, at: int, v2: bool) -> tuple[int, int, int, int]:
    """(dir_id, objectid, offset, type) of the 16-byte key at `at`."""
    dir_id, objectid = struct.unpack_from("<II", raw, at)
    if v2:
        packed, = struct.unpack_from("<Q", raw, at + 8)
        return dir_id, objectid, packed & ((1 << 60) - 1), packed >> 60
    offset, uniqueness = struct.unpack_from("<II", raw, at + 8)
    return dir_id, objectid, offset, V1_TYPES.get(uniqueness, -1)


def _first_of(spans: list[tuple[int, int]]) -> list[tuple[int, int, int]]:
    """[(which, from, to)], apart and in order: every place the spans [from, to) hold, each from the first span in the
    list that holds it."""
    order = sorted((lo, n) for n, (lo, hi) in enumerate(spans) if 0 <= lo < hi)
    out: list[tuple[int, int, int]] = []
    here: list[tuple[int, int]] = []            # a heap of (which, its end) that began at or before `at`
    at = i = 0
    while i < len(order) or here:
        if not here:
            at = max(at, order[i][0])
        while i < len(order) and order[i][0] <= at:
            heapq.heappush(here, (order[i][1], spans[order[i][1]][1]))
            i += 1
        while here and here[0][1] <= at:
            heapq.heappop(here)
        if not here:
            continue
        which, end = here[0]
        if i < len(order):
            end = min(end, order[i][0])
        if out and out[-1][0] == which and out[-1][2] == at:
            out[-1] = (which, out[-1][1], end)
        else:
            out.append((which, at, end))
        at = end
    return out


def _node_key(node: bytes, at: int) -> tuple[int, int, int, int]:
    """An internal node's key: of the 3.6 form where its top 4 bits are one of that form's types."""
    return _key(node, at, node[at + 15] >> 4 in (TYPE_INDIRECT, TYPE_DIRECT, TYPE_DIRECTORY))


class ReiserFS:
    def __init__(self, fh):
        self.fh = fh
        sb = superblock(fh)
        if sb is None:
            raise ReiserError("no ReiserFS superblock")
        if sb["block_size"] not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
            raise ReiserError(f"block size {sb['block_size']} is not a power of 2 a ReiserFS volume uses")
        if not 0 < sb["root_block"] < sb["block_count"]:
            raise ReiserError(f"the root block {sb['root_block']} is outside the volume ({sb['block_count']} blocks)")
        self.sb, self.block_size = sb, sb["block_size"]
        self.run_unit = self.block_size          # files.open_entry: runs in whole blocks (they were rounded to 2 KiB)
        self.problems: list[str] = bounded.Notes()
        self.unreadable: dict[str, str] = {}
        self.not_read: list[str] = []           # what of the journal and of free space `history` could not read
        self._entries: list[Entry] | None = None
        self._by_ref: dict[int, Entry] = {}
        self.pending: dict[int, int] = {}       # block -> the journal block of what a replay would put there
        self._replayed = False                  # while reading the tree as a replay would leave it
        self.lost: list = []                    # (first key, the key past them) of what the tree's lost nodes held
        self.tree_nodes: set[int] = set()       # the blocks the live tree's nodes are in, once items() has read it
        self.root_entry = Entry("/", "", "dir", 0, ROOT[0] << 32 | ROOT[1])

    def describe(self) -> str:
        label = f", label {self.sb['label']!r}" if self.sb["label"] else ""
        return (f"ReiserFS {self.sb['version']}, {self.block_size}-byte blocks, {self.sb['block_count']} blocks"
                f"{label}")

    def block(self, number: int) -> bytes:
        if not 0 <= number < self.sb["block_count"]:
            raise ReiserError(f"block {number} is outside the volume")
        if self._replayed:
            number = self.pending.get(number, number)
        try:
            self.fh.seek(number * self.block_size)
            data = self.fh.read(self.block_size)
        except OSError as exc:
            if damage(exc) is None:
                raise
            raise ReiserError(f"block {number} cannot be read ({exc})") from exc
        if len(data) < self.block_size:
            raise ReiserError(f"block {number} is cut short")
        return data

    # -- the tree ----------------------------------------------------------------------------------------------

    def items(self):
        """(key, item version, entry count, body, volume offset of the body, whether its key is between those the nodes
        above give its leaf) of every item in every leaf the tree reaches. Linux finds an item by those keys, so one
        outside them is there no more to it: a tree half written, as on a volume taken while in use, has some."""
        root = self.sb["root_block"]
        if self._replayed and self.sb["offset"] % self.block_size == 0:
            root, = struct.unpack_from("<I", self.block(self.sb["offset"] // self.block_size), 8)
        stack, seen, nodes, count = [(root, 0, None, None)], set(), 0, 0
        bs = self.block_size
        self.lost = lost = []
        while stack:
            number, depth, low, high = stack.pop()
            if number in seen or depth > MAX_DEPTH:
                self.problems.append(f"tree node {number}: " + (
                    "the tree leads to it twice" if number in seen else f"more than {MAX_DEPTH} levels down"))
                lost.append((low, high))
                continue
            seen.add(number)
            self.tree_nodes = seen
            nodes += 1
            if nodes > MAX_NODES:
                self.problems.append(f"more than {MAX_NODES} tree nodes: the rest are not read")
                lost += [(low, high), *((n[2], n[3]) for n in stack)]
                return
            try:
                node = self.block(number)
            except ReiserError as exc:
                self.problems.append(f"tree node {number}: {exc}")
                lost.append((low, high))
                continue
            level, nr, free = struct.unpack_from("<3H", node, 0)
            if level > 1:                       # internal: nr keys, then nr + 1 children
                if 24 + 16 * nr + 8 * (nr + 1) > bs:
                    self.problems.append(f"internal node {number}: {nr} keys do not fit its block")
                    lost.append((low, high))
                    continue
                at = 24 + 16 * nr
                children = [struct.unpack_from("<I", node, at + 8 * i)[0] for i in range(nr + 1)]
                keys = [low, *(_node_key(node, 24 + 16 * i) for i in range(nr)), high]
                for i in range(1, nr + 1):          # never wider than the node itself is given
                    if low and keys[i] < low or high and keys[i] > high:
                        keys[i] = low if low and keys[i] < low else high
                stack.extend((children[i], depth + 1, keys[i], keys[i + 1]) for i in reversed(range(nr + 1)))
                continue
            if level != 1:
                self.problems.append(f"tree node {number}: level {level} is not a node's")
                lost.append((low, high))
                continue
            whole = 0
            for item in self._leaf_items(node, number, self.problems):
                count += 1
                if count > MAX_ITEMS:
                    self.problems.append(f"more than {MAX_ITEMS} items: the rest are not read")
                    lost += [(low, high), *((n[2], n[3]) for n in stack)]
                    return
                whole += 1
                yield *item, not (low and item[0] < low or high and item[0] >= high)
            if whole < nr:
                lost.append((low, high))

    def _is_node(self, raw: bytes) -> bool:
        """Whether `raw` is a whole tree node: a leaf whose every item is inside it, or an internal node whose every child
        is a block of the volume. (With data=journal the journal holds copies of file data too.)"""
        level, nr = struct.unpack_from("<2H", raw, 0)
        if level == 1:
            return nr > 0 and sum(1 for _ in self._leaf_items(raw, 0, None)) == nr
        if not 1 < level <= MAX_DEPTH or not nr or 24 + 16 * nr + 8 * (nr + 1) > len(raw):
            return False
        return all(0 < struct.unpack_from("<I", raw, 24 + 16 * nr + 8 * i)[0] < self.sb["block_count"]
                   for i in range(nr + 1))

    def _leaf_items(self, node: bytes, number: int, problems: list | None):
        """(key, v2, entry count or free space, body, volume offset of the body) of each item of leaf `node`, which
        was read from block `number` (a journal copy's real block, for those)."""
        bs = self.block_size
        nr, = struct.unpack_from("<H", node, 2)
        if 24 + 24 * nr > bs:
            if problems is not None:
                problems.append(f"leaf {number}: {nr} item heads do not fit its block")
            return
        for i in range(nr):
            head = 24 + 24 * i
            count_or_free, length, location, version = struct.unpack_from("<4H", node, head + 16)
            if location + length > bs or location < 24 + 24 * nr:
                if problems is not None:
                    problems.append(f"leaf {number}: item {i} lies outside its block")
                continue
            v2 = (version & 0x7FFF) == 1
            yield _key(node, head, v2), v2, count_or_free, node[location:location + length], \
                number * bs + location

    # -- objects -----------------------------------------------------------------------------------------------

    def _gather(self):
        stats, dirs, data = {}, {}, {}
        astray = []
        for (dir_id, objectid, offset, kind), v2, count, body, where, placed in self.items():
            obj = (dir_id, objectid)
            if not placed:
                astray.append((obj, offset, kind, v2, count, body, where))
            elif kind == TYPE_STAT:
                stats.setdefault(obj, (v2, body))
            elif kind == TYPE_DIRECTORY:
                dirs.setdefault(obj, []).extend(
                    self._entries_of(body, count, f"directory {dir_id}/{objectid}"))
            elif kind in (TYPE_INDIRECT, TYPE_DIRECT):
                data.setdefault(obj, bounded.Capped(MAX_FILE_RUNS)).add((offset, kind, body, where))
        self.out_of_place = set()               # the objects whose stat data or entries are only there
        # items out of place: only what the tree has nothing else of
        had = {TYPE_STAT: set(stats), TYPE_DIRECTORY: set(dirs), TYPE_DIRECT: set(data)}
        used = 0
        for obj, offset, kind, v2, count, body, where in astray:
            if obj in had.get(TYPE_DIRECT if kind == TYPE_INDIRECT else kind, (obj,)):
                continue
            used += 1
            if kind in (TYPE_STAT, TYPE_DIRECTORY):
                self.out_of_place.add(obj)
            if kind == TYPE_STAT:
                stats.setdefault(obj, (v2, body))
            elif kind == TYPE_DIRECTORY:
                dirs.setdefault(obj, []).extend(self._entries_of(body, count, f"directory {obj[0]}/{obj[1]}"))
            else:
                data.setdefault(obj, bounded.Capped(MAX_FILE_RUNS)).add((offset, kind, body, where))
        if astray:
            self.problems.append(f"{len(astray)} item(s) lie in leaves where the tree's keys do not lead to them (a tree "
                                 f"half written, or damaged): {used} used, as nothing else is there of their objects")
        for (dir_id, objectid), pieces in data.items():
            if pieces.dropped:
                self.problems.append(f"object {dir_id}/{objectid} has more than {MAX_FILE_RUNS} data items: "
                                     f"{pieces.dropped} not used, so its contents there read as zeros")
        return stats, dirs, data

    def _entries_of(self, body: bytes, count: int, where: str | None = None):
        """[(name, the key (dir_id, objectid) it names, what is odd of it or None)] of a directory item. Each entry says
        where its name starts, and the name ends where the one before it starts. An entry whose place is damaged costs
        only its own name, which is then in the next one's bytes: it is taken from there where they part (they are
        padded with zeros), and is said to be in them where they do not. (The listing ended at the first such entry, so
        two bytes changed hid every later name of the folder, unsaid.) `where`: names the directory in the notes; None
        for the journal's copies and stale leaves, which give none."""
        out = []
        fits = len(body) // 16
        if count > fits and where:
            self.problems.append(f"{where}: an item of {count} entries has room for {fits}: only those are read")
        count = min(count, fits)
        heads = [struct.unpack_from("<IIIHH", body, 16 * i) for i in range(count)]
        inside = [i for i in range(count) if 16 * count <= heads[i][3] < len(body)]
        kept = bounded.in_order([-heads[i][3] for i in inside])
        sound = {inside[n] for n in kept}
        end, waiting = len(body), []
        for i, (_hash, dir_id, objectid, location, state) in enumerate(heads):
            hidden = None if state & 0x4 else ("it is marked as not visible (Linux does not show it, as it does an entry "
                                               "whose rename was not finished)")        # DEH_Visible: bit 2
            if i not in sound:
                waiting.append(((dir_id, objectid), hidden))
                continue
            region, end = body[location:end], location
            name = region.split(b"\0", 1)[0]
            said = [hidden]
            if waiting:
                parts = [part for part in region.split(b"\0") if part]
                apart = len(parts) == len(waiting) + 1
                for n, (child, also) in enumerate(waiting):     # the names lie from the last entry's to the first's
                    lost = "the place of its name is damaged"
                    out.append((parts[-1 - n] if apart else b"", child, "; ".join(filter(None, [
                        f"{lost}: this is the name found there" if apart else
                        f"{lost}: its name is among the bytes of the next entry's", also]))))
                if not apart:
                    name = region.rstrip(b"\0").replace(b"\0", b" ")
                    said.append(f"its name holds that of {len(waiting)} entry(ies) before it, whose place is damaged")
                waiting = []
            out.append((name, (dir_id, objectid), "; ".join(filter(None, said)) or None))
        out += [(b"", child, "; ".join(filter(None, ["the place of its name is damaged: the name is not known", also])))
                for child, also in waiting]
        return out

    @staticmethod
    def _stat(v2: bool, body: bytes) -> dict:
        if v2 and len(body) >= 44:
            mode, _, nlink, size, uid, gid, atime, mtime, ctime = struct.unpack_from("<HHIQIIIII", body, 0)
        elif len(body) >= 32:
            mode, nlink, uid, gid, size, atime, mtime, ctime = struct.unpack_from("<HHHHIIII", body, 0)
        else:
            return {}
        return {"mode": mode, "links": nlink, "size": size, "uid": uid, "gid": gid, "atime": atime,
                "mtime": mtime, "ctime": ctime}

    def _is_lost(self):
        """A function of an object: whether a node of the tree that could not be read can have held items of it."""
        spans = []
        for low, high in sorted((low or (0,), high or (1 << 32,)) for low, high in self.lost):
            if spans and low <= spans[-1][1]:
                spans[-1][1] = max(spans[-1][1], high)
            else:
                spans.append([low, high])
        starts = [low for low, _ in spans]

        def asked(obj) -> bool:
            last = bisect.bisect_left(starts, (*obj, 1 << 64)) - 1      # the last that starts before the object's end
            return last >= 0 and spans[last][1] > (*obj, 0, 0)
        return asked

    def entries(self) -> list[Entry]:
        if self._entries is not None:
            return self._entries
        self._find_pending()
        stats, dirs, data = self._gather()
        self._data, is_lost = data, self._is_lost()
        out: list[Entry] = []
        root = self._stat(*stats[ROOT]) if ROOT in stats else {}
        self.root_entry.mtime, self.root_entry.ctime = _ns(root.get("mtime")), _ns(root.get("ctime"))
        self.root_entry.atime, self.root_entry.attributes = _ns(root.get("atime")), root.get("mode")
        paths = bounded.Paths()
        shared: dict = {}                    # what the names of one object share: its runs and link, built once
        stack, walked, reached = [("/", ROOT, ROOT_PARENT)], {}, {ROOT}
        places: dict[int, str] = {}          # a folder's number -> its path
        at_root: set[str] = set()            # the names in the root folder

        def put(child_path: str, text: str, child, parent, note: str | None) -> None:
            """Lists the object `child` under a path."""
            reached.add(child)
            info = self._stat(*stats[child]) if child in stats else {}
            mode = info.get("mode")
            kind = ("dir" if statmod.S_ISDIR(mode) else "file" if statmod.S_ISREG(mode) else "symlink"
                    if statmod.S_ISLNK(mode) else "other") if mode is not None else "dir" if child in dirs else "other"
            notes = [note, None if info else NO_STAT, UNLINKED if info.get("links") == 0 else None]
            size, link, runs = 0 if kind == "dir" else info.get("size", 0), None, []
            if kind in ("file", "symlink"):
                if child not in shared:
                    if kind == "symlink":
                        try:
                            link = self._read(child, size, 4096).decode("utf-8", "backslashreplace")
                        except ReiserError as exc:
                            self.problems.append(f"{child_path}: link target not read: {exc}")
                    shared[child] = *self._runs(child, size), link
                runs, missing, link = shared[child]
                if missing:
                    notes.append(f"the tree holds nothing for {missing} of its {size} bytes: they are given as zeros, and "
                                 "are not known")
            said = "; ".join(filter(None, notes)) or None
            if said:
                self.problems.append(f"{child_path}: {said}")
            entry = Entry(child_path, text, kind, size, child[0] << 32 | child[1], runs, mtime=_ns(info.get("mtime")),
                          ctime=_ns(info.get("ctime")), atime=_ns(info.get("atime")), link=link, attributes=mode,
                          uid=info.get("uid"), gid=info.get("gid"), links=info.get("links"), note=said)
            out.append(entry)
            self._by_ref[entry.ref] = entry
            if kind == "dir":
                # one named "." or "..", or with a damaged name, last: a folder is listed at its own place first
                stack.insert(0 if note else len(stack), (child_path, child, parent))

        nameless = None                      # once every name is followed: the objects none led to
        while stack or nameless is None or nameless:
            if not stack:
                if nameless is None:
                    left = [obj for obj in {**stats, **dirs} if obj not in reached]
                    inside = {child for obj in left for name, child, _ in dirs.get(obj, []) if name not in (b".", b"..")}
                    # first those that no other of them names; then what is left, folders that name each other
                    nameless = [obj for obj in left if obj in inside][::-1] + [obj for obj in left if obj not in inside][::-1]
                    continue
                obj = nameless.pop()
                text = f"(object {obj[0]}-{obj[1]})"         # one name: with a slash it would be in a folder there is not
                if obj not in reached and paths.take(f"/{text}"):
                    # an object's key starts with the number of the folder it was made in, and keeps it when it is moved
                    made_in = places.get(obj[0])
                    put(f"/{text}", text, obj, None, "; ".join(filter(None, [
                        OUT_OF_PLACE if obj in self.out_of_place else NO_NAME,
                        f"it was made in the folder {bounded.short(made_in, 400)}" if made_in else None,
                        "another entry of this folder has the same name" if text in at_root else None])))
                continue
            path, obj, parent = stack.pop()
            if obj in walked:
                self.problems.append(f"{path}: the same folder as {walked[obj]}: its names are listed there only")
                continue
            walked[obj] = path
            places.setdefault(obj[1], path)
            broken = [LOST_PART if is_lost(obj) else None,
                      None if any(name == b"." and child == obj for name, child, _ in dirs.get(obj, [])) else NO_DOT]
            if any(broken):
                self.unreadable[path] = IN_PART + "; ".join(filter(None, broken))
            named: set[str] = at_root if obj == ROOT else set()
            for name, child, odd in dirs.get(obj, []):
                if name == b"." and child == obj or name == b".." and parent in (child, None):
                    continue
                text, dots = entry_name(name.decode("utf-8", "backslashreplace"))
                notes = [odd, dots if name or not odd else None]
                if text in named and name:
                    notes.append("another entry of this folder has the same name")
                named.add(text)
                child_path = f"/{text}" if path == "/" else f"{path}/{text}"
                if not paths.take(child_path):
                    continue
                put(child_path, text, child, obj, "; ".join(filter(None, notes)) or None)
        alone = sum(obj not in reached and obj[0] != SAVED for obj in data)
        if alone:
            self.problems.append(f"{alone} object(s) have contents in the tree, but neither a name nor stat data: not listed")
        for said in paths.notes():
            self.problems.always(said)
        self._entries = out
        return out

    def entry(self, ref: int) -> Entry:
        self.entries()
        if ref == self.root_entry.ref:
            return self.root_entry
        found = self._by_ref.get(ref)
        if found is None:
            raise ReiserError(f"no object {ref >> 32}/{ref & 0xFFFFFFFF} in the tree")
        return found

    # -- contents ----------------------------------------------------------------------------------------------

    def _pieces(self, obj, size: int, items=None):
        """(file offset, length, volume offset or None for a hole, bytes for a direct item) in file order; `items`:
        (key offset, type, body, where) of the object's data items, when not the live tree's: these are of several
        times, the newest first, and an older one gives only what no newer one does."""
        out = []
        bs = self.block_size
        if items is not None:
            spans = [(i[0] - 1, min(size, i[0] - 1 + (len(i[2]) if i[1] == TYPE_DIRECT else len(i[2]) // 4 * bs)))
                     for i in items]
            for n, lo, hi in _first_of(spans):
                out.extend(self._item_part(items[n], lo, hi))
            return out
        for offset, kind, body, where in sorted(self._data.get(obj, []), key=lambda p: p[0]):
            start = offset - 1                  # key offsets start at 1
            if kind == TYPE_DIRECT:
                out.append((start, min(len(body), max(0, size - start)), None, body))
                continue
            for i in range(len(body) // 4):
                number, = struct.unpack_from("<I", body, 4 * i)
                here = start + i * bs
                if here >= size:
                    break
                if number >= self.sb["block_count"]:        # no block of the volume: nothing is known of this part
                    continue
                out.append((here, min(bs, size - here), number * bs if number else None, None))
        return out

    def _item_part(self, item, lo: int, hi: int):
        """The pieces, as _pieces gives them, of the part [lo, hi) of the file that one data item holds."""
        offset, kind, body, _where = item
        bs, start = self.block_size, offset - 1
        if kind == TYPE_DIRECT:
            yield lo, hi - lo, None, body[lo - start:hi - start]
            return
        while lo < hi:
            n, into = divmod(lo - start, bs)
            number, = struct.unpack_from("<I", body, 4 * n)
            length = min(bs - into, hi - lo)
            if number >= self.sb["block_count"]:        # no block of the volume, as in _pieces
                lo += length
                continue
            yield lo, length, number * bs + into if number else None, None
            lo += length

    def _runs(self, obj, size: int) -> tuple[list[tuple[int, int]], int]:
        """The runs of a file's blocks, and how many of its bytes the tree holds nothing for (not a hole: that it says)."""
        runs: list[list[int]] = []
        end = missing = 0
        for start, length, at, inline in self._pieces(obj, size):
            missing += max(0, start - end)
            end = max(end, start + length)
            if at is None or inline is not None:
                continue
            if runs and runs[-1][0] + runs[-1][1] == at:
                runs[-1][1] += length
            else:
                runs.append([at, length])
        return [(a, n) for a, n in runs], missing + max(0, size - end)

    def _read(self, obj, size: int, limit: int | None = None) -> bytes:
        want = size if limit is None else min(size, limit)
        out = bytearray(want)
        for start, length, at, inline in self._pieces(obj, want):
            if start >= want:
                break
            length = min(length, want - start)
            if inline is not None:
                out[start:start + length] = inline[:length]
            elif at is not None:
                block, into = divmod(at, self.block_size)
                out[start:start + length] = self.block(block)[into:into + length]
        return bytes(out)

    # -- the journal: leaves as they were ---------------------------------------------------------------------

    def _not_read(self, said: str) -> None:
        """Notes what `history` did not read, once (the journal is read more than once). Kept apart from what is wrong with
        the live tree, whose notes can be so many that no more are kept."""
        if said not in self.not_read:
            self.not_read.append(said)
            self.problems.append(said)

    def free_leaves(self, log=lambda m: None):
        """(block number, its bytes) of each block the bitmaps mark free that still looks like a leaf (level 1, item
        heads that fit): a leaf the tree let go when it shrank (files deleted), not yet written over. Read in runs of
        free blocks, at most MAX_FREE_SCAN of them."""
        bs, count = self.block_size, self.sb["block_count"]
        per = bs * 8
        first_bitmap = 0x10000 // bs + 1
        scanned = bad = unmapped = 0

        def tell() -> None:
            if unmapped:
                self._not_read(f"{unmapped} bitmap block(s) could not be read: which of the blocks they tell of are free is not "
                               "known, and none was looked at")
            if bad:
                self._not_read(f"{bad} free block(s) could not be read: deleted files whose records lie there are missing")

        for group in range(-(-count // per)):
            try:
                bitmap = self.block(first_bitmap if group == 0 else group * per)
            except ReiserError:
                unmapped += 1
                continue
            run: list[int] = []
            for bit in range(min(per, count - group * per) + 1):
                free = bit < min(per, count - group * per) and not bitmap[bit >> 3] >> (bit & 7) & 1
                if free and (not run or run[-1] == group * per + bit - 1) and len(run) < FREE_RUN:
                    run.append(group * per + bit)
                    continue
                if run:
                    if scanned + len(run) > MAX_FREE_SCAN:
                        self._not_read(f"more than {MAX_FREE_SCAN} free blocks: the rest not scanned for stale leaves")
                        tell()
                        return
                    scanned += len(run)
                    try:
                        self.fh.seek(run[0] * bs)
                        data = self.fh.read(len(run) * bs)
                    except OSError as exc:
                        if damage(exc) is None:
                            raise
                        data = bytearray()              # one by one: zeros, which are no leaf, for one not read
                        for block in run:
                            try:
                                data += self.block(block)
                            except ReiserError:
                                bad += 1
                                data += bytes(bs)
                    for i, block in enumerate(run):
                        raw = data[i * bs:(i + 1) * bs]
                        if len(raw) < bs:
                            break
                        level, nr, free_space = struct.unpack_from("<3H", raw, 0)
                        if level == 1 and 0 < nr <= (bs - 24) // 24 and free_space <= bs - 24 - 24 * nr:
                            yield block, raw
                run = [group * per + bit] if free else []
        tell()
        log(f"{scanned} free block(s) scanned for stale leaves")

    def journal_copies(self):
        """(transaction ID, the block's real number, its journal block, its bytes) of every block each complete
        transaction in the journal logged (its descriptor and commit blocks agree)."""
        bs, start, size = self.block_size, self.sb["journal_block"], self.sb["journal_size"]
        if not 0 < size <= self.sb["block_count"] - start:
            self._not_read(f"journal of {size} blocks at {start}: outside the volume, not read")
            return
        half = (bs - 24) // 4
        claimed: set[int] = set()       # each journal block once, whatever transactions claim it
        bad = 0                         # those that cannot be read: each is asked for here once
        for offset in range(size):
            try:
                desc = self.block(start + offset)
            except ReiserError:
                bad += 1
                continue
            if desc[bs - 12:bs - 4] != b"ReIsErLB":
                continue
            trans, length = struct.unpack_from("<II", desc, 0)
            if not 0 < length <= min(2 * half, size - 2):
                continue
            try:
                commit = self.block(start + (offset + 1 + length) % size)
            except ReiserError:
                continue
            if struct.unpack_from("<II", commit, 0) != (trans, length):
                continue                        # not committed (or written over since): not used
            reals = [struct.unpack_from("<I", desc, 12 + 4 * i)[0] if i < half else
                     struct.unpack_from("<I", commit, 8 + 4 * (i - half))[0] for i in range(length)]
            for i, real in enumerate(reals):
                where = start + (offset + 1 + i) % size
                if where in claimed:
                    continue
                claimed.add(where)
                try:
                    raw = self.block(where)
                except ReiserError:
                    continue
                yield trans, real, where, raw
        if bad:
            self._not_read(f"{bad} block(s) of the journal could not be read: earlier states and deleted files that they "
                           "hold are missing")

    def _find_pending(self):
        """Fills `pending` from the journal's transactions that Linux would replay when it mounts the volume: from where
        the journal's header (the block after its last) says, each with the next ID and of the newest mount. Those whose
        blocks are in place already change nothing, and are not said."""
        bs, start, size = self.block_size, self.sb["journal_block"], self.sb["journal_size"]
        if self.sb["journal_device"] or not 0 < size < self.sb["block_count"] - start:
            return
        half, found, count = (bs - 24) // 4, {}, 0
        try:
            last, offset, mount = struct.unpack_from("<3I", self.block(start + size), 0)
            offset, trans = (offset, last + 1) if last and offset < size else (0, None)     # none was put in place yet
            left = size
            while left > 0:
                desc = self.block(start + offset)
                number, length, mounted = struct.unpack_from("<3I", desc, 0)
                if desc[bs - 12:bs - 4] != b"ReIsErLB" or trans not in (None, number) or trans and mounted != mount or \
                        not 0 < length <= min(2 * half, size - 2):
                    break
                commit = self.block(start + (offset + 1 + length) % size)
                if struct.unpack_from("<II", commit, 0) != (number, length):
                    break
                for i in range(length):
                    real, = struct.unpack_from("<I", desc if i < half else commit, 12 + 4 * i if i < half else
                                               8 + 4 * (i - half))
                    found[real] = start + (offset + 1 + i) % size
                count, trans, mount = count + 1, number + 1, mounted
                offset, left = (offset + length + 2) % size, left - length - 2
            self.pending = {real: held for real, held in found.items()
                            if real < self.sb["block_count"] and self.block(real) != self.block(held)}
        except ReiserError as exc:
            self.problems.append(f"the journal's transactions not checked for ones to replay ({exc})")
        if self.pending:
            self.problems.append(
                f"the journal holds changes of {len(self.pending)} block(s), in its last {count} transaction(s), that are "
                f"not in place yet: Linux puts them there when it mounts the volume. Listed as the volume has it now, so "
                f"files changed last may be missing or as they were (reiserfs-deleted reads the journal)")

    def history(self, log=lambda m: None) -> list[dict]:
        """Objects whose stat data the journal's copies of leaves, or leaves left in free space, hold and the live
        tree does not: deleted files and folders, each from its newest copy (the journal's before free space's), with
        the name and folder a directory entry there gave it, and the data its items there name. "blocks": the runs of
        blocks its indirect items name, (first, count, the item's transaction or -1 for free space). `self.node_copies`
        is then (transaction or -1, block) of the copies of tree nodes seen: what those blocks held at that time."""
        live = {e.ref: e for e in self.entries()}
        live[self.root_entry.ref] = self.root_entry
        noted, self.problems = self.problems, []        # entries() has said what is wrong in the live tree
        nodes, coming = set(), {}
        try:
            stats, _, _ = self._gather()
            nodes = self.tree_nodes
            if self.pending:
                self._replayed = True
                coming, _, _ = self._gather()
        finally:
            self.tree_nodes, self._replayed = nodes, False
            self.problems = noted
        # `rank`: (transaction, 0), or (-1, a time) of free space, whose leaves tell no other order than their times
        found: dict = {}            # obj -> (rank, v2, body, journal block, real block)
        named: dict = {}            # obj -> (rank, parent obj, name)
        items: dict = {}            # obj -> {key offset: (rank, type, body, where)}
        leaves = read = 0
        full = False
        self.node_copies = bounded.Capped(MAX_NODES)             # (transaction, block)
        def sources():                  # the journal's copies first; then leaves left in free space, ranked below
            for trans, real, where, raw in self.journal_copies():
                yield trans, real, where, raw
            for block, raw in self.free_leaves(log):
                yield -1, block, None, raw
        for trans, real, where, raw in sources():
            if self._is_node(raw):
                self.node_copies.add((trans, real))
            level, nr = struct.unpack_from("<2H", raw, 0)
            if level != 1 or not nr:
                continue
            leaves += 1
            here = where if where is not None else real      # the block these bytes were read from
            rank = trans, 0 if trans >= 0 else max((self._stat(v2, body).get("ctime", 0) for key, v2, _, body, _ in
                                                    self._leaf_items(raw, here, None) if key[3] == TYPE_STAT), default=0)
            for (dir_id, objectid, offset, kind), v2, count, body, at in self._leaf_items(raw, here, None):
                read += 1
                if read > MAX_ITEMS or len(found) + len(named) + len(items) > 3 * MAX_HISTORY_OBJECTS:
                    full = True
                    break
                obj = (dir_id, objectid)
                if kind == TYPE_STAT and obj not in stats:
                    own = rank if trans >= 0 else (-1, self._stat(v2, body).get("ctime", 0))
                    if obj not in found or own > found[obj][0]:
                        found[obj] = (own, v2, body, where, real)
                elif kind == TYPE_DIRECTORY:
                    for name, child, _odd in self._entries_of(body, count):
                        if child not in stats and name not in (b"", b".", b"..") and (
                                child not in named or rank > named[child][0]):
                            named[child] = (rank, obj, name)
                elif kind in (TYPE_INDIRECT, TYPE_DIRECT) and obj not in stats:
                    held = items.setdefault(obj, {})
                    if (offset not in held or rank > held[offset][0]) and len(held) < MAX_FILE_RUNS:
                        # the item's own place, as the leaf gives it: raw.index(body) found the first bytes like it,
                        # another item's when two were alike (the engineering review's D-516)
                        held[offset] = (rank, kind, body, at if kind == TYPE_DIRECT else None)
            if full:
                self._not_read(f"the journal's copies hold more than this keeps ({MAX_ITEMS} items, "
                               f"{MAX_HISTORY_OBJECTS} objects): the rest are not read")
                break
        log(f"{leaves} leaves (the journal's copies, and stale ones in free space); {len(found)} object(s) not in the "
            f"live tree")
        out = []
        for obj, ((trans, _), v2, body, where, real) in found.items():
            info = self._stat(v2, body)
            name_trans, parent, name = named.get(obj, (None, None, None))
            text = (escape_component(name.decode("utf-8", "surrogateescape").encode("utf-8", "surrogateescape")
                                     .decode("utf-8", "backslashreplace")) if name else None)
            parent_entry = live.get(parent[0] << 32 | parent[1]) if parent else None
            out.append({"object": obj, "stat": info, "transaction": trans if trans >= 0 else None,
                        "journal_block": where, "leaf": real, "name": text, "parent": parent,
                        "found_in": "journal, not replayed yet: not deleted" if obj in coming else
                        "journal" if where is not None else "free space",
                        "parent_path": parent_entry.path if parent_entry is not None else None,
                        "blocks": self._blocks_named(items.get(obj, {})),
                        "items": [(o, k, b, w) for o, (_, k, b, w) in
                                  sorted(items.get(obj, {}).items(), key=lambda i: i[1][0], reverse=True)]})
        out.sort(key=lambda f: (f["parent_path"] or "~", f["name"] or "", -(f["transaction"] or -1)))
        return out

    def _blocks_named(self, held: dict) -> list[tuple[int, int, int]]:
        out: list = []
        for (trans, _), kind, body, _ in held.values():
            if kind != TYPE_INDIRECT:
                continue
            for number, in struct.iter_unpack("<I", body[:len(body) & ~3]):
                if not 0 < number < self.sb["block_count"]:
                    continue
                if out and out[-1][2] == trans and out[-1][0] + out[-1][1] == number:
                    out[-1] = (out[-1][0], out[-1][1] + 1, trans)
                else:
                    out.append((number, 1, trans))
        return out

    def open(self, entry: Entry):
        if entry.kind == "dir":
            return io.BytesIO(b"")
        obj = (entry.ref >> 32, entry.ref & 0xFFFFFFFF)
        return _Contents(self, obj, entry.size)


class _Contents(io.RawIOBase):
    """A file's bytes, read piece by piece as asked (direct items, the blocks indirect items name, holes as zeros)."""

    def __init__(self, fs: ReiserFS, obj, size: int):
        self.fs, self.size, self.pos = fs, size, 0
        self.pieces = fs._pieces(obj, size)

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        from . import seeking

        self.pos = seeking.position(self.pos, self.size, offset, whence)
        return self.pos

    def readinto(self, buffer):
        want = min(len(buffer), self.size - self.pos)
        if want <= 0:
            return 0
        out = bytearray(want)
        end = self.pos + want
        for start, length, at, inline in self.pieces:
            lo, hi = max(start, self.pos), min(start + length, end)
            if lo >= hi:
                continue
            if inline is not None:
                out[lo - self.pos:hi - self.pos] = inline[lo - start:hi - start]
            elif at is not None:
                self.fs.fh.seek(at + lo - start)
                out[lo - self.pos:hi - self.pos] = self.fs.fh.read(hi - lo).ljust(hi - lo, b"\0")
        buffer[:want] = out
        self.pos += want
        return want
