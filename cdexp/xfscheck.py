"""check-volume on XFS: the checksum every block of a version 5 volume's own structures has.

Linux writes a CRC32C into each of these blocks as it writes the block, and with it the block's own place and the
volume's UUID. All are checked here, from the volume's bytes and not through the parser the volume is browsed with:

- each allocation group's superblock copy and headers (AGF, AGI, AGFL);
- the B+trees: free space by block and by size, inodes, free inodes, owners (rmap) and shared blocks (refcount);
- every inode of the inode B+trees, in use or free;
- for each inode in use: its lists of extents, its extended attributes (the values kept in their own blocks too), and
  a folder's or symbolic link's blocks;
- every quota record, for users, groups and projects: each has a checksum of its own, its owner's number and kind.

A block that is wrong was damaged after Linux wrote it, or changed by something else than Linux. What it holds is still
read by the other commands, which say so of the inode, list of extents and folder blocks they went through (`Own`), but
not of its extended attributes. A tree is not followed below a block that is wrong,
and what is there is said not to be checked. Not checked: files' contents (XFS keeps no checksum of them), the log's
records (`xfs-log` checks those), and the realtime device. Version 4 has no checksums.

Nothing is written.
"""

from __future__ import annotations

import stat
import struct

from .bounded import Capped
from .damaged import MAX_FAILED, Budget, pieces
from .xfsdeleted import MAX_INODES, Geometry, bmbt_record
from .xfsreplay import DA_FIELDS, DA_MAGICS, FIELDS, INODE_FIELDS, _good

MAX_BLOCKS = 1 << 21        # blocks of group headers, trees, folders and attributes checked, each time one is named
MAX_FOLDER_BLOCK = 1 << 16  # bytes: XFS's own limit
MIN_GROUP = 64              # blocks: XFS's own limit
PROGRESS = 1 << 14          # blocks and inodes between two words of progress (where a cancelled job ends)
MAX_EXTENTS = 1 << 22       # extents followed of one inode
MAX_OWN_BLOCKS = 1 << 14    # blocks checked of one file or folder as it is read (Own): a folder of 64 MB
MAX_LISTED = 50             # findings of one kind listed one by one; the rest counted
MAX_LEVELS = 9
# a short-form B+tree: its magic, the bytes of a key, and what it is
TREES = {"free space by block": (b"AB3B", 8), "free space by size": (b"AB3C", 8), "inodes": (b"IAB3", 4),
         "free inodes": (b"FIB3", 4), "owners": (b"RMB3", 40), "shared blocks": (b"R3FC", 4)}
# where a block says its own place, in 512-byte units
_AT_SHORT, _AT_LONG, _AT_DIR, _AT_DA, _AT_REMOTE = 16, 24, 8, 16, 40
_REMOTE = (48, 16, 12)      # LSN, UUID and CRC of an attribute's value or a link's target
# a quota record: magic (2), version, type, ID (4) ..., CRC at 108, LSN, UUID at 120; its type is one of the QUOTAS, and
# 0x80 where its times are of the wider form. A block holds as many whole ones as it has room for, in the order of the IDs
QUOTA, QUOTA_FIELDS, BIG_TIMES = 136, (112, 120, 108), 0x80
QUOTAS = {"user": ("sb_uquotino", 1), "group": ("sb_gquotino", 4), "project": ("sb_pquotino", 2)}
METADIR = 0x100             # an incompatible feature: the quotas' inodes are in a folder of metadata, not the superblock
_DIR = (b"XDB3", b"XDD3", b"XDF3")


class XfsCheckError(Exception):
    pass


class _Check:
    def __init__(self, fs, size: int, name, dirty: bool | None, log, most: int | None = None):
        self.size, self.most, self.attributes = size, MAX_BLOCKS if most is None else most, most is None
        self.fh, self.geo, self.name, self.dirty, self.log = fs.fh, Geometry(fs.sb), name, dirty, log
        if not self.geo.v5:
            raise XfsCheckError("this XFS volume is version 4, whose blocks have no checksums: there is nothing to check")
        sb = fs.sb
        if self.geo.dir_block > MAX_FOLDER_BLOCK or self.geo.agblocks < MIN_GROUP:
            raise XfsCheckError(f"the superblock gives folder blocks of {self.geo.dir_block} bytes and allocation groups "
                                f"of {self.geo.agblocks} blocks, which XFS does not have")
        self.ro, self.incompat = int(sb.sb_features_ro_compat), int(sb.sb_features_incompat)
        self.budget, self.findings, self.listed = Budget(MAX_FAILED), [], {}
        self.seen: set[int] = set()
        self.chunks: set[int] = set()
        self.slots = self.blocks = 0
        self.stopped = False
        self.count = dict.fromkeys(("group headers", "B+tree blocks", "inodes", "extent list blocks", "folder blocks",
                                    "attribute blocks", "link blocks", "quota records"), 0)
        self.quotas = {} if self.incompat & METADIR else {
            ino: (kind, flag) for kind, (field, flag) in QUOTAS.items() if 0 < (ino := int(getattr(sb, field))) < (1 << 64) - 1}
        self.quotas_seen: set[int] = set()
        self.below = 0          # tree blocks whose children were not followed

    def finding(self, check: str, severity: str, detail: str, ino: int | None = None) -> None:
        n = self.listed[check] = self.listed.get(check, 0) + 1
        if n <= MAX_LISTED:
            row = {"check": check, "severity": severity, "detail": detail}
            if ino is not None:
                row["ref"], row["path"] = ino, self.name(ino)
            self.findings.append(row)

    def read(self, places: list[int], size: int, what: str, ino: int | None = None) -> bytes | None:
        """A block that lies at `places`, `size` bytes at each; None, said, where it cannot be read."""
        data, gaps = pieces(self.fh, places, size, self.budget)
        if gaps:
            self.finding("unread", "inconsistent", f"{what} at byte {places[0]} of the volume: {gaps.size} of its {len(places) * size} "
                                                   "bytes cannot be read, so it is not checked", ino)
        elif len(data) < len(places) * size:
            self.finding("unread", "inconsistent", f"{what} at byte {places[0]} is past the end of the volume: not "
                                                   "checked", ino)
        else:
            return data
        return None

    def right(self, raw: bytes, fields, place_at: int | None, at: int, what: str, ino: int | None = None) -> bool:
        """Whether a block whose magic is right has its own checksum, UUID and place. Said where not."""
        _, uuid_at, crc_at = fields
        if not _good(raw, crc_at):
            self.finding("checksum", "inconsistent", f"{what} at byte {at} of the volume: its checksum is wrong, so it was damaged or "
                                                     "changed after Linux wrote it" + self.maybe(), ino)
            return False
        said = None if place_at is None else struct.unpack_from(">Q", raw, place_at)[0] * 512
        if raw[uuid_at:uuid_at + 16] not in self.geo.uuids:
            self.finding("misplaced", self.severity(), f"{what} at byte {at} of the volume: its checksum is right and it is of another "
                                                       f"volume, by its UUID{self.maybe()}", ino)
        elif said is not None and said != at:
            self.finding("misplaced", self.severity(), f"{what} at byte {at} of the volume: its checksum is right and it says that it "
                                                       f"belongs at byte {said}{self.maybe()}", ino)
        else:
            return True
        return False

    def severity(self) -> str:
        return "note" if self.dirty is not False else "inconsistent"

    def maybe(self) -> str:
        if self.dirty is None:
            return ". The volume's log could not be read: changes in it that are not in place could account for it"
        return (". The volume's log holds changes that are not in place, which can account for it"
                if self.dirty else "")

    def not_one(self, what: str, at: int, ino: int | None = None) -> None:
        self.finding("magic", self.severity(), f"{what} at byte {at} of the volume: what is there is not one, by its first bytes"
                     + self.maybe(), ino)

    def take(self, block: int, what: str, ino: int | None = None) -> bool:
        """Whether a block (by its number in the volume) is to be checked: once, and within the bound, which one named
        again is charged to too."""
        if not self.charge(ino):
            return False
        if block in self.seen:
            self.finding("twice", self.severity(), f"{what} at byte {block * self.geo.block_size} of the volume: another structure has "
                                                   f"this block too{self.maybe()}", ino)
            return False
        self.seen.add(block)
        return True

    def charge(self, ino: int | None = None) -> bool:
        if not self.stopped and self.blocks >= self.most:
            self.stopped = True
            self.finding("limit", "note", f"more than {self.most} blocks: the rest not checked", ino)
        if self.stopped:
            return False
        self.blocks += 1
        if self.blocks % PROGRESS == 0:
            self.log(f"check-volume: {self.blocks} blocks and {self.slots} inodes checked")
        return True

    # -- allocation groups --

    def group(self, agno: int) -> None:
        geo, sector = self.geo, self.geo.sector_size
        base = agno * geo.agblocks * geo.block_size
        heads = {}
        for i, (magic, what) in enumerate(((b"XFSB", "superblock"), (b"XAGF", "free space header (AGF)"),
                                           (b"XAGI", "inode header (AGI)"), (b"XAFL", "free list (AGFL)"))):
            at, what = base + i * sector, f"allocation group {agno}'s {what}"
            if not self.charge():
                return
            raw = self.read([at], sector, what)
            if raw is None:
                continue
            self.count["group headers"] += 1
            if raw[:4] != magic:
                self.not_one(what, at)
            elif self.right(raw, FIELDS[magic], None, at, what):
                heads[magic] = raw
        roots = []
        if agf := heads.get(b"XAGF"):
            roots += [("free space by block", 16, 28, True), ("free space by size", 20, 32, True),
                      ("owners", 24, 36, self.ro & 0x2), ("shared blocks", 88, 92, self.ro & 0x4)]
        for name, root, level, there in roots:
            if there:
                self.tree(agno, name, *(struct.unpack_from(">I", agf, x)[0] for x in (root, level)))
        if agi := heads.get(b"XAGI"):
            self.tree(agno, "inodes", *struct.unpack_from(">II", agi, 20))
            if self.ro & 0x1:
                self.tree(agno, "free inodes", *struct.unpack_from(">II", agi, 328))
        lacking = [n for n, m in (("free space", b"XAGF"), ("inode", b"XAGI")) if m not in heads]
        if lacking:
            self.finding("not checked", "note", f"allocation group {agno}: its {' and '.join(lacking)} B+trees"
                         + (", and the inodes they name," if "inode" in lacking else "") + " not checked, as the header "
                                                                                          "that names them is wrong")

    def tree(self, agno: int, name: str, root: int, levels: int) -> None:
        geo, (magic, key) = self.geo, TREES[name]
        base = agno * geo.agblocks
        stack = [(root, levels - 1)]
        while stack and not self.stopped:
            block, level = stack.pop()
            what = f"allocation group {agno}'s B+tree of {name}: a block"
            if not (0 < block < geo.agblocks and 0 <= level < MAX_LEVELS):
                self.finding("pointer", self.severity(), f"allocation group {agno}'s B+tree of {name} names block {block} "
                                                         f"at level {level}, which cannot be{self.maybe()}")
                continue
            at = (base + block) * geo.block_size
            if not self.take(base + block, what) or (raw := self.read([at], geo.block_size, what)) is None:
                self.below += 1
                continue
            self.count["B+tree blocks"] += 1
            if raw[:4] != magic:
                self.not_one(what, at)
                self.below += 1
                continue
            if not self.right(raw, FIELDS[magic], _AT_SHORT, at, what):
                self.below += 1
                continue
            its_level, count = struct.unpack_from(">HH", raw, 4)
            most = (geo.block_size - 56) // (key + 4 if level else {"inodes": 16}.get(name, 1))
            if its_level != level or count > most:
                self.finding("pointer", self.severity(), f"{what} at byte {at} of the volume is of level {its_level} with {count} "
                                                         f"records, where level {level} was due{self.maybe()}")
                self.below += 1
            elif level:
                stack += [(child, level - 1)
                          for child in reversed(struct.unpack_from(f">{count}I", raw, 56 + key * most))]
            elif name == "inodes":
                for i in range(count):
                    self.chunk(agno, *struct.unpack_from(">IHBBQ", raw, 56 + 16 * i))

    # -- inodes --

    def chunk(self, agno: int, first: int, holes: int, _count: int, _free: int, _mask: int) -> None:
        """The 64 inodes of one record of an inode B+tree."""
        geo = self.geo
        if self.stopped:
            return
        self.slots += 64
        if self.slots > MAX_INODES:
            self.stopped = True
            self.finding("limit", "note", f"more than {MAX_INODES} inodes: the rest not checked")
            return
        if self.slots % PROGRESS == 0:
            self.log(f"check-volume: {self.blocks} blocks and {self.slots} inodes checked")
        if (first + 63) >> geo.inopblog >= geo.agblocks:
            self.finding("pointer", self.severity(), f"allocation group {agno}'s B+tree of inodes names inodes past the "
                                                     f"group's end{self.maybe()}")
            return
        size, start = geo.inode_size, geo.inode_byte(agno, first)
        if start in self.chunks:
            self.finding("twice", self.severity(), f"allocation group {agno}'s B+tree of inodes names the inodes at byte "
                                                   f"{start} of the volume twice{self.maybe()}")
            return
        self.chunks.add(start)
        data, gaps = pieces(self.fh, [start], 64 * size, self.budget)
        for i in range(64):
            if self.incompat & 0x2 and holes >> i // 4 & 1:
                continue                    # a sparse chunk: no inodes here
            at, ino = start + i * size, geo.inode_number(agno, first + i)
            raw, what = data[i * size:(i + 1) * size], f"inode {ino}"
            if gaps.over(i * size, (i + 1) * size) or len(raw) < size:
                self.finding("unread", "inconsistent", f"{what} at byte {at} of the volume cannot be read, so it is not checked", ino)
                continue
            self.count["inodes"] += 1
            if raw[:2] != b"IN":
                self.not_one(what, at, ino)
            elif self.right_inode(raw, at, ino):
                self.inode(raw, ino)

    def right_inode(self, raw: bytes, at: int, ino: int) -> bool:
        """Whether an inode has its own checksum, UUID and number. Said where not."""
        what = f"inode {ino}"
        if raw[4] != 3:             # and so without a checksum, which its readers go by
            self.finding("magic", self.severity(), f"{what} at byte {at} of the volume says that it is of version {raw[4]}, which a "
                                                   f"version 5 volume does not have{self.maybe()}", ino)
            return False
        if not self.right(raw, INODE_FIELDS, None, at, what, ino):
            return False
        if (said := struct.unpack_from(">Q", raw, 152)[0]) != ino:
            self.finding("misplaced", self.severity(), f"{what} at byte {at} of the volume: its checksum is right and it says "
                                                       f"that it is inode {said}{self.maybe()}", ino)
            return False
        return True

    def inode(self, raw: bytes, ino: int) -> None:
        mode, fork, end = struct.unpack_from(">H", raw, 2)[0], 176, len(raw)
        if not mode:
            return
        many = struct.unpack_from(">Q", raw, 120)[0] & 0x10             # NREXT64: wider counts of extents
        extents = struct.unpack_from(">Q", raw, 24)[0] if many else struct.unpack_from(">I", raw, 76)[0]
        in_attr = struct.unpack_from(">I", raw, 76)[0] if many else struct.unpack_from(">H", raw, 80)[0]
        split = fork + raw[82] * 8 if raw[82] else end
        runs = self.extents(raw[fork:split], raw[5], extents, ino)
        if ino in self.quotas:
            self.quota(runs, ino)
        elif stat.S_ISDIR(mode):
            self.folder(runs, ino)
        elif stat.S_ISLNK(mode):
            for _, fsb, count, _ in runs:           # each extent of a link is one block, with one checksum
                self.one(fsb, min(count, 8), (b"XSLM",), "link blocks", "its target", ino)
        if raw[82] and split < end and self.attributes:
            for _, fsb, count, _ in self.extents(raw[split:end], raw[83], in_attr, ino):
                for i in range(count):
                    if self.stopped:
                        break
                    self.one(fsb + i, 1, (b"XARM",), "attribute blocks", "its extended attributes", ino)

    def extents(self, fork: bytes, form: int, count: int, ino: int) -> Capped:
        """A fork's extents: (file block, file system block, count, unwritten). The blocks of its list are checked."""
        geo, out = self.geo, Capped(MAX_EXTENTS)

        def records(raw, at, n):
            for i in range(n):
                run = bmbt_record(raw[at + 16 * i:at + 16 * i + 16])
                if not geo.fsb_valid(run[1], run[2]):
                    self.finding("pointer", self.severity(), f"inode {ino}: an extent of {run[2]} blocks at file system "
                                                             f"block {run[1]} is not in the volume{self.maybe()}", ino)
                elif not out.add(run):
                    self.finding("limit", "note", f"inode {ino}: more than {MAX_EXTENTS} extents: the rest not followed",
                                 ino)
                    return

        if form == 2:
            records(fork, 0, min(count, len(fork) // 16))
        if form != 3 or len(fork) < 4:
            return out
        level, n = struct.unpack_from(">HH", fork)
        most = (len(fork) - 4) // 16
        if not 0 < level < MAX_LEVELS or n > most:
            self.finding("pointer", self.severity(), f"inode {ino}: its list of extents has level {level} and {n} "
                                                     f"records, which cannot be{self.maybe()}", ino)
            return out
        stack = [(p, level - 1) for p in reversed(struct.unpack_from(f">{n}Q", fork, 4 + 8 * most))]
        while stack and not self.stopped and not out.dropped:
            fsb, level = stack.pop()
            raw = self.one(fsb, 1, (b"BMA3",), "extent list blocks", "its list of extents", ino)
            if raw is None:
                self.below += 1
                continue
            its_level, n = struct.unpack_from(">HH", raw, 4)
            most = (len(raw) - 72) // 16
            if its_level != level or n > most:
                self.finding("pointer", self.severity(), f"inode {ino}: a block of its list of extents is of level "
                                                         f"{its_level} with {n} records, where level {level} was due"
                                                         f"{self.maybe()}", ino)
                self.below += 1
            elif level:
                stack += [(p, level - 1) for p in reversed(struct.unpack_from(f">{n}Q", raw, 72 + 8 * most))]
            else:
                records(raw, 72, n)
        return out

    def folder(self, runs: Capped, ino: int) -> None:
        """A folder's blocks, each of one or more file system blocks that need not lie together."""
        geo, what = self.geo, f"inode {ino}: a block of its entries"
        per, waiting = geo.dir_block // geo.block_size, {}
        for first, fsb, count, _ in runs:
            for i in range(count):
                if self.stopped:
                    return
                number, within = divmod(first + i, per)
                mine = self.take(geo.fsb_to_byte(fsb + i) // geo.block_size, what, ino)     # charged before it is kept
                parts = waiting.setdefault(number, {})
                parts[within] = fsb + i if mine else None
                if len(parts) == per:
                    del waiting[number]
                    if None not in parts.values():
                        self.block([parts[x] for x in range(per)], 1, _DIR, "folder blocks", "its entries", ino, True)
        for number in sorted(waiting):
            self.finding("pointer", self.severity(), f"inode {ino}: its folder block {number} has only "
                                                     f"{len(waiting[number])} of its {per} parts{self.maybe()}", ino)

    def quota(self, runs: Capped, ino: int) -> None:
        """The records of one kind of quota. Linux fills each block it takes for them, with records of IDs not in use too."""
        self.quotas_seen.add(ino)
        (kind, flag), size = self.quotas[ino], self.geo.block_size
        per = size // QUOTA
        for first, fsb, count, _ in runs:       # (also one marked as not written yet, which Linux makes none of for these)
            for i in range(count):
                if self.stopped:
                    return
                place, what = self.geo.fsb_to_byte(fsb + i), f"a block of {kind} quota records"
                if not self.take(place // size, what, ino):
                    continue
                raw = self.read([place], size, what, ino)
                if raw is None:
                    continue
                wrong: dict[str, list[int]] = {}        # what is wrong -> the records of this block that have it
                for n in range(per):
                    record, owner = raw[n * QUOTA:(n + 1) * QUOTA], (first + i) * per + n
                    self.count["quota records"] += 1
                    magic, version, its_kind, its_owner = struct.unpack_from(">HBBI", record)
                    if magic != 0x4451 or version != 1:
                        wrong.setdefault("magic", []).append(owner)
                    elif not _good(record, QUOTA_FIELDS[2]):
                        wrong.setdefault("checksum", []).append(owner)
                    elif record[QUOTA_FIELDS[1]:][:16] not in self.geo.uuids or (its_kind & ~BIG_TIMES, its_owner) != (flag, owner):
                        wrong.setdefault("misplaced", []).append(owner)
                for check, owners in wrong.items():
                    at = place + (owners[0] - (first + i) * per) * QUOTA
                    self.finding(check, "inconsistent" if check == "checksum" else self.severity(),
                                 f"the quota record of {kind} {owners[0]} at byte {at} of the volume"
                                 + (f", and {len(owners) - 1} more of its block" if len(owners) > 1 else "") + ": "
                                 + {"magic": "what is there is not one, by its first bytes",
                                    "checksum": "its checksum is wrong, so it was damaged or changed after Linux wrote it",
                                    "misplaced": "its checksum is right and it is of another owner, kind of quota or volume"}[check]
                                 + self.maybe(), ino)

    def one(self, fsb: int, count: int, magics, kind: str, what: str, ino: int) -> bytes | None:
        return self.block([fsb], count, magics, kind, what, ino)

    def block(self, fsbs: list[int], count: int, magics, kind: str, what: str, ino: int,
              taken: bool = False) -> bytes | None:
        """One of an inode's own blocks: `count` file system blocks at each of `fsbs`. Its bytes if it is right."""
        geo, what = self.geo, f"inode {ino}: a block of {what}"
        if not all(geo.fsb_valid(fsb, count) for fsb in fsbs):
            self.finding("pointer", self.severity(), f"{what} is not in the volume{self.maybe()}", ino)
            return None
        places = [geo.fsb_to_byte(fsb) for fsb in fsbs]
        if not taken and not all([self.take(place // geo.block_size, what, ino) for place in places]):
            return None
        raw = self.read(places, count * geo.block_size, what, ino)
        if raw is None:
            return None
        self.count[kind] += 1
        if raw[:4] in magics:
            fields = FIELDS.get(raw[:4], _REMOTE)
            place_at = _AT_DIR if raw[:4] in _DIR else _AT_LONG if raw[:4] == b"BMA3" else _AT_REMOTE
        elif kind in ("folder blocks", "attribute blocks") and struct.unpack_from(">H", raw, 8)[0] in DA_MAGICS:
            fields, place_at = DA_FIELDS, _AT_DA
        else:
            self.not_one(what, places[0], ino)
            return None
        return raw if self.right(raw, fields, place_at, places[0], what, ino) else None

    def run(self) -> tuple[list[dict], dict]:
        geo = self.geo
        due = -(-geo.dblocks // geo.agblocks)
        if geo.agcount != due:
            self.finding("pointer", "inconsistent", f"the superblock gives {geo.agcount} allocation groups, where its "
                                                    f"{geo.dblocks} blocks make {due}")
        for agno in range(min(geo.agcount, due)):
            if self.stopped:
                break
            if agno * geo.agblocks * geo.block_size >= self.size:
                self.finding("unread", "inconsistent", f"allocation groups {agno} to {min(geo.agcount, due) - 1} are past the "
                                                       "end of the volume: not checked")
                break
            self.log(f"check-volume: allocation group {agno + 1} of {geo.agcount}")
            self.group(agno)
        if self.below:
            self.finding("not checked", "note", f"{self.below} block(s) of B+trees could not be used: what lies below "
                                                "them is not checked")
        for ino in sorted(set(self.quotas) - self.quotas_seen):
            self.finding("not checked", "note", f"the superblock names inode {ino} for the {self.quotas[ino][0]} quotas: no such "
                                                "inode in use was reached, so its records are not checked")
        if self.budget.spent:
            self.finding("unread", "note", self.budget.note())
        for kind, n in self.listed.items():
            if n > MAX_LISTED:
                self.findings.append({"check": kind, "severity": "note",
                                      "detail": f"{n - MAX_LISTED} more finding(s) of this kind, not listed"})
        coverage = {"allocation groups": self.geo.agcount, **{f"{k} checked": n for k, n in self.count.items()}}
        if self.incompat & METADIR:
            coverage["quota records checked"] = "none: cdexp does not look for them in a metadata folder"
        if self.dirty is not False:
            coverage["log"] = "holds changes that are not in place, or could not be read"
        return self.findings, coverage


def _dirty(found) -> bool | None:
    """Of notreplayed.read's answer: whether the log holds changes not in place; None where that is not known."""
    return found is not None and (None if found.state == "unknown" else found.state != "clean")


class Own:
    """What is wrong with the inode and blocks that one file or folder of a volume is read through, for the commands that
    read it (stat, ls, cat, an export, the index). Of a version 4 volume, and of one with its log's changes laid over it,
    nothing can be said: "" for all.

    `total`: for an index, the blocks checked of all its folders together, and one budget of failed reads for them. The
    folders not checked whole are then counted in `unchecked`, and not called damaged. Else each answer has its own bound."""

    def __init__(self, volume, total: int | None = None, ask_log: bool = True):
        """Without `ask_log` (its source did not give the log) the log is taken as not clean, as an unread one is."""
        from . import notreplayed

        self.fs, self.size, self.dirty = volume.fs, volume.size, False
        self.left, self.budget, self.unchecked = total, Budget(MAX_FAILED), 0
        self.geo = Geometry(self.fs.sb)
        self.none = volume.replay is not None
        if not self.none:
            try:
                self._new()
            except XfsCheckError:
                self.none = True
        if not ask_log:
            self.dirty = None
        elif not self.none:
            found = notreplayed.read(volume)
            self.dirty = _dirty(found)

    def _new(self) -> _Check:
        check = _Check(self.fs, self.size, lambda ino: None, self.dirty, lambda message: None,
                       MAX_OWN_BLOCKS if self.left is None else self.left)
        if self.left is not None:
            check.budget = self.budget
        return check

    def _place(self, ino: int) -> int:
        bits = self.geo.agblklog + self.geo.inopblog
        return self.geo.inode_byte(ino >> bits, ino & ((1 << bits) - 1))

    def inode(self, ino: int, raw: bytes) -> str:
        """Of an inode alone, by its bytes. One that is not there at all is for its reader to say."""
        if self.none or not self.geo.inode_valid(ino) or len(raw) < self.geo.inode_size or raw[:2] != b"IN":
            return ""
        check = self._new()
        check.right_inode(raw, self._place(ino), ino)
        return self._said(check)

    def whole(self, ino: int) -> str:
        """Of an inode, its list of extents, and a folder's or link's blocks."""
        if self.none or not self.geo.inode_valid(ino):
            return ""
        check, at = self._new(), self._place(ino)
        raw = check.read([at], self.geo.inode_size, f"inode {ino}", ino)
        if raw is not None and raw[:2] == b"IN" and check.right_inode(raw, at, ino):
            check.inode(raw, ino)
        if self.left is not None:
            self.left -= check.blocks
            if check.listed.pop("limit", 0):
                self.unchecked += 1
                check.findings = [f for f in check.findings if f["check"] != "limit"]
        return self._said(check)

    @staticmethod
    def _said(check: _Check) -> str:
        n = sum(check.listed.values())
        return "" if not n else check.findings[0]["detail"] + (
            f". {n - 1} more finding(s) on what it is read through (check-volume lists them)" if n > 1 else "")


def own(volume) -> Own:
    """The volume's Own, made once: whether its log is clean is asked of the whole log."""
    fs = volume.fs
    if getattr(fs, "cdexp_own", None) is None:
        fs.cdexp_own = Own(volume)
    return fs.cdexp_own


def check(volume, name, log) -> tuple[list[dict], dict]:
    """(findings, coverage) of a version 5 volume. `name(inode)`: its path, or None."""
    from . import notreplayed

    if volume.replay is not None:
        raise XfsCheckError(f"{volume.label} is the volume with its log's changes laid over it, whose checksums Linux "
                            f"would write anew. Check the volume as it lies, {volume.label.removesuffix('@replayed')}")
    found = notreplayed.read(volume)
    checked = _Check(volume.fs, volume.size, name, _dirty(found), log)
    checked.fh = volume.fh              # as the volume lies: its reader has a copy in the place of a lost superblock
    return checked.run()
