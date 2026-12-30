"""The extended attributes of an ext, XFS, Btrfs, F2FS or EROFS file, read from its inode as it is now (`cdexp stat`, the GUI's Properties).

What matters in them on Linux: `security.capability` lets a program do some of what root may, with no setuid bit to be
seen; an access ACL gives a file to users its mode does not name; `security.selinux` is its label; and `user.` ones hold
whatever a program (or a person) put there, which `ls` never shows.

Where they are:
- ext: after the inode's own fields (magic 0xEA020000, entries, values from the end), in one block that files with the
  same attributes share, or, for a large value (the feature ea_inode), in an inode of its own.
- XFS: in the second fork of the inode, or in blocks the fork names: a leaf, or a tree of nodes and leaves, and blocks for
  large values. The tree is walked from its root, so a value that is written to look like a leaf is not taken for one.
- Btrfs: items of the inode in its subvolume's tree.
- F2FS: at the end of the inode's block, going on in one node of their own.
- EROFS: after the inode, where numbers can name others in an area that all files share. The first part of a name can be a number in
  a table that the superblock names (`mkfs.erofs --xattr-prefix`).

Nothing read here is trusted: all counts, offsets and block numbers are checked, and what cannot be read is said."""

import bisect
import hashlib
import re
import struct

from . import seeking
from .bounded import Notes, short
from .unread import failed_because, unanswered

READ_ON = ("ext", "xfs", "btrfs", "f2fs", "erofs")
MAX_VALUE = 64 << 10            # Linux's own limit for a value (XATTR_SIZE_MAX)
MAX_LISTED = 1 << 12            # attributes of one file: Linux's list of names ends at 64 KiB
MAX_READ = 32 << 20             # bytes read for one file's attributes
PASS_READ = 256 << 20           # for all the files of a Pass, and for one of them
FILE_READ = 512 << 10
VALUE_SHOWN = 4096              # a value this long is given whole (hex); a longer one by its hash
XATTR_MAGIC, EA_INODE, F2FS_XATTR_MAGIC = 0xEA020000, 0x200000, 0xF2F52011
PREFIXES = {1: "user.", 2: "system.posix_acl_access", 3: "system.posix_acl_default", 4: "trusted.", 6: "security.",
            7: "system.", 8: "system.richacl", 9: "encryption."}
CAPABILITIES = ("chown dac_override dac_read_search fowner fsetid kill setgid setuid setpcap linux_immutable "
                "net_bind_service net_broadcast net_admin net_raw ipc_lock ipc_owner sys_module sys_rawio sys_chroot "
                "sys_ptrace sys_pacct sys_admin sys_boot sys_nice sys_resource sys_time sys_tty_config mknod lease "
                "audit_write audit_control setfcap mac_override mac_admin syslog wake_alarm block_suspend audit_read "
                "perfmon bpf checkpoint_restore").split()
ACL_TAGS = {1: "user", 2: "user", 4: "group", 8: "group", 16: "mask", 32: "other"}
NODES = {0xFEBE: (16, 12), 0x3EBE: (64, 56)}        # XFS: a node block's magic -> its header's length, where its count is


class TooMuch(Exception):
    """More than one file, or a Pass, may read. (No ValueError: a reader of a tree takes that for damage to it.)"""


class _Reader:
    """The volume's bytes, no more than MAX_READ of them, or FILE_READ and what a Pass has left."""

    def __init__(self, fh, many=None):
        self.fh, self.many = fh, many
        self.most = self.left = MAX_READ if many is None else FILE_READ

    def charge(self, size: int) -> None:
        """Before `size` bytes are read, or made."""
        if size > self.left:
            raise TooMuch(f"its attributes are in more than {self.most >> 10} KiB: the rest not read")
        self.left -= size
        if self.many is not None:
            self.many.left -= size          # (below 0 by one file's share at most: whoever asks looks before each file)

    def at(self, where: int, size: int) -> bytes:
        self.charge(size)
        self.fh.seek(seeking.position(0, None, where))
        raw = self.fh.read(size)
        if len(raw) < size:
            raise ValueError(f"byte {where} of the volume is past its end")
        return raw


class Pass:
    """Asks many files for one attribute, or for those whose names `wanted` takes: PASS_READ bytes for them all, and none
    of any other attribute's value. `values` False: the names alone, each with the value None."""

    def __init__(self, volume, wanted, values: bool = True):
        from .extdeleted import Layout

        self.wanted, self.values, self.left = wanted if callable(wanted) else wanted.__eq__, values, PASS_READ
        self.layout = Layout(volume.fs) if volume.fs_type == "ext" else None


def inode_of(volume, row) -> int | None:
    """The inode of an index entry. The index has none for the root folder of Btrfs, F2FS and EROFS: its reader has."""
    if row["ref"] is None and row["path"] == "/" and volume.fs_type in READ_ON:
        return getattr(getattr(volume.fs, "root_entry", None), "ref", None)
    return row["ref"]


def of_entry(volume, ref: int, many: Pass | None = None) -> tuple[list[dict], list[str]]:
    """(attributes, problems) of an inode: {name, value (None where it was not read), size, where}. An error of a source
    that did not answer is raised, any other is among the problems. `many`: for a caller that asks this of
    many files; what is given is then of the attributes it wants."""
    out: list[dict] = []
    problems = Notes()
    try:
        if volume.fs_type == "ext":
            _ext(volume.fs, ref, out, problems, many)
        elif volume.fs_type == "btrfs":
            _btrfs(volume.fs, ref, out, problems, many)
        elif volume.fs_type == "f2fs":
            _f2fs(volume.fs, ref, out, problems, many)
        elif volume.fs_type == "erofs":
            _erofs(volume.fs, ref, out, problems, many)
        else:
            _xfs(volume.fs, ref, out, problems, many)
    except Exception as exc:
        if unanswered(exc) is not None:
            raise
        problems.append(failed_because(exc))
    if len(out) > MAX_LISTED:
        problems.append(f"more than {MAX_LISTED} attributes: the rest not listed")
    del out[MAX_LISTED:]
    if many:                    # (ext and XFS leave out the others before their values are read)
        out = [a if many.values else {**a, "value": None} for a in out if many.wanted(a["name"])]
    return out, list(problems)


# -- ext ---------------------------------------------------------------------------------------------------------------

def _ext(fs, ref: int, out: list, problems: list, many: Pass | None) -> None:
    from .extdeleted import Layout, extents

    layout, reader = many.layout if many else Layout(fs), _Reader(fs.fh, many)
    reader.charge(layout.inode_size)
    inode = layout.read_inode(ref)
    if inode is None:
        raise ValueError(f"inode {ref} is not one of the volume's")

    def large(number: int, size: int) -> bytes | None:
        """A value in an inode of its own."""
        reader.charge(layout.inode_size)
        held = layout.read_inode(number)
        if held is None or not held["flags"] & EA_INODE or held["size"] != size:
            return None
        reader.charge(size)                     # (also where its inode names no block for it)
        value = bytearray(size)
        for first, block, count, unwritten in extents(held, lambda n: reader.at(n * layout.block_size, layout.block_size)):
            start, n = first * layout.block_size, min(count * layout.block_size, size - first * layout.block_size)
            if n > 0 and not unwritten:
                value[start:start + n] = reader.at(block * layout.block_size, n)
        return bytes(value)

    def entries(raw: bytes, at: int, base: int, where: str) -> None:
        while at + 4 <= len(raw) and raw[at:at + 4] != bytes(4) and len(out) <= MAX_LISTED:
            if at + 16 > len(raw) or at + 16 + raw[at] > len(raw):
                problems.append(f"the attributes {where} go on past the end of their place")
                return
            length, index, offset, number, size = struct.unpack_from("<BBHII", raw, at)
            name = PREFIXES.get(index, f"namespace {index}.") + raw[at + 16:at + 16 + length].decode("utf-8", "surrogateescape")
            if many and not (many.wanted(name) and many.values):
                if many.wanted(name):
                    out.append({"name": name, "value": None, "size": size, "where": where})
                at += 16 + length + 3 & ~3
                continue
            value, place = None, where
            if number:
                place = f"in an inode of its own, {number}"
                value = large(number, size) if size <= MAX_VALUE else None
            elif base + offset + size <= len(raw):
                value = raw[base + offset:base + offset + size]
            if value is None:
                problems.append(f"the value of {short(name)} is not where its entry says")
            out.append({"name": name, "value": value, "size": size, "where": place})
            at += 16 + length + 3 & ~3

    if inode["extra"][:4] == struct.pack("<I", XATTR_MAGIC):
        entries(inode["extra"], 4, 4, "in the inode")
    block = inode["xattr_block"]
    if block:
        if block >= layout.block_count:
            raise ValueError(f"its block of attributes, {block}, is not in the volume")
        raw = reader.at(block * layout.block_size, layout.block_size)
        magic, users, blocks = struct.unpack_from("<III", raw)
        if magic != XATTR_MAGIC or blocks != 1:
            raise ValueError(f"block {block}, which its inode names for attributes, holds none")
        entries(raw, 32, 0, f"in block {block}" + (f", which {users} files share" if users > 1 else ""))


# -- XFS ---------------------------------------------------------------------------------------------------------------

def _xfs(fs, ref: int, out: list, problems: list, many: Pass | None) -> None:
    from . import xfslog
    from .xfsdeleted import Geometry, bmbt_record

    geo, reader = Geometry(fs.sb), _Reader(fs.fh, many)
    if not geo.inode_valid(ref):
        raise ValueError(f"inode {ref} is not one of the volume's")
    bits = geo.agblklog + geo.inopblog
    raw = reader.at(geo.inode_byte(ref >> bits, ref & (1 << bits) - 1), geo.inode_size)
    if raw[:2] != b"IN":
        raise ValueError("what is in its inode's place is not an inode")
    start = (176 if raw[4] >= 3 else 100) + raw[82] * 8
    if not raw[82] or start >= len(raw) or not struct.unpack_from(">H", raw, 2)[0]:
        return
    fork, form = raw[start:], raw[83]
    if form == 1:
        there = xfslog.shortform_attributes(fork)
        out += [{**a, "size": len(a["value"]), "where": "in the inode"} for a in there if not many or many.wanted(a["name"])]
        if len(there) != fork[2]:
            problems.append(f"the inode counts {fork[2]} attributes, and {len(there)} are there")
        return
    if form == 2:
        wide = raw[4] >= 3 and struct.unpack_from(">Q", raw, 120)[0] & 0x10
        count = struct.unpack_from(">I", raw, 76)[0] if wide else struct.unpack_from(">H", raw, 80)[0]
        runs = [bmbt_record(fork[i:i + 16]) for i in range(0, min(16 * count, len(fork) - 15), 16)]
    else:
        root = xfslog.btree_root(fork) if form == 3 else None
        if root is None:
            raise ValueError("where its attributes are is not told in a form that XFS has")
        runs, wrong = xfslog.btree_extents(
            root, lambda fsb: (reader.at(geo.fsb_to_byte(fsb), geo.block_size), ""), ref, geo, geo.v5)
        problems += [f"its list of attribute blocks: {w}" for w in wrong]

    def block(number: int) -> bytes | None:
        i = bisect.bisect_right(starts, number) - 1
        first, fsb, n, _ = runs[i] if i >= 0 else (0, 0, 0, False)
        if number < first + n and geo.fsb_valid(fsb + number - first, 1):
            return reader.at(geo.fsb_to_byte(fsb + number - first), geo.block_size)
        return None

    if not runs:
        return
    runs.sort()
    starts = [run[0] for run in runs]
    waiting, seen = [0], set()
    while waiting and len(out) <= MAX_LISTED:
        number = waiting.pop()
        if number in seen:
            problems.append(f"attribute block {number} is named twice")
            continue
        seen.add(number)
        data = block(number)
        if data is None:
            problems.append(f"attribute block {number} is not in the volume")
            continue
        header, at = NODES.get(struct.unpack_from(">H", data, 8)[0], (0, 0))
        if header and (header == 64) == geo.v5:
            count = min(struct.unpack_from(">H", data, at)[0], (len(data) - header) // 8)
            waiting += [struct.unpack_from(">I", data, header + 8 * i + 4)[0] for i in reversed(range(count))]
            continue
        unfinished: list = []
        found = xfslog.attribute_leaf(data, ref, geo.v5, unfinished)
        if found is None:
            problems.append(f"attribute block {number} holds no attributes of this inode")
            continue
        for a in found:
            if many and not many.wanted(a["name"]):
                continue
            place = f"in attribute block {number}"
            if many and not many.values:
                out.append({"name": a["name"], "value": None, "size": a["remote"][1] if "remote" in a else len(a["value"]),
                            "where": place})
                continue
            if "remote" in a:
                first, size = a.pop("remote")
                place = f"in blocks of its own, from attribute block {first}"
                a["value"] = xfslog.remote_value(block, first, size, ref, geo.v5, geo.block_size)
                if a["value"] is None:
                    problems.append(f"the value of {short(a['name'])} is not where its entry says")
            else:
                size = len(a["value"])
            out.append({**a, "size": size, "where": place})
        if many:
            unfinished = [name for name in unfinished if many.wanted(name)]
        if unfinished:
            problems.append(f"{len(unfinished)} attribute(s) in attribute block {number} marked as not whole, which Linux "
                            "does not show: " + ", ".join(short(n) for n in unfinished[:8]))


# -- Btrfs -------------------------------------------------------------------------------------------------------------

def _btrfs(fs, ref: int, out: list, problems: list, many: Pass | None) -> None:
    """Items of the inode in its subvolume's tree, one for each hash of a name: names with the same hash share one. The
    tree blocks are kept by the tree's reader, so only those read for this file are charged, and each item."""
    left, reader = MAX_READ, _Reader(None, many)
    for item in fs.attribute_items(ref, reader.charge if many else None):
        if isinstance(item, str):
            problems.append(item)
            return
        left -= len(item)
        if many:
            reader.charge(len(item))
        if left < 0 or len(out) > MAX_LISTED:
            problems.append("its attributes are more than any that Linux writes: the rest not read")
            return
        at = 0
        while at < len(item):
            size, length = struct.unpack_from("<HH", item, at + 25) if at + 30 <= len(item) else (0, 0)
            end = at + 30 + length + size
            if at + 30 > len(item) or end > len(item) or not length:
                problems.append("an item of its attributes goes on past its end")
                break
            out.append({"name": item[at + 30:at + 30 + length].decode("utf-8", "surrogateescape"),
                        "value": item[at + 30 + length:end], "size": size, "where": "in the subvolume's tree"})
            at = end


# -- F2FS and EROFS ----------------------------------------------------------------------------------------------------

def _long_prefix(fs, number: int, problems: list) -> str:
    """What the entry `number` of EROFS's table of long prefixes stands for."""
    table, why = fs.long_prefixes()
    if number < len(table):
        space, rest = table[number]
        return PREFIXES.get(space, f"namespace {space}.") + rest.decode("utf-8", "surrogateescape")
    problems.append(f"the first part of a name is in EROFS's table of long prefixes (its number {number}), "
                    + (f"which is not read whole: {why}" if why else f"which has {len(table)}")
                    + ": `namespace` and the number stand for it")
    return f"namespace {number | 0x80}."


def _packed(raw: bytes, at: int, order: str, where, out: list, problems: list, fs=None) -> None:
    """Entries of a 4-byte head (`order`: the struct form of its name's length, its prefix and its value's size, named by the
    letters n, p, v), the name and the value, each entry from a multiple of 4: up to four zero bytes, or the end. `where`: of
    an entry's first and last byte. `fs`: EROFS's, which can have a table of longer prefixes."""
    while at + 4 <= len(raw) and raw[at:at + 4] != bytes(4) and len(out) <= MAX_LISTED:
        head = dict(zip(order, struct.unpack_from("<BBH", raw, at)))
        middle, end = at + 4 + head["n"], at + 4 + head["n"] + head["v"]
        if end > len(raw):
            problems.append(f"an attribute {where(at, at)} goes on past the end of their place")
            return
        if fs is not None and head["p"] & 0x80:
            prefix = _long_prefix(fs, head["p"] & 0x7F, problems)
        else:
            prefix = PREFIXES.get(head["p"], f"namespace {head['p']}.")
        out.append({"name": prefix + raw[at + 4:middle].decode("utf-8", "surrogateescape"), "value": raw[middle:end],
                    "size": head["v"], "where": where(at, end)})
        at = end + 3 & ~3


def _f2fs(fs, ref: int, out: list, problems: list, many: Pass | None) -> None:
    from .f2fs import BLOCK, DEF_ADDRS_PER_INODE, I_ADDR

    reader = _Reader(None, many)
    reader.charge(2 * BLOCK)                    # a node, and the block of the table that says where it is
    inode = fs.inode(ref)
    held = 4 * inode["xattr_words"]
    raw = inode["raw"][I_ADDR + 4 * DEF_ADDRS_PER_INODE - held:][:held]
    node, = struct.unpack_from("<I", inode["raw"], 76)
    if node:
        reader.charge(2 * BLOCK)
        try:
            raw += fs.node(node, ref)[:BLOCK - 24]          # (its footer)
        except Exception as exc:
            if unanswered(exc) is not None:
                raise
            problems.append(f"those in node {node} are not read: {failed_because(exc)}")
    if raw[:4] != struct.pack("<I", F2FS_XATTR_MAGIC):
        if any(raw[:24]):
            problems.append("what is in their place does not begin as F2FS's attributes do")
        return
    _packed(raw, 24, "pnv", lambda at, end: "in the inode" if end <= held else
            f"in node {node}" if at >= held else f"in the inode and node {node}", out, problems)


def _erofs(fs, ref: int, out: list, problems: list, many: Pass | None) -> None:
    reader = _Reader(fs.fh, many)
    reader.charge(64)
    inode = fs.inode(ref)
    if not inode["xattrs_size"]:
        return
    raw = reader.at(inode["xattrs_at"], inode["xattrs_size"])
    shared = raw[4]
    if 12 + 4 * shared > len(raw):
        problems.append(f"the inode names {shared} shared attributes, more than its place for them holds")
        return
    for number in struct.unpack_from(f"<{shared}I", raw, 12):
        at = fs.sb["xattr"] * fs.block_size + 4 * number
        head = reader.at(at, 4)
        entry = head + reader.at(at + 4, head[0] + struct.unpack_from("<H", head, 2)[0])
        _packed(entry, 0, "npv", lambda *_: "in the area that files share", out, problems, fs)
    _packed(raw, 12 + 4 * shared, "npv", lambda *_: "after the inode", out, problems, fs)


# -- what the values say -----------------------------------------------------------------------------------------------

def capabilities(value: bytes) -> str | None:
    """security.capability as getcap writes it: cap_net_raw=ep. None for what is none."""
    if len(value) not in (12, 20, 24):
        return None
    magic, *words = struct.unpack(f"<{len(value) // 4}I", value)
    if magic >> 24 != {12: 1, 20: 2, 24: 3}[len(value)]:
        return None
    permitted, inheritable = words[0], words[1]
    if len(value) > 12:
        permitted, inheritable = permitted | words[2] << 32, inheritable | words[3] << 32
    groups: dict[str, list[str]] = {}
    for bit in range(64):
        p, i = permitted >> bit & 1, inheritable >> bit & 1
        if p or i:
            groups.setdefault("e" * (magic & 1) + "i" * i + "p" * p, []).append(
                f"cap_{CAPABILITIES[bit]}" if bit < len(CAPABILITIES) else f"cap_{bit}")
    said = " ".join(f"{','.join(names)}={how}" for how, names in groups.items()) or "none"
    return said + (f" (for a user namespace whose root is uid {words[4]})" if len(value) == 24 else "")


def acl(name: str, value: bytes) -> str | None:
    """An access or default ACL as getfacl writes it, with numbers for users and groups. None for what is none."""
    found = []
    if name.startswith("system.posix_acl_"):            # ext: version 1, and an ID only where the tag needs one
        version = struct.unpack_from("<I", value)[0] if len(value) >= 4 else 0
        if version not in (1, 2):                       # Btrfs: 2, as Linux gives it to programs: an ID for every tag
            return None
        at = 4
        while at + 4 <= len(value):
            tag, rights = struct.unpack_from("<HH", value, at)
            at += 4
            who = None
            if tag in (2, 8) or version == 2:
                if at + 4 > len(value):
                    return None
                who, at = struct.unpack_from("<I", value, at)[0] if tag in (2, 8) else None, at + 4
            found.append((tag, who, rights))
        if at != len(value):
            return None
    elif name in ("trusted.SGI_ACL_FILE", "trusted.SGI_ACL_DEFAULT"):       # XFS: a count, then 12 bytes for each
        if len(value) < 4 or len(value) != 4 + 12 * struct.unpack_from(">I", value)[0]:
            return None
        for at in range(4, len(value), 12):
            tag, who, rights = struct.unpack_from(">IIH", value, at)
            found.append((tag, who if tag in (2, 8) else None, rights))
    if not found or any(tag not in ACL_TAGS or rights > 7 for tag, _, rights in found):
        return None
    return ",".join(f"{ACL_TAGS[tag]}:{'' if who is None else who}:" + "".join(
        letter if rights & bit else "-" for letter, bit in (("r", 4), ("w", 2), ("x", 1))) for tag, who, rights in found)


def meaning(name: str, value: bytes | None) -> str | None:
    """What a value says, where it is of a form known here."""
    if value is None:
        return None
    if name == "security.capability":
        return capabilities(value)
    if name == "system.data":
        return "the end of the file's own contents, kept in its inode"
    return acl(name, value)


class NoAttribute(LookupError):
    """A file has no attribute of that name."""


def value_of(volume, ref: int, name: str) -> tuple[bytes, int]:
    """(the whole value of the attribute `name`, written as `stat` lists it, how many of that name there are: one, on a
    volume that Linux wrote). NoAttribute where there is none, ValueError where it could not be read: both say why."""
    found, problems = of_entry(volume, ref)
    held = [a for a in found if a["name"] == name]
    said = f"; {problems[0]}" + (f", and {len(problems) - 1} more" if len(problems) > 1 else "") if problems else ""
    if not held:
        raise NoAttribute((short(", ".join(a["name"] for a in found)) or "none") + said)
    if held[0]["value"] is None:
        raise ValueError(f"its value, {held[0]['size']} bytes, could not be read{said}")
    return held[0]["value"], len(held)


# -- a search (find --with) --------------------------------------------------------------------------------------------

# overlayfs's mark of a file that is metadata only (overlayfs.py). An overlay in an overlay has its attributes escaped, with
# one more `overlay.` for each that it is in.
METACOPY = re.compile(r"(?:trusted|user)\.overlay\.(?:overlay\.)*metacopy")


def is_metacopy(name: str) -> bool:
    return METACOPY.fullmatch(name) is not None


NAMES_KEPT = 32
SEARCHED = {        # `find --with`: the attributes that each word takes. (system.data is the end of a small file's contents)
    "ea": lambda name: name != "system.data",
    "user-ea": lambda name: name.startswith("user."),
    "acl": lambda name: name.startswith(("system.posix_acl_", "trusted.SGI_ACL_")) or name == "system.richacl",
    "metacopy": is_metacopy,
}


def having(volume, rows, words, stop_after: int | None = None) -> tuple[dict, str, bool]:
    """Of `rows` (index entries of a volume of READ_ON), those with an attribute for each of `words` (SEARCHED):
    ({position in rows: (the attributes' names, sorted, NAMES_KEPT at most; how many)}, what was read and what was not, in words, whether all were looked at). Each inode is read once,
    as it is now, and no value; PASS_READ bytes in all, and no more rows once more than `stop_after` have them."""
    many = Pass(volume, lambda name: any(SEARCHED[word](name) for word in words), values=False)
    seen: dict[int, tuple] = {}
    kept, looked, deleted, first, broken = {}, 0, 0, None, 0
    for at, row in enumerate(rows):
        ref = inode_of(volume, row)
        if ref not in seen:
            if many.left <= 0 or stop_after is not None and len(kept) > stop_after:
                break
            found, problems = of_entry(volume, ref, many) if ref is not None else ([], ["it has no inode"])
            names = sorted({a["name"] for a in found})
            seen[ref] = (all(any(SEARCHED[word](name) for name in names) for word in words),
                         (tuple(names[:NAMES_KEPT]), len(names)), problems[0] if problems else None)
        looked += 1
        has, names, problem = seen[ref]
        if has:
            kept[at] = names
            deleted += bool(row["deleted"])
        elif problem:
            broken += 1
            first = first or f"{short(row['path'])}: {problem}"
    said = f"by extended attribute: {looked} entries looked at, {len(kept)} with what was asked for"
    if broken:
        said += f"; the attributes of {broken} more were not read whole, so they may have it too, the first {first}"
    if looked < len(rows):
        said += (f"; {len(rows) - looked} more NOT looked at (at most {PASS_READ >> 20} MiB are read in a search, and no more "
                 "once the result list is full): narrow with the name pattern, --under or the other filters")
    if deleted:
        said += f"; {deleted} of the matches are deleted: their inodes are read as they are now, and may be another file's"
    return kept, said, looked == len(rows)


def names_shown(names, count: int) -> str:
    return short(", ".join(names[:8])) + (f" and {count - 8} more" if count > 8 else "")


def details(volume, row) -> dict | None:
    """{"attributes": [{name, size, where, preview, meaning, sha256, value_hex}], "problems": [...]} of an entry as the
    CLI and the GUI's API give it, or None: another file system, no inode, or nothing to say."""
    from .ntfsmeta import preview

    ref = inode_of(volume, row)
    if volume.fs_type not in READ_ON or ref is None:
        return None
    found, problems = of_entry(volume, ref)
    if not found and not problems:
        return None
    said = []
    for a in found:
        value = a["value"]
        said.append({"name": a["name"], "size": a["size"], "where": a["where"], "meaning": meaning(a["name"], value),
                     "preview": None if value is None else preview(value.removesuffix(b"\0")),
                     "sha256": None if value is None else hashlib.sha256(value).hexdigest(),
                     **({"value_hex": value.hex()} if value is not None and len(value) <= VALUE_SHOWN else {})})
    return {"attributes": said, "problems": problems}
