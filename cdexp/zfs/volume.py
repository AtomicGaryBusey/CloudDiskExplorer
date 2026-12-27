"""A ZFS pool as cdexp shows it: one volume per dataset and per snapshot, each read through the ZPL.

`pool_volumes(fh)` lists a vdev's datasets for disk.volumes() (label "PART:zfsOBJ", OBJ the dataset's object in the MOS,
zdb's "ID"); `ZfsFS(fh, obj)` is one of them as a file system, with the interface cdexp's own readers share
(entries(), entry(), open(), describe(), problems, unreadable, root_entry).

What is read: a pool of one top-level vdev that is a disk or a file (research backlog Z-1), or one side of a mirror
(Z-4: each side holds every block at the same offsets, so one disk is read alone, and the description says which
side), or a RAID-Z vdev whose disks are given together as one source, ``zpool:DISK+DISK+...`` (each disk's partition
matched to its place in the vdev by the GUID in its own label; one disk not given is rebuilt from parity: raidz.py).
A pool of several top-level vdevs is read too, each block from its own vdev; a dataset with native encryption is listed, said and
not read yet (Z-6). Nothing is hidden for being one of these: each is a volume of its own whose description says why it
is not readable.

A file's runs are not given: a ZFS block is checksummed and usually compressed, and where it lies says nothing of
which file bytes it holds until it is read, so no byte range of the partition is a file's bytes as they are.
"""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass

from .. import bounded
from ..unread import answered, soft
from . import blkptr, dmu, dsl, label, nvlist, zpl
from ..names import escape_component

ERRORS = (label.LabelError, blkptr.BlockError, dmu.DmuError, nvlist.NvlistError, struct.error)
MAX_ENTRIES = 5_000_000
READ_CHUNK = 8 << 20
LEAF_TYPES = ("disk", "file")
MAX_TOP_VDEVS = 256


class ZfsError(ValueError):
    pass


@dataclass
class Stream:
    """An extended attribute, listed as a named stream of its file (as JFFS2's and APFS's are)."""
    name: str
    size: int
    deleted: bool = False


class ZfsLocked(ZfsError):
    """A dataset with native encryption, opened without its passphrase."""


class ZfsWrongPassword(ZfsError):
    """A passphrase or key file that does not open the dataset's key."""


def _reader(fh):
    def read_at(offset: int, length: int) -> bytes:
        fh.seek(offset)
        return fh.read(length)
    return read_at


def _size(fh) -> int:
    fh.seek(0, io.SEEK_END)
    return fh.tell()


def looks_like_zfs(fh, places: slice = slice(0, 2)) -> bool:
    """Whether label 0 or 1 ends its configuration with ZFS's embedded-checksum magic: one 8-byte read each, so a
    volume that is not ZFS costs next to nothing. A pool is then read in full, checksums and all."""
    fh = soft(fh)
    try:
        size = _size(fh)
        if size < 4 * label.LABEL_SIZE:
            return False
        for at in label.places(size)[places]:
            fh.seek(at + label.NVLIST_AT + label.NVLIST_SIZE - label.ECK_SIZE)
            raw = fh.read(8)
            if len(raw) == 8 and label.ECK_MAGIC in (int.from_bytes(raw, "little"), int.from_bytes(raw, "big")):
                return True
    except (OSError, ValueError):
        return False
    return False


def left_at_the_end(fh) -> bool:
    """Whether only labels 2 and 3, at the volume's end, are left of a pool whose start was damaged or written over. A file
    system made there since leaves them too: where its mark is known at the start, it is not a pool."""
    from ..partsaid import known_at

    if not looks_like_zfs(fh, slice(2, 4)):
        return False
    fh = soft(fh)
    return known_at(fh, 0, _size(fh)) is None


def _members(fh) -> list:
    """The ZFS partitions of the other disks given with this one (``zpool:A+B+C``), found on the disk object."""
    seen = 0
    while fh is not None and seen < 8:
        found = getattr(fh, "zfs_members", None)
        if found is not None:
            return found
        fh, seen = getattr(fh, "parent", None), seen + 1
    return []


@answered()
def open_pool(spec: str, resolve, open_disk, cache_dir=None):
    """Open ``zpool:DISK+DISK[+...]``: the disks of one pool, by saved name, URL or path. The first disk is the
    source listed; every given disk's ZFS partitions go with it, for a RAID-Z vdev to be read across them."""
    from ..disk import volumes

    kept, members = [], []
    try:
        for name in [n for n in spec[len("zpool:"):].split("+") if n]:
            disk = open_disk(resolve(name), cache_dir=cache_dir)
            kept.append(disk)
            found = [v.fh for v in volumes(disk, detect=False) if looks_like_zfs(v.fh) or left_at_the_end(v.fh)]
            if not found:
                raise ZfsError(f"{name}: no ZFS label on it")
            members.extend(found)
        if not kept:
            raise ZfsError("no disks given")
    except BaseException:
        for disk in kept:
            disk.close()
        raise
    first = kept[0]
    first.zfs_members = members
    own_close = first.close

    def close():
        for disk in kept[1:]:
            try:
                disk.close()
            except Exception:
                pass
        own_close()
    first.close = close
    return first


class VdevSet:
    """The top-level vdevs of a pool of several (a stripe): blkptr.read sends each DVA to its own, by number; one not
    given is None, and a block with a ditto copy on another vdev is still read."""

    def __init__(self, readers: list):
        self.readers = readers

    def for_vdev(self, number: int):
        return self.readers[number] if 0 <= number < len(self.readers) else None

    def __call__(self, offset: int, length: int) -> bytes:
        raise blkptr.BlockError("a pool of several vdevs is read by vdev")


class Pool:
    """A vdev's labels, the pool they describe, its MOS and its datasets."""

    def __init__(self, fh, txg: int | None = None):
        """`txg`: the pool as it stood at that transaction group, from the uberblock of that txg the labels still keep
        (ZFS writes each txg's new blocks elsewhere, so an earlier tree often still reads, deleted files included)."""
        self.problems: list[str] = []
        self.read_at = _reader(fh)
        try:
            self.labels = label.read(_reader(soft(fh)), _size(fh))     # each label is checked: a damaged one is left out
        except ERRORS as exc:
            raise ZfsError(f"its labels not read: {exc}") from None
        self.problems += self.labels.problems
        config = self.labels.config
        self.name = config.get("name") if isinstance(config.get("name"), str) else "(no name)"
        self.host = config.get("hostname") if isinstance(config.get("hostname"), str) else None
        self.not_read = self.side = None
        self.ub = self.labels.active
        if self.ub is None:
            raise ZfsError("no uberblock verifies")
        # the earlier pool states the labels keep: each a txg older than the newest, its uberblock verified
        self.earlier = sorted({u.txg for u in self.labels.uberblocks if u.txg < self.ub.txg}, reverse=True)
        if txg is not None:
            chosen = next((u for u in self.labels.uberblocks if u.txg == txg), None)
            if chosen is None:
                raise ZfsError(f"no uberblock of txg {txg} is kept (kept: {', '.join(map(str, [self.ub.txg] + self.earlier))})")
            self.ub = chosen
        self._topology(fh, config)
        self.datasets: list = []
        if self.not_read:
            return
        try:
            self.mos = dmu.ObjectSet(self.read_at, blkptr.parse(self.ub.rootbp, self.ub.byteorder), self.problems)
            self.datasets = dsl.datasets(self.mos, self.name, self.problems)
            salt = self.mos.zap(self.mos.dnode(1)).get("org.illumos:checksum_salt")
            self.checksum_salt = blkptr.Salt(salt) if isinstance(salt, bytes) and len(salt) == 32 else None
        except ERRORS as exc:
            raise ZfsError(f"the pool's datasets not read: {exc}") from None

    def _topology(self, fh, config: dict) -> None:
        """The pool's top-level vdevs, each from the labels of the disks given: this one, and with zpool:A+B+... the
        others (a disk of another pool is not taken)."""
        tree = config.get("vdev_tree") if isinstance(config.get("vdev_tree"), dict) else {}
        tops = config.get("vdev_children", 1)
        if not isinstance(tops, int) or not 1 <= tops <= MAX_TOP_VDEVS:
            self.not_read = f"a pool of {tops!r} top-level vdevs: not read"
            return
        own = self.read_at
        trees = {tree.get("id", 0) if isinstance(tree.get("id", 0), int) else 0: tree}
        leaves = {config.get("guid"): own}
        if tops > 1 or tree.get("type") not in LEAF_TYPES:
            for member in _members(fh):
                try:
                    theirs = label.read(_reader(soft(member)), _size(member)).config
                except ERRORS:
                    continue
                if theirs.get("pool_guid") != config.get("pool_guid"):
                    continue                    # another pool's disk is no member, whatever GUIDs it claims
                leaves.setdefault(theirs.get("guid"), _reader(member))
                top = theirs.get("vdev_tree")
                if isinstance(top, dict) and isinstance(top.get("id", 0), int):
                    trees.setdefault(top.get("id", 0), top)
        readers, notes = [], []
        for number in range(tops):
            top = trees.get(number)
            if top is None:
                readers.append(None)
                notes.append(f"top-level vdev {number + 1} of {tops}: no disk of it given")
                continue
            reader, note, refused = self._top(top, config, leaves, own if top is tree else None)
            if refused and tops == 1:
                self.not_read = refused
                return
            readers.append(None if refused else reader)
            if refused or note:
                notes.append(f"top-level vdev {number + 1}: {refused}" if refused and tops > 1 else note)
        if tops == 1:
            self.read_at, self.side = readers[0], notes[0] if notes else None
            return
        given = sum(1 for r in readers if r is not None)
        if not given:
            self.not_read = f"a pool of {tops} top-level vdevs, none readable from the disks given"
            return
        self.read_at = VdevSet(readers)
        self.side = f"{tops} top-level vdevs (striped), {given} read" + ("; " + "; ".join(notes) if notes else "") + \
            ("" if given == tops else ": a block whose every copy is on a vdev not read is not read, and said")

    def _top(self, top: dict, config: dict, leaves: dict, own) -> tuple:
        """(read_at, note, None) for one top-level vdev, or (None, None, why it is not read)."""
        from .raidz import RaidzVdev

        kind = top.get("type")
        if kind in LEAF_TYPES:
            reader = leaves.get(top.get("guid")) or own
            return (reader, None, None) if reader else (None, None, "its disk not given")
        children = top.get("children") if isinstance(top.get("children"), list) else []
        children = [c for c in children if isinstance(c, dict)]
        if kind == "mirror":
            if not children or any(c.get("type") not in LEAF_TYPES for c in children):
                return None, None, "a mirror whose sides are not disks or files: not read yet"
            mine = [i for i, c in enumerate(children) if c.get("guid") == config.get("guid")]
            sides = [leaves.get(c.get("guid")) for c in children]
            given = [i for i, r in enumerate(sides) if r is not None]
            if own is not None and len(given) <= 1:     # read through this disk alone
                which = f"side {mine[0] + 1}" if mine else "one side (its label does not say which)"
                return own, f"{which} of a {len(children)}-way mirror, read alone: each side holds every block", None
            if not given:
                return None, None, f"a {len(children)}-way mirror, no side of it given"
            return sides[given[0]], f"a {len(children)}-way mirror, read from side {given[0] + 1}", None
        if kind == "raidz":
            nparity, ashift = top.get("nparity"), top.get("ashift")
            if not children or not isinstance(nparity, int) or not isinstance(ashift, int):
                return None, None, "a RAID-Z vdev whose label gives no children, parity or sector size: not read"
            disks = [leaves.get(c.get("guid")) for c in children]
            missing = [i + 1 for i, d in enumerate(disks) if d is None]
            what = f"RAID-Z{nparity} of {len(disks)} disks"
            can = nparity                   # P, Q and R: as many missing as parity columns (raidz._rebuild)
            if len(missing) > can:
                return None, None, (f"{what}, {len(disks) - len(missing)} given: give them all as one source, "
                                    f"zpool:DISK+DISK+... (up to {can} missing can be rebuilt here)")
            try:
                reader = RaidzVdev(disks, ashift, nparity, self.problems).read_at
            except ERRORS as exc:
                return None, None, f"{what}: {exc}"
            rebuilt = ""
            if missing:
                which = " and ".join(str(m) for m in missing)
                rebuilt = f", disk{'s' if len(missing) > 1 else ''} {which} not given: {'their' if len(missing) > 1 else 'its'} columns rebuilt from parity"
            return reader, what + rebuilt, None
        if kind == "draid":
            return self._draid(top, children, leaves)
        return None, None, f"a {kind!r} vdev (several disks): not read yet"

    def _draid(self, top: dict, children: list, leaves: dict) -> tuple:
        """A dRAID vdev (docs/design/zfs-draid.md): its permutation map read from the examiner's own OpenZFS."""
        from . import draid
        from .raidz import DraidVdev

        nparity, ashift = top.get("nparity"), top.get("ashift")
        ndata, nspares, ngroups = top.get("draid_ndata"), top.get("draid_nspares"), top.get("draid_ngroups")
        if not children or not all(isinstance(v, int) for v in (nparity, ashift, ndata, nspares, ngroups)):
            return None, None, "a dRAID vdev whose label gives no children, data, parity, spares or groups: not read"
        what = f"dRAID{nparity} of {len(children)} children ({ndata} data, {nspares} spare{'s' * (nspares != 1)})"
        if any(c.get("type") not in LEAF_TYPES for c in children):
            return None, None, f"{what}: a child that is not a disk or file (a spare in use?): not read yet"
        disks = [leaves.get(c.get("guid")) for c in children]
        missing = [i + 1 for i, d in enumerate(disks) if d is None]
        if len(missing) > nparity:
            return None, None, (f"{what}, {len(disks) - len(missing)} given: give them all as one source, "
                                f"zpool:DISK+DISK+... (up to {nparity} missing can be rebuilt here)")
        try:
            perms, nperms, source = draid.permutations(len(children))
            reader = DraidVdev(disks, ashift, nparity, ndata, ngroups, nspares, perms, nperms, self.problems).read_at
        except draid.DraidError as exc:
            return None, None, f"{what}: {exc}"
        except ERRORS as exc:
            return None, None, f"{what}: {exc}"
        rebuilt = ""
        if missing:
            which = " and ".join(str(m) for m in missing)
            rebuilt = f", child{'ren' if len(missing) > 1 else ''} {which} not given: rebuilt from parity"
        return reader, f"{what}, its permutation map from {source}{rebuilt}", None

    def describe(self) -> str:
        when = bounded.utc_text(self.ub.timestamp, "%Y-%m-%d %H:%M:%S UTC")
        host = f", last imported by host {self.host!r}" if self.host else ""
        side = f", {self.side}" if self.side else ""
        return f"ZFS pool {self.name!r}{side}, txg {self.ub.txg}, last written {when}{host}"


def pool_volumes(fh) -> tuple[str, list] | None:
    """(the pool's description, [(dataset object, name, its description)]) for a vdev holding a pool; else None. A
    pool that cannot be listed gives its description and the reason, with no datasets."""
    if not looks_like_zfs(fh) and not left_at_the_end(fh):
        return None
    try:
        pool = Pool(fh)
    except ZfsError as exc:
        return f"ZFS pool, not readable yet: {exc}", []
    if pool.not_read:
        return f"{pool.describe()}: {pool.not_read}", []
    out = []
    if pool.earlier:
        shown = ", ".join(map(str, pool.earlier[:12])) + (", ..." if len(pool.earlier) > 12 else "")
        described = f"{pool.describe()}; earlier pool states kept: txg {shown} (open a dataset as it stood then as " \
                    f"LABEL@txgN)"
    else:
        described = pool.describe()
    for ds in pool.datasets:
        what = "snapshot" if ds.snapshot else "dataset"
        clone = f", a clone of {ds.origin!r}" if ds.origin else ""
        out.append((ds.obj, ds.name, f"ZFS {what} {ds.name!r}{clone}"))     # why one is not readable: detect says
    count = len(pool.problems)
    note = f"; {count} problem{'s' if count != 1 else ''} reading it" if count else ""
    return described + note, out


def _ns(pair) -> int | None:
    return pair[0] * 1_000_000_000 + pair[1] if pair else None


class ZfsFS:
    """One dataset or snapshot of the pool on `fh`, by its dataset object."""

    def __init__(self, fh, obj: int, password: str | list | None = None, txg: int | None = None):
        """`password`: an encrypted dataset's passphrase (or several, tried in turn). `txg`: the dataset as it stood
        at that earlier pool state (Pool)."""
        from ..erofs import Entry

        self.Entry = Entry
        self.txg = txg
        self.pool = Pool(fh, txg)
        self.key = None
        self.problems = self.pool.problems
        self.unreadable: dict[str, str] = {}
        if self.pool.not_read:
            raise ZfsError(self.pool.not_read)
        found = [d for d in self.pool.datasets if d.obj == obj]
        if not found:
            when = f" at txg {txg}" if txg is not None else ""
            raise ZfsError(f"no dataset {obj} in pool {self.pool.name!r}{when}")
        self.dataset = found[0]
        if self.dataset.bp.encrypted:
            if password is None:
                raise ZfsLocked("native encryption: its passphrase opens it (cdexp unlock, or Unlock… in the GUI)")
            self.key = self._key(password)
        try:
            self.fs = zpl.FileSystem(dmu.ObjectSet(self.pool.read_at, self.dataset.bp, self.problems, self.key,
                                                   getattr(self.pool, "checksum_salt", None)), self.problems)
            root = self.fs.inode(self.fs.root)
        except ERRORS as exc:
            raise ZfsError(f"{self.dataset.name!r}: not read: {exc}") from None
        self.root_entry = Entry("/", "", "dir", 0, self.fs.root, mtime=_ns(root.times.get("mtime")),
                                ctime=_ns(root.times.get("ctime")), atime=_ns(root.times.get("atime")),
                                btime=_ns(root.times.get("crtime")), attributes=root.mode, uid=root.uid,
                                gid=root.gid, links=root.links)
        self.root_entry.streams = [Stream(name, size) for name, size, _where in self.fs.xattrs(root)]
        self._entries = None
        self._by_ref: dict = {}

    def _key(self, password):
        """The dataset's key, unwrapped with the passphrase from its DSL Crypto Key object. A child of an encryption
        root keeps the passphrase's salt and iterations on the root's key object, so they are taken from there."""
        from . import crypt

        mos = self.pool.mos
        try:
            key_obj = mos.zap(mos.dnode(self.dataset.dir_obj)).get("com.datto:crypto_key_obj")
            if not isinstance(key_obj, int):
                raise ZfsError("an encrypted dataset whose directory names no key object")
            entries = dict(mos.zap(mos.dnode(key_obj)))
            root = entries.get("DSL_CRYPTO_ROOT_DDOBJ")
            if "pbkdf2salt" not in entries and isinstance(root, int) and root != self.dataset.dir_obj:
                root_key = mos.zap(mos.dnode(root)).get("com.datto:crypto_key_obj")
                if isinstance(root_key, int):
                    for name, value in mos.zap(mos.dnode(root_key)).items():
                        if name in ("keyformat", "pbkdf2salt", "pbkdf2iters"):
                            entries.setdefault(name, value)
        except ERRORS as exc:
            raise ZfsError(f"its key object not read: {exc}") from None
        said = f"the {'passphrase' if crypt.keyformat_of(entries) == 'passphrase' else 'key'} does not open this " \
               f"dataset's key"
        for one in password if isinstance(password, list) else [password]:
            try:
                return crypt.unwrap(entries, one.encode("utf-8") if isinstance(one, str) else one)
            except crypt.KeyError_ as exc:
                if "does not open" in str(exc):
                    continue
                if crypt.keyformat_of(entries) != "passphrase" and str(exc).startswith(("a raw key", "a hex key")):
                    said = f"{exc}: not this dataset's {crypt.keyformat_of(entries)} key file"
                    continue
                raise ZfsError(str(exc)) from None
        raise ZfsWrongPassword(said)

    def describe(self) -> str:
        what = "snapshot" if self.dataset.snapshot else "dataset"
        if self.txg is not None:
            what += f" as it stood at txg {self.txg}"
        return f"ZFS {what} {self.dataset.name!r}, ZPL version {self.fs.version}, of {self.pool.describe()}"

    def entries(self) -> list:
        if self._entries is not None:
            return self._entries
        out, paths = [], {(): "/"}
        for parts, obj, kind, ino in self.fs.walk():
            if len(out) >= MAX_ENTRIES:
                self.problems.append(f"more than {MAX_ENTRIES} entries: the rest not listed")
                break
            parent = paths.get(parts[:-1], "/")
            # "." and ".." (never a ZFS name, so a crafted one) shown as the archive reader shows "..", so a path never
            # climbs or stands still, and an empty name as \(empty) (the commit review of 0dce4321; zpl.listdir says
            # each one)
            raw = parts[-1]
            name = (raw.replace(".", "\\x2E") if raw in (".", "..") else "\\(empty)" if raw == ""
                    else escape_component(raw))
            path = f"/{name}" if parent == "/" else f"{parent}/{name}"
            if ino is None:
                out.append(self.Entry(path, name, "other", 0, obj))
                continue
            kind_text = ("dir" if ino.is_dir else "symlink" if ino.is_link else
                         "file" if ino.mode & zpl.S_IFMT == zpl.S_IFREG else "other")
            entry = self.Entry(path, name, kind_text, 0 if ino.is_dir else ino.size, obj,
                               mtime=_ns(ino.times.get("mtime")), ctime=_ns(ino.times.get("ctime")),
                               atime=_ns(ino.times.get("atime")), btime=_ns(ino.times.get("crtime")),
                               attributes=ino.mode, uid=ino.uid, gid=ino.gid, links=ino.links)
            if ino.is_link and ino.symlink is not None:
                entry.link = ino.symlink.decode("utf-8", "replace")
            entry.streams = [Stream(name, size) for name, size, _where in self.fs.xattrs(ino)]
            if ino.is_dir:
                paths[parts] = path
            out.append(entry)
            self._by_ref.setdefault(obj, entry)
        self._entries = out
        return out

    def entry(self, ref: int):
        if ref == self.root_entry.ref:
            return self.root_entry
        self.entries()
        found = self._by_ref.get(ref)
        if found is None:
            raise ZfsError(f"no object {ref} in {self.dataset.name!r}'s tree")
        return found

    def open_stream(self, entry, name: str):
        """An extended attribute's value, by name."""
        try:
            return io.BytesIO(self.fs.xattr(self.fs.inode(entry.ref), name))
        except ERRORS as exc:
            raise ZfsError(f"{entry.path}: {exc}") from None

    def open(self, entry):
        if entry.kind == "dir":
            return io.BytesIO(b"")
        try:
            return _Contents(self.fs, self.fs.inode(entry.ref))
        except ERRORS as exc:
            raise ZfsError(f"{entry.path}: {exc}") from None


class _Contents(io.RawIOBase):
    """A file's bytes, read as asked, at most READ_CHUNK at a time."""

    def __init__(self, fs: zpl.FileSystem, ino: zpl.Inode):
        self.fs, self.ino, self.size, self.pos = fs, ino, ino.size, 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        from .. import seeking

        self.pos = seeking.position(self.pos, self.size, offset, whence)
        return self.pos

    def readinto(self, buffer):
        want = min(len(buffer), self.size - self.pos, READ_CHUNK)
        if want <= 0:
            return 0
        try:
            data = self.fs.read(self.ino, self.pos, want)
        except ERRORS as exc:
            raise ZfsError(f"object {self.ino.obj} at {self.pos}: {exc}") from None
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)
