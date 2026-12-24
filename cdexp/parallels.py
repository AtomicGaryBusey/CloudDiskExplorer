"""Parallels Desktop virtual disks: the .hdd bundle folder, read as the disk inside.

A bundle holds DiskDescriptor.xml and the image files it names. The descriptor gives the disk's size in 512-byte
sectors, its storages (one, or several for a split disk, each covering sectors [Start, End)), the image of each
storage for every snapshot (by GUID), and the snapshot tree (`Shot`: GUID and ParentGUID; `TopGUID` names the
current state when there are snapshots). An image is
- Plain: the storage's sectors as they are (a raw file, sparse on the host where unwritten);
- Compressed ("expanding"): a header ("WithoutFreeSpace", or "WithouFreSpacExt" for disks of 2 TiB and more), a
  BAT of 32-bit cluster offsets (in sectors, or in clusters for the extended format; 0: not written here) and the
  clusters. A snapshot's image holds only what was written after it was taken; the rest is read from its parent,
  and what no image holds is zeros. Format: QEMU's docs/interop/parallels.rst;
- DMG: an Apple disk image the bundle was made from (`prl_disk_tool create --dmg`), named by an absolute path.

Checked against bundles Parallels Desktop 27 made itself (prl_disk_tool create and convert: plain, expanding,
split, from a DMG), research log 35. Encrypted Parallels disks are refused (their key derivation is not documented).

A bundle is evidence: every structure is bounded by the files' own sizes, image files must be regular files inside
the bundle folder (not links), and a DMG image is looked for by its file name beside the bundle, never at the path
the descriptor gives (which could name any file of the examiner's).
"""

from __future__ import annotations

import io
import os
import re
import struct
import threading

from defusedxml import DefusedXmlException, ElementTree as ET

from . import seeking

SECTOR = 512
MAX_DESCRIPTOR = 1 << 20
MAX_STORAGES = 4096          # a split disk's parts (2 GiB each by default: 8 TiB)
MAX_CHAIN = 256              # snapshots from the current state back to the base
MAX_SECTORS = 1 << 41        # 1 PiB
MAX_CLUSTER = 1 << 16        # sectors per cluster (32 MiB); Parallels uses 2048 (1 MiB)
ZERO_GUID = "{00000000-0000-0000-0000-000000000000}"
_GUID = re.compile(r"^\{[0-9a-fA-F-]{36}\}$")
_HEADER = struct.Struct("<16sIIIIIQIIIQ")   # magic, version, heads, cylinders, tracks, bat entries, sectors,
                                            # in use, data offset, flags, extension offset


class ParallelsError(Exception):
    pass


class ParallelsReadError(ParallelsError, OSError):
    """A cluster that cannot be read, met while the disk is."""


def is_hdd_bundle(source: str) -> bool:
    """A local .hdd bundle folder, or a path or URL to its DiskDescriptor.xml."""
    if os.path.isdir(source):
        return os.path.isfile(os.path.join(source, "DiskDescriptor.xml"))
    return source.split("?", 1)[0].endswith("/DiskDescriptor.xml")


def split_selector(source: str) -> tuple[str, str | None]:
    """BUNDLE#{GUID}: the bundle, and the snapshot to read it as (None: its current state)."""
    base, sep, guid = source.rpartition("#")
    if sep and _GUID.match(guid):
        return base, guid.lower()
    return source, None


class _Image:
    """One image file of one storage: run(sector) -> (sectors available from there, file offset or None)."""

    def __init__(self, kind: str, fh, sectors: int, name: str):
        self.kind, self.fh, self.sectors, self.name = kind, fh, sectors, name
        self.cluster = sectors or 1
        self.bat: tuple = ()
        self.multiplier = 1
        if kind == "Compressed":
            self._read_header()

    def _read_header(self):
        self.fh.seek(0)
        raw = self.fh.read(_HEADER.size)
        if len(raw) < _HEADER.size:
            raise ParallelsError(f"{self.name}: shorter than an expanding image's header")
        magic, version, _, _, tracks, entries, sectors, _, data_off, flags, _ = _HEADER.unpack(raw)
        if magic not in (b"WithoutFreeSpace", b"WithouFreSpacExt") or version != 2:
            raise ParallelsError(f"{self.name}: not a Parallels expanding image (magic {magic[:16]!r}, version "
                                 f"{version})")
        if not 0 < tracks <= MAX_CLUSTER:
            raise ParallelsError(f"{self.name}: a cluster of {tracks} sectors")
        if entries != -(-self.sectors // tracks):
            raise ParallelsError(f"{self.name}: {entries} BAT entries for {self.sectors} sectors in clusters of "
                                 f"{tracks}")
        size = self._file_size()
        if 64 + 4 * entries > size:
            raise ParallelsError(f"{self.name}: a BAT of {entries} entries past the end of the file ({size} bytes)")
        self.cluster = tracks
        self.multiplier = tracks if magic == b"WithouFreSpacExt" else 1   # BAT entries in clusters, or in sectors
        if flags & 1:   # the Empty Image bit: nothing written
            self.bat = (0,) * entries
            return
        self.fh.seek(64)
        self.bat = struct.unpack(f"<{entries}I", self.fh.read(4 * entries))
        self.end = size

    def _file_size(self) -> int:
        self.fh.seek(0, io.SEEK_END)
        return self.fh.tell()

    def run(self, sector: int) -> tuple[int, int | None]:
        if self.kind == "Plain" or self.kind == "DMG":
            return self.sectors - sector, sector * SECTOR
        index, inside = divmod(sector, self.cluster)
        left = self.cluster - inside
        entry = self.bat[index]
        if not entry:
            return left, None
        offset = (entry * self.multiplier + inside) * SECTOR
        if offset + SECTOR > self.end:
            raise ParallelsReadError(f"{self.name}: cluster {index} at {entry * self.multiplier * SECTOR} is past the "
                                     f"end of the file")
        return left, offset


class HddBundleDisk(io.RawIOBase):
    """The disk inside a Parallels .hdd bundle: `descriptor` is DiskDescriptor.xml (a path or URL; a local bundle
    folder works too), `open_file(path)` opens a file beside it (None if it does not exist), `open_dmg(path)` opens
    a DMG image as its disk. `snapshot`: a Shot GUID to read the disk as it was then (default: the current state)."""

    def __init__(self, descriptor: str, open_file, open_dmg=None, snapshot: str | None = None):
        from .parts import sibling

        if os.path.isdir(descriptor):
            descriptor = os.path.join(descriptor, "DiskDescriptor.xml")
        from .blob import Stats

        self.descriptor = descriptor
        self.stats = Stats()   # what `info` and the GUI report reading (nothing is fetched: local files)
        self.pos = 0
        self.allocated = None
        self.cache_path = None
        self._lock = threading.Lock()
        self.identity_files: list[str] = []   # image files opened, for the cache's identity (cli._chain_identity)
        self._handles: list = []
        fh = open_file(descriptor)
        if fh is None:
            raise ParallelsError(f"no DiskDescriptor.xml at {descriptor}")
        try:
            raw = fh.read(MAX_DESCRIPTOR + 1)
        finally:
            fh.close()
        if len(raw) > MAX_DESCRIPTOR:
            raise ParallelsError("DiskDescriptor.xml is over 1 MiB")
        try:   # defusedxml: no entities, no external references (Parallels writes neither)
            root = ET.fromstring(raw, forbid_dtd=True)
        except (ET.ParseError, DefusedXmlException) as exc:
            raise ParallelsError(f"unreadable DiskDescriptor.xml: {type(exc).__name__}: {exc}") from None
        if root.tag != "Parallels_disk_image":
            raise ParallelsError(f"not a Parallels disk descriptor (root element {root.tag!r})")

        def number(node, path: str) -> int:
            text = node.findtext(path)
            if text is None or not text.strip().isdigit():
                raise ParallelsError(f"DiskDescriptor.xml: {path} is {text!r}")
            return int(text)

        params = root.find("Disk_Parameters")
        if params is None:
            raise ParallelsError("DiskDescriptor.xml has no Disk_Parameters")
        sectors = number(params, "Disk_size")
        if not 0 < sectors <= MAX_SECTORS:
            raise ParallelsError(f"a disk of {sectors} sectors")
        logical = params.findtext("LogicSectorSize")
        if logical is not None and logical.strip() not in ("", "512"):
            raise ParallelsError(f"{logical.strip()}-byte logical sectors (only 512 is known)")
        engine = (params.findtext("Encryption/Engine") or "").strip()
        if engine and engine != ZERO_GUID:
            raise ParallelsError("an encrypted Parallels disk (Encryption engine "
                                 f"{engine}): not readable without Parallels")
        self.size = sectors * SECTOR
        self.name = (params.findtext("Name") or "").strip()

        shots: dict[str, str] = {}
        for shot in root.findall("Snapshots/Shot"):
            guid, parent = (shot.findtext("GUID") or "").strip().lower(), (shot.findtext("ParentGUID") or "").strip().lower()
            if not _GUID.match(guid) or not _GUID.match(parent):
                raise ParallelsError(f"a snapshot with GUID {guid!r} and parent {parent!r}")
            shots[guid] = parent
        if not shots:
            raise ParallelsError("DiskDescriptor.xml lists no snapshot (not even the base image)")
        top = (root.findtext("Snapshots/TopGUID") or "").strip().lower()
        if not top:
            leaves = set(shots) - set(shots.values())
            if len(leaves) != 1:
                raise ParallelsError(f"{len(leaves)} snapshots with no child and no TopGUID: which is current?")
            top = leaves.pop()
        self.current = top
        start = snapshot or top
        if start not in shots:
            raise ParallelsError(f"no snapshot {start} (the bundle has {', '.join(sorted(shots))})")
        chain = [start]
        while shots[chain[-1]] != ZERO_GUID:
            if len(chain) >= MAX_CHAIN or shots[chain[-1]] in chain:
                raise ParallelsError("the snapshot tree loops, or is deeper than 256")
            parent = shots[chain[-1]]
            if parent not in shots:
                raise ParallelsError(f"snapshot {chain[-1]} names a parent {parent} the bundle does not list")
            chain.append(parent)
        self.snapshot, self.chain = start, chain
        self.parallels_snapshots = [(guid, shots[guid]) for guid in shots]   # for `info`: each shot, its parent

        storages = []
        for node in root.findall("StorageData/Storage"):
            first, end = number(node, "Start"), number(node, "End")
            images = {}
            for image in node.findall("Image"):
                guid = (image.findtext("GUID") or "").strip().lower()
                images[guid] = ((image.findtext("Type") or "").strip(), (image.findtext("File") or "").strip())
            storages.append((first, end, images))
        if not storages or len(storages) > MAX_STORAGES:
            raise ParallelsError(f"{len(storages)} storages")
        storages.sort(key=lambda s: s[0])
        expected = 0
        for first, end, _ in storages:
            if first != expected or end <= first:
                raise ParallelsError(f"storages do not cover the disk in order: one runs from sector {first} to {end} "
                                     f"after sector {expected}")
            expected = end
        if expected != sectors:
            raise ParallelsError(f"the storages cover {expected} sectors of a {sectors}-sector disk")

        self.kinds = set()
        self._storages = []   # (start, end, [image per snapshot of the chain, current first])
        try:
            for first, end, images in storages:
                layers = []
                for guid in chain:
                    if guid not in images:
                        raise ParallelsError(f"storage at sector {first} has no image for snapshot {guid}")
                    kind, name = images[guid]
                    layers.append(self._open_image(kind, name, end - first, open_file, open_dmg, sibling))
                    self.kinds.add(kind)
                self._storages.append((first, end, layers))
        except Exception:
            self.close()
            raise
        self._starts = [s[0] for s in self._storages]

    def _open_image(self, kind: str, name: str, sectors: int, open_file, open_dmg, sibling):
        if kind not in ("Plain", "Compressed", "DMG"):
            raise ParallelsError(f"an image of type {kind!r} (known: Plain, Compressed, DMG)")
        if not name:
            raise ParallelsError(f"a {kind} image with no file name")
        base = re.split(r"[/\\]", name)[-1]
        if kind == "DMG":
            # The descriptor names it by an absolute path on the Mac that made the bundle: only its file name, beside
            # the bundle folder, is used.
            if open_dmg is None or self.descriptor.startswith(("http://", "https://")):
                raise ParallelsError(f"made from the DMG {name}, which is read only beside a local bundle")
            path = sibling(os.path.dirname(self.descriptor), base)   # beside the bundle folder
            fh = open_dmg(path) if os.path.isfile(path) and not os.path.islink(path) else None
            if fh is None:
                raise ParallelsError(f"made from the DMG {name}: put {base} beside the bundle folder (a regular "
                                     f"file, not a link)")
            self.identity_files.append(path)
            if getattr(fh, "size", sectors * SECTOR) < sectors * SECTOR:
                raise ParallelsError(f"the DMG {base} holds {fh.size} bytes, the bundle {sectors * SECTOR}")
        else:
            if base != name:
                raise ParallelsError(f"an image file {name!r} outside the bundle folder")
            path = sibling(self.descriptor, base)
            fh = open_file(path)
            if fh is None:
                raise ParallelsError(f"the image file {base} is missing from the bundle")
            self.identity_files.append(path)
        self._handles.append(fh)
        try:
            image = _Image(kind, fh, sectors, base)
        except OSError as exc:
            raise ParallelsError(f"{base}: {exc}") from None
        if kind == "Plain":
            image.end = None
        return image

    # -- reading ------------------------------------------------------------------------------------

    def describe(self) -> str:
        kinds = {"Plain": "plain", "Compressed": "expanding", "DMG": "made from a DMG"}
        what = "/".join(kinds[k] for k in sorted(self.kinds))
        parts = f", split in {len(self._storages)} files" if len(self._storages) > 1 else ""
        state = "current state" if self.snapshot == self.current else f"snapshot {self.snapshot}"
        shots = len(self.parallels_snapshots) - 1
        history = f", {shots} snapshot{'' if shots == 1 else 's'}, {state}" if shots else ""
        return f"Parallels disk ({what}{parts}{history}), {self.size / (1 << 30):.2f} GiB"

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
        want = min(len(buffer), max(0, self.size - self.pos))
        done = 0
        with self._lock:
            while done < want:
                data = self._read_at(self.pos, want - done)
                buffer[done:done + len(data)] = data
                done += len(data)
                self.pos += len(data)
        return done

    def _read_at(self, pos: int, length: int) -> bytes:
        """Some bytes from `pos` (at least one, at most `length`): from the first image of the chain that holds
        them, or zeros."""
        import bisect

        sector, inside = divmod(pos, SECTOR)
        first, end, layers = self._storages[bisect.bisect_right(self._starts, sector) - 1]
        local = sector - first
        limit = min(length, (end - sector) * SECTOR - inside)
        for image in layers:
            available, offset = image.run(local)
            limit = min(limit, available * SECTOR - inside)
            if offset is not None:
                image.fh.seek(offset + inside)
                data = image.fh.read(limit)
                return data + bytes(limit - len(data))   # a plain file shorter than its storage: unwritten, zeros
        return bytes(limit)

    def data_ranges(self, offset: int, length: int) -> list[tuple[int, int]]:
        """What of [offset, offset + length) may hold data (sparse.data_ranges): the clusters an image of the chain
        stores (a plain image stores all of its part). A cluster no image of the chain holds reads as zeros."""
        import bisect

        from .sparse import joined

        out: list[tuple[int, int]] = []
        end = min(offset + length, self.size)
        position = max(0, offset)
        with self._lock:
            while position < end:
                sector, inside = divmod(position, SECTOR)
                first, last, layers = self._storages[bisect.bisect_right(self._starts, sector) - 1]
                local = sector - first
                limit = min(end - position, (last - sector) * SECTOR - inside)
                stored = False
                for image in layers:
                    available, where = image.run(local)
                    limit = min(limit, available * SECTOR - inside)
                    if where is not None:
                        stored = True
                        break
                if limit <= 0:
                    return [(offset, length)]       # a layout this does not follow: all of it may hold data
                if stored:
                    joined(out, position, limit)
                position += limit
        if offset + length > self.size:             # past the disk's end: a read there comes up short, and says so
            joined(out, max(offset, self.size), offset + length - max(offset, self.size))
        return out

    def prefetch_ranges(self, ranges, progress=None) -> int:
        from .blob import not_mapped

        return not_mapped()

    def close(self):
        for fh in getattr(self, "_handles", []):
            try:
                fh.close()
            except Exception:
                pass
        self._handles = []
        super().close()


def local_opener(bundle: str):
    """An opener for a local bundle's files, None for one that does not exist. Each must be a regular file inside the
    bundle folder: a symbolic link (an image -> a file of the examiner's) or a FIFO is refused, not followed."""
    root = os.path.realpath(bundle if os.path.isdir(bundle) else os.path.dirname(bundle))

    def opener(path: str):
        import stat

        from .blob import local_version, note_source

        if not os.path.realpath(path).startswith(root + os.sep):
            raise ParallelsError(f"{path} is outside the bundle (a symbolic link in it?)")
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise ParallelsError(f"{path}: not opened ({exc.strerror}; a symbolic link?)") from None
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise ParallelsError(f"{path} is not a regular file")
        note_source(local_version(path, os.fstat(fd)))
        return os.fdopen(fd, "rb")
    return opener
