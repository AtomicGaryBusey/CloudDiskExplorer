"""QEMU disk images (qcow2, versions 2 and 3, and the first qcow, version 1): the disk inside, as a seekable file object.

Written from QEMU's published description of the format (docs/interop/qcow2.txt in QEMU's source) and checked
against qemu-img on images it and qemu-io made. The header (big-endian, "QFI\\xfb") gives the cluster size, the
virtual size and the L1 table; each L1 entry points to an L2 table, whose entries locate each cluster: a host offset
(bits 9-55), the "reads as zeros" flag (bit 0, version 3), or for a compressed cluster (bit 62) an offset and a
sector count packed together, its bytes raw deflate (zlib) or zstd (compression type 1, version 3). A cluster with
no offset and no zero flag is unallocated: it reads from the backing file the header names (another qcow2, or a raw
file when its format extension says raw), or as zeros when there is none. The current state is what is read, or one of
the internal snapshots (snapshot:ID#IMAGE; `at_snapshot`): each keeps an L1 table of its own.

The backing file is found as a differencing VHD's parent is (beside the image, or in a folder given with parents:),
a raw one by its file name only, never a path the image names, and must be there: an image whose backing file is missing is refused, never read as zeros. Zstandard-compressed
clusters are read as one frame each (zstdframe.py). LUKS-encrypted images
(qemu's encrypt.format=luks: the header in the image, named by the full disk encryption header extension) are read
with their password, each data cluster decrypted with AES-XTS by 512-byte sector numbered from its place in the file.
Images in qcow's old AES encryption (crypt_method 1, qcow2 and qcow version 1; deprecated by QEMU, still written by
qemu-img 7.2) are read with their password too: AES-128-CBC by 512-byte sector, the IV the sector's number on the
virtual disk (plain64), the key the password's first 16 bytes, zero-padded (as QEMU's crypto/block-qcow.c sets
them; checked against qemu-img's own decryption, tests/fixtures/make-qcow-aes.sh). That format
has no check of the password: a wrong one reads as noise, and that is said. Compressed clusters are not encrypted
in it, as QEMU reads them. With extended L2 entries (version 3, extended_l2=on) each entry has a second word: two bits
for each 32nd of the cluster (a subcluster), stored in it or read as zeros; with neither it is the backing file's.
An image can keep its data in another file (version 3, data_file=), with the tables here: that file is found by its name
only, as a raw backing file is, and the image is refused without it.
"""

from __future__ import annotations

import errno
import io
import re
import struct
import threading
import zlib
from collections import Counter, OrderedDict
from dataclasses import dataclass

from . import neverread
from .unread import answered

MAGIC = b"QFI\xfb"
L1_MASK = 0x00FFFFFFFFFFFE00
COMPRESSED = 1 << 62
ZERO_FLAG = 1
INCOMPAT_DIRTY, INCOMPAT_CORRUPT, INCOMPAT_DATA_FILE, INCOMPAT_COMPRESSION, INCOMPAT_EXTENDED_L2 = 1, 2, 4, 8, 16
EXT_END, EXT_BACKING_FORMAT, EXT_FEATURES, EXT_DATA_FILE, EXT_CRYPTO = 0, 0xE2792ACA, 0x6803F857, 0x44415441, 0x0537BE77
MAX_L1 = 1 << 24
MAX_SIZE = 1 << 56
MAX_LUKS_HEADER = 256 << 20     # a LUKS header in the image: LUKS1's, or LUKS2's metadata and key slots
MAX_BACKING_NAME = 1023
MAX_SNAPSHOTS = 65536
PLAIN_ID = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,59}")   # a snapshot's ID that a command can be suggested with
TABLE_CACHE = 256
CLUSTER_CACHE = 64


class QcowError(Exception):
    pass


def clipped(text: str) -> str:
    return text if len(text) <= 60 else text[:60] + "..."


class QcowLocked(QcowError, SystemExit):
    """A LUKS-encrypted image with no password, or a wrong one: a SystemExit too, so the command line says why as
    open_any says any refusal, and a caller that asks for the password (the GUI) can tell it apart."""

    def __init__(self, *args):
        super().__init__(*args)
        # Exception.__init__ comes first in the MRO, so SystemExit's would never set `code`: without this the
        # command line exited 0 and said nothing
        self.code = args[0] if args else None


class QcowReadError(QcowError, OSError):
    pass


@dataclass(frozen=True)
class Snapshot:
    """One entry of the snapshot table: the disk as it was, by its own L1 table."""

    id: str
    name: str
    taken: int                  # ns since 1970, by the host's clock
    l1_at: int
    l1_size: int
    size: int | None            # of the disk then (None: the entry does not say)
    memory: int                 # bytes of the virtual machine's memory and device state kept with it


@answered()
def is_qcow(fh) -> bool:
    try:
        fh.seek(0)
        return fh.read(4) == MAGIC
    except OSError:
        return False


def is_encrypted(fh) -> bool:
    """A qcow header that says its data is encrypted: LUKS (crypt_method 2, qcow2) or qcow's old AES (1, qcow2 and
    version 1). Its password is needed to read it."""
    try:
        fh.seek(4)
        version = struct.unpack(">I", fh.read(4))[0]
        fh.seek(36 if version == 1 else 32)
        raw = fh.read(4)
        return len(raw) == 4 and struct.unpack(">I", raw)[0] in ((1,) if version == 1 else (1, 2))
    except (OSError, struct.error):
        return False


class QcowDisk(io.RawIOBase):
    """The disk inside a qcow2 image. A backing file is opened with `opener` (another image) or `open_raw` (a raw
    file), unless given as `parent`."""

    def __init__(self, fh, source: str = "", opener=None, open_raw=None, parent=None, search=(), password=None):
        self.fh, self.source = fh, source
        self.data, self.data_size, self.data_name = fh, 0, None     # where clusters are: another file when it names one
        self.identity_files: list[str] = []
        self.password = password
        self.crypto = None              # the LUKS volume key once unlocked (see _unlock)
        self.aes_key = None             # qcow's old AES: the key from the password
        self.lock = threading.Lock()
        fh.seek(0, io.SEEK_END)
        self.file_size = self.data_size = fh.tell()
        head = self._read(0, 104)
        (magic, version, backing_at, backing_size, cluster_bits, size, crypt, l1_size, l1_at, _rc_at, _rc_clusters,
         snapshots, snapshots_at) = struct.unpack_from(">4sIQIIQIIQQIIQ", head, 0)
        if magic != MAGIC:
            raise QcowError("not a qcow image")
        self.l2_bits = None
        if version == 1:
            # QEMU's first qcow (block/qcow.c): a 48-byte header, L2 tables of 2 ** l2_bits entries, no zero clusters,
            # no snapshots, no header extensions; its own encryption only (old AES)
            backing_at, backing_size, _mtime, size, cluster_bits, l2_bits, _pad, crypt, l1_at = struct.unpack_from(
                ">QIIQBBHIQ", head, 8)
            if crypt not in (0, 1):
                raise QcowError(f"encryption method {crypt}: not one qcow version 1 defines")
            if not 9 <= cluster_bits <= 16 or not 6 <= l2_bits <= 16:
                raise QcowError(f"a qcow version 1 image of 2 ** {cluster_bits}-byte clusters and 2 ** {l2_bits}-entry "
                                f"L2 tables: not one QEMU writes")
            self.l2_bits = l2_bits
            l1_size = -(-size // (1 << (cluster_bits + l2_bits))) if size else 0
            snapshots = snapshots_at = 0
        elif version not in (2, 3):
            raise QcowError(f"qcow version {version}: 1, 2 and 3 are read")
        if version > 1 and not 9 <= cluster_bits <= 21:
            raise QcowError(f"clusters of 2 ** {cluster_bits} bytes: qcow2's are 512 bytes to 2 MiB")
        if version > 1 and crypt not in (0, 1, 2):
            raise QcowError(f"encryption method {crypt}: not one qcow2 defines")
        self.encrypted = crypt == 2
        if crypt == 1:
            self._old_aes(version)
        if size > MAX_SIZE:
            raise QcowError(f"a virtual size of {size} bytes is past what this reads")
        self.version, self.cluster_bits, self.cluster = version, cluster_bits, 1 << cluster_bits
        self.l2_entries = 1 << self.l2_bits if self.l2_bits else self.cluster // 8
        self.compressed_flag = 1 << 63 if version == 1 else COMPRESSED      # bit 63 in qcow version 1, 62 in qcow2
        self.size, self.compression = size, 0
        self.extended = False           # extended L2 entries: a second word says what each 32nd of a cluster is
        incompatible, header_length = 0, 72 if version > 1 else 48
        if version == 3:
            incompatible, = struct.unpack_from(">Q", head, 72)
            header_length, = struct.unpack_from(">I", head, 100)
            if header_length > 104:
                self.compression = self._read(104, 1)[0]
            if incompatible & INCOMPAT_EXTENDED_L2:
                if cluster_bits < 14:
                    raise QcowError(f"extended L2 entries with clusters of {self.cluster} bytes: QEMU's have 16 KiB or more")
                self.extended, self.l2_entries = True, self.cluster // 16
            if incompatible & INCOMPAT_CORRUPT:
                raise QcowError("QEMU marked this image corrupt: not read")
            if incompatible & ~(INCOMPAT_DIRTY | INCOMPAT_COMPRESSION | INCOMPAT_EXTENDED_L2 | INCOMPAT_DATA_FILE):
                raise QcowError(f"incompatible features {incompatible:#x} this does not know")
        self.dirty = bool(incompatible & INCOMPAT_DIRTY)
        self.backing_format = None
        self.taken_as_raw = False       # its backing file, whose format it does not say
        if version > 1:                 # version 1 has no header extensions
            self._extensions(header_length, backing_at)
        if self.encrypted and self.crypto is None:      # never ciphertext read as the disk
            raise QcowError("an encrypted qcow2 image (LUKS) with no encryption header extension: not read")
        # L1 table
        self.l1 = self._l1(l1_at, l1_size, size)
        self._tables: OrderedDict[int, tuple] = OrderedDict()
        self._clusters: OrderedDict[int, bytes] = OrderedDict()
        self.snapshots = self._snapshot_table(snapshots, snapshots_at)
        self.snapshots_said = snapshots         # by the header
        self.snapshot: Snapshot | None = None   # the one read (at_snapshot); None: the current state
        if incompatible & INCOMPAT_DATA_FILE:
            self._open_data(open_raw, search)
        # the backing file
        self.backing = None
        self.parent = None
        if backing_at and backing_size:
            if backing_size > MAX_BACKING_NAME or backing_at + backing_size > self.file_size:
                raise QcowError("the backing file's name runs past the image")
            self.backing = self._read(backing_at, backing_size).decode("utf-8", "replace")
            try:
                self.parent = parent if parent is not None else self._open_backing(opener, open_raw, search)
            except BaseException:
                if self.data is not fh:
                    self.data.close()
                raise
        self.pos = 0
        self.cache_path = getattr(fh, "cache_path", None)
        self.allocated = None

    def _read(self, offset: int, length: int, fh=None) -> bytes:
        fh = self.fh if fh is None else fh
        with self.lock:
            fh.seek(offset)
            data = fh.read(length)
        if len(data) < length:
            raise QcowReadError(f"short read at byte {offset} of the qcow2 image" + ("" if fh is self.fh else "'s data file"))
        return data

    @property
    def _apart(self) -> bool:
        """The data is in another file. There, the first cluster can be at byte 0: bit 63 says that it is used."""
        return self.data is not self.fh

    def _placed(self, entry: int) -> bool:
        return bool(entry & L1_MASK or (self._apart and entry >> 63))

    def _check(self, number: int, end: int) -> None:
        if end > self.data_size:
            raise QcowReadError(f"cluster {number} lies past the end of the image" + ("'s data file" if self._apart else ""))

    def _by_name(self, name: str | None, search) -> list[str]:
        """Where a raw file that the image names may be: beside it, or in a parents: folder. A raw file is any file, so
        only its name is taken, never a path from the evidence (which could name any file on this computer and show it as
        the disk's data)."""
        from .parts import sibling
        from .vhd import file_name, in_folder

        name = file_name(name) if name else None
        return ([sibling(self.source, name)] if name and self.source else []) + \
            [in_folder(folder, name) for folder in search if name]

    def _open_data(self, open_raw, search) -> None:
        from .blob import scrub
        from .vhd import clip

        if self.data_name is None:
            raise QcowError("its data is in an external data file, which it does not name: not read")
        errors = []
        for candidate in self._by_name(self.data_name, search) if open_raw is not None else []:
            try:
                self.data = open_raw(candidate)
            except Exception as exc:  # noqa: BLE001 (any reason a candidate fails is reported)
                errors.append(f"{clip(scrub(candidate), 200)}: {clip(scrub(str(exc)), 500)}")
                continue
            self.data.seek(0, io.SEEK_END)
            self.data_size = self.data.tell()
            self.identity_files.append(candidate)
            return
        raise QcowError(f"its data is in an external data file, {clip(self.data_name, 200)!r}, which could not be opened "
                        f"({'; '.join(errors) or 'nowhere to look for it'}): give a folder to look in as parents:DIR#IMAGE")

    def _extensions(self, at: int, end_hint: int) -> None:
        limit = min(self.file_size, self.cluster, end_hint or self.cluster)
        for _ in range(64):
            if at + 8 > limit:
                return
            kind, length = struct.unpack(">II", self._read(at, 8))
            if kind == EXT_END:
                return
            if at + 8 + length > self.file_size:
                raise QcowError("a header extension runs past the image")
            if kind == EXT_BACKING_FORMAT and length <= 64:
                self.backing_format = self._read(at + 8, length).decode("ascii", "replace")
            elif kind == EXT_CRYPTO and length >= 16:
                self._unlock(*struct.unpack(">QQ", self._read(at + 8, 16)))
            elif kind == EXT_DATA_FILE and length <= MAX_BACKING_NAME:
                self.data_name = self._read(at + 8, length).decode("utf-8", "replace")
            at += 8 + -(-length // 8) * 8

    def _unlock(self, at: int, length: int) -> None:
        """The LUKS header qemu keeps in the image (the full disk encryption header extension names where), unlocked
        with the image's password: its volume key decrypts each data cluster, AES-XTS by 512-byte sector, the sector
        number from the cluster's place in the image file (qemu's crypt_physical_offset for LUKS)."""
        from . import needs
        from .disk import UnlockError, check_luks_costs, open_luks

        if not self.encrypted:
            raise QcowError("an encryption header in an image that is not encrypted")
        needs.check("dissect.fve", QcowError)
        if length > MAX_LUKS_HEADER or at + length > self.file_size:
            raise QcowError(f"its LUKS header ({length} bytes at {at}) is past what this reads")
        region = self._read(at, length)
        if region[:6] != b"LUKS\xba\xbe":
            raise QcowError("its encryption header is not a LUKS header")
        cipher, mode = (region[a:b].split(b"\0", 1)[0].decode("ascii", "replace") for a, b in ((8, 40), (40, 72)))
        if (cipher, mode) != ("aes", "xts-plain64"):
            raise QcowError(f"a LUKS image with {cipher}-{mode}: not read (qemu's default, aes-xts-plain64, is)")
        if not self.password:
            raise QcowLocked("an encrypted qcow2 image (LUKS): its password is needed (`cdexp unlock DISK -v image` "
                            "asks for it, or the GUI's Image password)")
        try:
            luks = open_luks(io.BytesIO(region))
            check_luks_costs(luks.metadata)
            luks.unlock_with_passphrase(self.password)
        except UnlockError as exc:
            raise QcowError(f"its LUKS header: {exc}") from None
        except Exception as exc:
            raise QcowLocked(f"the password did not unlock its LUKS header ({exc})") from None
        if not luks.unlocked:
            raise QcowLocked("the password did not unlock its LUKS header")
        key = luks._active_volume_key
        if len(key) not in (32, 64):
            raise QcowError(f"a {len(key) * 8}-bit XTS key: not read")
        self.crypto = key

    def _old_aes(self, version: int) -> None:
        """Take the key of qcow's old AES from the password: its first 16 bytes (UTF-8), zero-padded, as QEMU does.
        There is nothing in the image to check it against."""
        what = "qcow2" if version > 1 else "qcow version 1"
        if not self.password:
            raise QcowLocked(f"an encrypted {what} image (qcow's old AES): its password is needed (`cdexp unlock DISK "
                             "-v image` asks for it, or the GUI's Image password)")
        password = self.password.encode("utf-8") if isinstance(self.password, str) else bytes(self.password)
        self.aes_key = password[:16].ljust(16, b"\0")

    def _aes_decrypted(self, at: int, n: int, guest: int) -> bytes:
        """`n` bytes of the image file from `at`, which hold the disk's bytes from `guest`, decrypted with the old
        AES: whole 512-byte sectors, each AES-128-CBC with its sector number on the disk as the IV."""
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        first, end = at // 512 * 512, -(-(at + n) // 512) * 512
        sector = (guest - (at - first)) // 512
        raw = self._read(first, end - first, self.data).ljust(end - first, b"\0")
        out = bytearray()
        for i in range(0, len(raw), 512):
            decryptor = Cipher(algorithms.AES(self.aes_key),
                               modes.CBC((sector + i // 512).to_bytes(16, "little"))).decryptor()
            out += decryptor.update(raw[i:i + 512]) + decryptor.finalize()
        return bytes(out[at - first:at - first + n])

    def _decrypted(self, at: int, n: int) -> bytes:
        """`n` bytes of the image file from `at`, decrypted: whole 512-byte sectors, each its own XTS tweak."""
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        first, end = at // 512 * 512, -(-(at + n) // 512) * 512
        raw = self._read(first, end - first, self.data).ljust(end - first, b"\0")
        out = bytearray()
        for i in range(0, len(raw), 512):
            decryptor = Cipher(algorithms.AES(self.crypto),
                               modes.XTS(((first + i) // 512).to_bytes(16, "little"))).decryptor()
            out += decryptor.update(raw[i:i + 512]) + decryptor.finalize()
        return bytes(out[at - first:at - first + n])

    def _l1(self, at: int, count: int, size: int) -> tuple:
        """An L1 table: the image's own, or a snapshot's."""
        entries = -(-size // (self.cluster * self.l2_entries)) if size else 0
        if count < entries or count > MAX_L1 or at + 8 * count > self.file_size:
            raise QcowError(f"an L1 table of {count} entries at {at}: not one for a disk of {size} bytes")
        return struct.unpack(f">{count}Q", self._read(at, 8 * count)) if count else ()

    def _snapshot_table(self, count: int, at: int) -> list[Snapshot]:
        found = []
        for _ in range(min(count, MAX_SNAPSHOTS)):
            if at + 40 > self.file_size:
                break
            l1_at, l1_size, id_size, name_size, seconds, ns, _clock, memory, extra = struct.unpack(
                ">QIHHIIQII", self._read(at, 40))
            start = at + 40 + extra
            if start + id_size + name_size > self.file_size:
                break
            size = None
            if extra >= 16:             # always in version 3: the memory's size in 64 bits, and the disk's
                memory, size = struct.unpack(">QQ", self._read(at + 40, 16))
            text = self._read(start, id_size + name_size)
            found.append(Snapshot(text[:id_size].decode("utf-8", "replace"), text[id_size:].decode("utf-8", "replace"),
                                  seconds * 10**9 + ns, l1_at, l1_size, size, memory))
            at = start + id_size + name_size
            at = -(-at // 8) * 8
        return found

    def selectors(self) -> list[str]:
        """What names each snapshot in snapshot:ID#IMAGE: its ID, or where that is no use (none, given twice, or more
        than plain letters and digits: `info` prints it in a command to copy) @ and its place in the table, from 1."""
        ids = Counter(shot.id for shot in self.snapshots)
        return [shot.id if ids[shot.id] == 1 and PLAIN_ID.fullmatch(shot.id) else f"@{n}" for n, shot in enumerate(self.snapshots, 1)]

    def at_snapshot(self, which: str) -> None:
        """Read the disk as it was at a snapshot: by its selector, else by its name when only one has it."""
        named = self.selectors()
        at = [i for i, selector in enumerate(named) if selector == which] or \
            [i for i, shot in enumerate(self.snapshots) if which in (f"@{i + 1}", shot.name)]
        if len(at) != 1:
            some = ", ".join(f"{s} ({clipped(shot.name)!r})" for s, shot in list(zip(named, self.snapshots))[:8])
            raise QcowError(f"{len(at) or 'no'} snapshot{'s' if at else ''} of the image named {clipped(which)!r}: it has "
                            + (some + (", ..." if len(named) > 8 else "") if some else "none"))
        shot = self.snapshots[at[0]]
        size = self.size if shot.size is None else shot.size
        if size > MAX_SIZE:
            raise QcowError(f"a virtual size of {size} bytes is past what this reads")
        self._aligned(shot.l1_at, "the snapshot's L1 table")
        self.l1, self.size = self._l1(shot.l1_at, shot.l1_size, size), size
        self.snapshot, self.pos = shot, 0
        self._clusters.clear()          # kept by their number on the disk, which is another disk now
        if self.cache_path is not None:         # an index of the current state is not this one's
            self.cache_path = self.cache_path / f"snapshot-{shot.l1_at:x}-{shot.taken}"

    def _open_backing(self, opener, open_raw, search):
        from .blob import scrub
        from .vhd import clip, parent_search

        raw = (self.backing_format or "").lower() == "raw"
        if opener is None:                      # the caller does not follow parents: nor a raw backing file
            raise QcowError(f"its backing file {clip(self.backing, 200)!r} is needed")
        use = open_raw if raw else opener
        if use is None:
            raise QcowError(f"its backing file {clip(self.backing, 200)!r} is needed")
        by_name = self._by_name(self.backing, search)
        candidates = by_name if raw else parent_search(self.source, self.backing, [self.backing], search)
        errors = []
        for candidate in candidates:
            try:
                try:
                    disk = use(candidate)
                except Exception as exc:
                    # Version 1, and qcow2 images of older QEMUs, do not say what the backing file is: QEMU reads one
                    # that is no image it knows as raw
                    if self.backing_format is not None or open_raw is None or candidate not in by_name or \
                            not getattr(exc, "plain_file", False):
                        raise
                    disk = open_raw(candidate)
                    self.taken_as_raw = True
            except Exception as exc:  # noqa: BLE001 (any reason a candidate fails is reported)
                errors.append(f"{clip(scrub(candidate), 200)}: {clip(scrub(str(exc)), 500)}")
                continue
            if getattr(disk, "size", None) is None:
                disk.seek(0, io.SEEK_END)
                disk.size = disk.tell()
            return disk
        raise QcowError(f"its backing file could not be opened ({'; '.join(errors) or 'no name for it'}); it names "
                        f"{clip(self.backing, 200)!r}: unwritten clusters are its, so the image is not read without it; "
                        f"give a folder to look in as parents:DIR#IMAGE")

    # -- clusters ----------------------------------------------------------------------------------------------

    def _aligned(self, offset: int, what: str) -> None:
        """qcow2 places every table and stored cluster at a whole number of clusters, and QEMU refuses one that is not
        as corrupt. Read as it is, an L1 entry with one flipped bit gave a table's worth of the disk as zeros. Not
        checked in version 1, which does not ask it."""
        if self.version > 1 and offset % self.cluster:
            raise QcowReadError(f"{what} at byte {offset} of the image, not at a whole cluster: the image is damaged")

    def _l2(self, offset: int) -> tuple:
        table = self._tables.get(offset)
        if table is not None:
            self._tables.move_to_end(offset)
            neverread.again(self, ("table", offset))
            return table
        self._aligned(offset, "an L2 table")
        words = self.l2_entries * (2 if self.extended else 1)
        if offset + 8 * words > self.file_size:
            raise QcowReadError(f"an L2 table at {offset} runs past the image")
        with neverread.making(self, ("table", offset)):
            table = struct.unpack(f">{words}Q", self._read(offset, 8 * words))
        self._tables[offset] = table
        while len(self._tables) > TABLE_CACHE:
            self._tables.popitem(last=False)
        return table

    def entry(self, number: int) -> int:
        """Cluster `number`'s L2 entry (0 when its L2 table is not allocated)."""
        return self._words(number)[0]

    def _words(self, number: int) -> tuple[int, int]:
        """Cluster `number`'s L2 entry, and what an extended one says of its parts (else 0)."""
        i1, i2 = divmod(number, self.l2_entries)
        l2 = self.l1[i1] & L1_MASK if i1 < len(self.l1) else 0
        if not l2:
            return 0, 0
        table = self._l2(l2)
        return (table[2 * i2], table[2 * i2 + 1]) if self.extended else (table[i2], 0)

    def _parts(self, number: int, entry: int, bits: int, inside: int, n: int):
        """Extended L2 entries: (bytes, what) for `n` bytes of a cluster from `inside`, by its 32 parts, each with a
        bit that says it is stored in the cluster and one that says it reads as zeros; neither, and it is the backing
        file's. Parts of one kind that follow each other are given as one."""
        stored, zeros, offset = bits & 0xFFFFFFFF, bits >> 32, entry & L1_MASK
        if stored & zeros or (stored and not self._placed(entry)):       # as QEMU refuses them
            raise QcowReadError(f"cluster {number}'s entry contradicts itself: the image is damaged")
        size, end = self.cluster // 32, inside + n
        while inside < end:
            part = inside // size
            kind = (stored >> part & 1, zeros >> part & 1)
            last = part + 1
            while last * size < end and (stored >> last & 1, zeros >> last & 1) == kind:
                last += 1
            length = min(end, last * size) - inside
            yield length, offset + inside if kind[0] else "zero" if kind[1] or self.parent is None else "below"
            inside += length

    def _compressed(self, number: int, entry: int) -> bytes:
        data = self._clusters.get(number)
        if data is not None:
            self._clusters.move_to_end(number)
            neverread.again(self, number)
            return data
        if self.compression not in (0, 1):
            raise QcowReadError(f"compression type {self.compression}: not read (qcow2 has 0, deflate, and 1, zstd)")
        if self.version == 1:           # its compressed size in bytes above bit 63 - cluster_bits, then the offset
            bits = 63 - self.cluster_bits
            offset = entry & ((1 << bits) - 1)
            length = min((entry >> bits) & (self.cluster - 1), self.file_size - offset)
        else:
            bits = 62 - (self.cluster_bits - 8)
            offset = entry & ((1 << bits) - 1)
            sectors = ((entry >> bits) & ((1 << (self.cluster_bits - 8)) - 1)) + 1
            length = min(sectors * 512 - (offset & 511), self.file_size - offset)
        if length <= 0:
            raise QcowReadError(f"compressed cluster {number} lies past the image")
        with neverread.making(self, number):
            stored = self._read(offset, length)
        if self.compression == 1:          # one Zstandard frame, then padding to the sector
            from . import zstdframe

            try:
                data = zstdframe.decompress(stored, self.cluster)
            except zstdframe.ZstdUnavailable as exc:
                raise QcowReadError(f"compressed cluster {number}: {exc}") from None
            except ValueError as exc:
                raise QcowReadError(f"compressed cluster {number} does not decompress: {exc}") from None
        else:
            engine = zlib.decompressobj(-15)
            try:
                data = engine.decompress(stored, self.cluster)
            except zlib.error as exc:
                raise QcowReadError(f"compressed cluster {number} does not decompress: {exc}") from None
        if len(data) < self.cluster:
            raise QcowReadError(f"compressed cluster {number} gives {len(data)} bytes, not {self.cluster}")
        self._clusters[number] = data
        while len(self._clusters) > CLUSTER_CACHE:
            self._clusters.popitem(last=False)
        return data

    def runs(self, offset: int, length: int):
        """(virtual offset, length, what): an int (an image byte offset), "zero", "below" (the backing file), or
        ("compressed", cluster, entry, offset inside)."""
        end = min(offset + length, self.size)
        while offset < end:
            number, inside = divmod(offset, self.cluster)
            n = min(end - offset, self.cluster - inside)
            entry, bits = self._words(number)
            if entry & self.compressed_flag and self._apart:
                raise QcowReadError(f"cluster {number} is compressed, which one in a data file cannot be: the image is damaged")
            if entry & self.compressed_flag:
                yield offset, n, ("compressed", number, entry, inside)
            elif self.extended:
                if entry & L1_MASK:
                    self._aligned(entry & L1_MASK, f"cluster {number}")
                at = offset
                for length, what in self._parts(number, entry, bits, inside, n):
                    if isinstance(what, int):
                        self._check(number, what + length)
                    yield at, length, what
                    at += length
            elif entry & ZERO_FLAG and self.version == 3:
                yield offset, n, "zero"
            elif self._placed(entry):
                self._aligned(entry & L1_MASK, f"cluster {number}")
                at = (entry & L1_MASK) + inside
                self._check(number, at + n)
                yield offset, n, at
            else:
                yield offset, n, "below" if self.parent is not None else "zero"
            offset += n

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        pos = offset if whence == io.SEEK_SET else self.pos + offset if whence == io.SEEK_CUR else self.size + offset
        if pos < 0:
            raise OSError(errno.EINVAL, f"negative seek position {pos}")
        self.pos = pos
        return self.pos

    def readinto(self, buffer):
        want = min(len(buffer), max(0, self.size - self.pos))
        done = 0
        for voff, n, what in self.runs(self.pos, want):
            at = voff - self.pos
            if what == "zero":
                buffer[at:at + n] = bytes(n)
            elif what == "below":
                with self.lock:
                    self.parent.seek(voff)
                    data = self.parent.read(n)
                buffer[at:at + n] = data.ljust(n, b"\0")
            elif isinstance(what, tuple):
                _, number, entry, inside = what
                buffer[at:at + n] = self._compressed(number, entry)[inside:inside + n]
            elif self.crypto is not None:
                buffer[at:at + n] = self._decrypted(what, n)
            elif self.aes_key is not None:
                buffer[at:at + n] = self._aes_decrypted(what, n, voff)
            else:
                buffer[at:at + n] = self._read(what, n, self.data)
            done = at + n
        self.pos += done
        return done

    def data_ranges(self, offset: int, length: int) -> list[tuple[int, int]]:
        """What of [offset, offset + length) may hold data (sparse.data_ranges), from the L1 and L2 tables: stored and
        compressed clusters, and what the backing file holds where this image leaves a cluster to it. An unallocated
        cluster with no backing file, and a zero cluster (version 3), read as zeros. Asked a piece at a time, so the
        answer is bounded by the piece; tables that cannot be read give the whole piece (the read then says why)."""
        from .sparse import data_ranges, in_file, joined

        out: list[tuple[int, int]] = []
        try:
            for voff, n, what in self.runs(offset, length):
                if what == "below":
                    for run in data_ranges(self.parent, voff, n):
                        joined(out, *run)
                elif isinstance(what, int):
                    in_file(out, self.data, voff, n, what)    # stored as it is: what the image's file holds of it
                elif what != "zero":
                    joined(out, voff, n)
        except (QcowError, OSError, struct.error):
            return [(offset, length)]
        if offset + length > self.size:                 # past the disk's end: a read there comes up short, and says so
            joined(out, max(offset, self.size), offset + length - max(offset, self.size))
        return out

    def allocated_ranges(self) -> list[tuple[int, int]] | None:
        """The virtual ranges this image or its backing files hold data for (stored or compressed clusters; not
        zero clusters), from the L1 and L2 tables; None when a backing file cannot tell (a raw one)."""
        from .seeking import merge_ranges, parent_ranges

        per, own, below = self.l2_entries, [], []
        for i1, entry1 in enumerate(self.l1):
            l2 = entry1 & L1_MASK
            first = i1 * per
            if not l2:
                below.append((first * self.cluster, (first + per) * self.cluster))
                continue
            table = self._l2(l2)
            for i2, entry in enumerate(table[::2] if self.extended else table):
                start = (first + i2) * self.cluster
                if start >= self.size:
                    break
                if self.extended and not entry & self.compressed_flag:
                    at = start
                    for length, what in self._parts(first + i2, entry, table[2 * i2 + 1], 0, self.cluster):
                        if what != "zero":
                            (below if what == "below" else own).append((at, min(at + length, self.size)))
                        at += length
                    continue
                if entry & self.compressed_flag or (self._placed(entry) and not (entry & ZERO_FLAG and self.version == 3)):
                    own.append((start, min(start + self.cluster, self.size)))
                elif not (entry & ZERO_FLAG and self.version == 3):
                    below.append((start, min(start + self.cluster, self.size)))
        inherited = parent_ranges(self.parent, self.size)
        if inherited is None:
            return None
        # the parent's ranges count only where this image leaves clusters to it
        clipped = [(max(a, c), min(b, d)) for a, b in inherited for c, d in merge_ranges(below)
                   if max(a, c) < min(b, d)] if inherited else []
        return merge_ranges(own, clipped)

    def prefetch_ranges(self, ranges, progress=None) -> int:
        if not hasattr(self.data, "prefetch_ranges"):
            return 0
        own = [(what, n) for offset, length in ranges for _, n, what in self.runs(offset, length)
               if isinstance(what, int)]
        return self.data.prefetch_ranges(own, progress) if own else 0

    @property
    def stats(self):
        return getattr(self.fh, "stats", None)

    def describe(self) -> str:
        notes = [f"{self.cluster >> 10} KiB clusters" if self.cluster >= 1024 else f"{self.cluster}-byte clusters"]
        if self.crypto is not None:
            notes.append("LUKS-encrypted (aes-xts-plain64), unlocked with its password")
        if self.aes_key is not None:
            notes.append("encrypted with qcow's old AES (aes-128-cbc-plain64), read with the password given: the "
                         "format cannot check it, so a wrong one reads as noise")
        if self.snapshot is not None:
            notes.append(f"read as it was at its internal snapshot {clipped(self.snapshot.name)!r} "
                         f"(ID {clipped(self.snapshot.id)!r}), not its current state")
        elif self.snapshots:
            shown = ", ".join(repr(s.name[:60]) for s in self.snapshots[:8])
            notes.append(f"{len(self.snapshots)} internal snapshot(s) ({shown}{', ...' if len(self.snapshots) > 8 else ''}"
                         f"): the current state is read")
        if len(self.snapshots) < self.snapshots_said:
            notes.append(f"its header counts {self.snapshots_said} internal snapshots, of which "
                         f"{len(self.snapshots)} could be listed")
        if self._apart:
            notes.append(f"its data in the file {self.data_name[:200]!r}")
        if self.extended:
            notes.append(f"extended L2 entries ({self.cluster // 32}-byte subclusters)")
        if self.dirty:
            notes.append("marked dirty (not closed cleanly)")
        if self.compression:
            notes.append("zstd compression: its compressed clusters are Zstandard frames")
        if self.parent is not None:
            notes.append(f"backing file {self.backing[:200]!r}"
                         + (", read as raw: the image does not say its format, and it is no qcow, VHD, VHDX, VMDK or VDI"
                            if self.taken_as_raw else "")
                         + (f" ({self.parent.describe()})" if hasattr(self.parent, "describe") else ""))
        return (f"qcow{'2' if self.version > 1 else ''} version {self.version}, {self.size / 2**30:.2f} GiB; "
                + "; ".join(notes))

    def close(self):
        try:
            self.fh.close()
            if self.data is not self.fh:
                self.data.close()
            if getattr(self, "parent", None) is not None:      # (not set when the image was refused)
                self.parent.close()
        finally:
            super().close()
