"""LVM2 volume groups as Linux reads them: the metadata areas of the physical volumes, and every logical volume's
bytes through the device-mapper targets it is made of.

cdexp read LVM through ``dissect.volume.lvm`` until 2026-12-23. Compared with Linux 6.8 (tests/linuxvm/volumes.py) that
gave wrong bytes with no word for striped volumes, thin volumes with holes and classic snapshots, dropped the whole
group when one volume in it was a RAID, and took the first disk's metadata however old it was. This module follows
LVM's lib/format_text (labels, metadata areas, their checksums) and the kernel's drivers/md (dm-stripe, dm-raid1,
dm-raid, dm-snap-persistent, dm-thin-metadata, dm-cache-metadata, dm-writecache). The structures are named by those
files' own names. RAID goes through cdexp.mdraid, as dm-raid goes through md.

What cannot be read as Linux would read it raises LvmError with the reason; what the examiner should know of a volume
that is read is put into the list `open` returns beside the stream.
"""

from __future__ import annotations

import io
import re
import struct
import zlib
from bisect import bisect_right
from functools import cached_property, lru_cache
from types import SimpleNamespace
from typing import TYPE_CHECKING

from dissect.util.stream import AlignedStream, RangeStream

from . import seeking
from .mdraid import BROKEN, WholeReads, end_of, whole_read
from .unread import damage, hard, soft

if TYPE_CHECKING:
    from typing import BinaryIO

SECTOR = 512
MDA_MAGIC = b" LVM2 x[5A%r0N*>"
MDA_HEADER = 512
MAX_METADATA = 64 << 20         # a metadata area is 1 MiB unless someone asked for more; a disk has two copies at most
MAX_BYTE = 1 << 62
MAX_OPENS = 4096                # volumes opened for one volume: a forged group can name two in each, 24 deep
MAX_ALL_OPENS = 1 << 18         # and for all the volumes of a group
MAX_PARTS = 1 << 16             # segments opened for one volume: each volume named again brings all of its own
MAX_ALL_PARTS = 1 << 18
MAX_DEPTH = 24                  # a volume made of volumes: Linux goes 5 or 6 deep (thin on cache on RAID on integrity)


class LvmError(Exception):
    pass


class Invalid(LvmError):
    """A classic snapshot whose store Linux marked so."""


class LvmDamage(LvmError, OSError):
    """A read of a volume that cannot be answered. An OSError, as every failed read of a volume is: a file system's
    reader takes it for a damaged place, and what else the volume holds is still read."""


# ---------------------------------------------------------------- the metadata text

_TOKEN = re.compile(r'[\s,]+|#[^\n]*|(?P<string>"(?:[^"\\]|\\.)*")|(?P<number>-?\d+(?:\.\d+)?(?![\w.+-]))'
                    r'|(?P<name>[\w.+/-]+)|(?P<mark>[{}\[\]=])', re.S)


def parse_text(text: str) -> dict:
    """LVM's configuration text (libdm/libdm-config.c) as nested dicts, lists, strings and numbers."""
    root: dict = {}
    stack, name, at = [root], None, 0
    values: list | None = None          # an array being read
    wants = False                       # after "="
    while at < len(text) and text[at] != "\0":
        token = _TOKEN.match(text, at)
        if token is None:
            raise LvmError(f"the metadata text is damaged at byte {at}")
        at = token.end()
        kind = token.lastgroup
        if kind is None:
            continue
        word = token.group()
        if kind == "mark" and word == "{" and name is not None and not wants:
            child: dict = {}
            stack[-1][name] = child
            stack.append(child)
            if len(stack) > 8:
                raise LvmError("the metadata text is nested too deep")
            name = None
        elif kind == "mark" and word == "}" and name is None and len(stack) > 1:
            stack.pop()
        elif kind == "mark" and word == "=" and name is not None and not wants:
            wants = True
        elif kind == "mark" and word == "[" and wants and values is None:
            values = []
        elif kind == "mark" and word == "]" and values is not None:
            stack[-1][name] = values
            name, wants, values = None, False, None
        elif kind != "mark" and wants:
            value = re.sub(r"\\(.)", r"\1", word[1:-1], flags=re.S) if kind == "string" else \
                (float(word) if "." in word else int(word)) if kind == "number" else word
            if values is not None:
                values.append(value)
            else:
                stack[-1][name] = value
                name, wants = None, False
        elif kind != "mark" and name is None:
            name = word
        else:
            raise LvmError(f"the metadata text is damaged at byte {at}")
    if len(stack) != 1 or name is not None:
        raise LvmError("the metadata text ends in the middle")
    return root


def _crc(data: bytes) -> int:
    """LVM's calc_crc: CRC-32 with a start value of its own and no final inversion."""
    return zlib.crc32(data, 0xF597A6CF ^ 0xFFFFFFFF) ^ 0xFFFFFFFF


# ---------------------------------------------------------------- physical volumes

class Pv:
    """A physical volume: its label, id and metadata areas. Raises LvmError when there is no label. They are searched
    for through unread.soft: a damaged place says nothing of the others, and is kept."""

    def __init__(self, fh: BinaryIO, given: int = 1):
        self.fh, self.given = hard(fh), given
        self._seen = fh = soft(fh)
        head = _read_at(fh, 0, 4 * SECTOR)
        if len(head) < 4 * SECTOR and fh.lost:      # a damaged sector before the label's, or after it
            head = b"".join(_read_at(fh, n * SECTOR, SECTOR).ljust(SECTOR, b"\0") for n in range(4))
        labels = [] if len(head) < 4 * SECTOR else [
            n * SECTOR for n in range(4) if head[n * SECTOR:n * SECTOR + 8] == b"LABELONE"
            and head[n * SECTOR + 24:n * SECTOR + 32] == b"LVM2 001"]
        if not labels:
            raise LvmError("no LVM physical volume label")
        # label.c: a label names its own sector and has a checksum, or it is none for Linux
        right = [at for at in labels if struct.unpack_from("<QI", head, at + 8) == (
            at // SECTOR, _crc(head[at + 20:at + SECTOR]))]
        at = (right or labels)[0]
        self.doubt = None if right else ("its LVM label does not match its checksum or its place, so Linux sees no "
                                         "physical volume here: what is read by it may be wrong")
        body = at + struct.unpack_from("<I", head, at + 20)[0]
        raw = _read_at(fh, body, SECTOR)
        if len(raw) < 40:
            raise LvmError("the LVM physical volume label is cut short")
        self.id = raw[:32].decode("ascii", "replace")
        locations, place = [], 40       # disk_locn lists, each ended by zeros: data areas, then metadata areas
        for _ in range(2):
            found = []
            while place + 16 <= len(raw):
                offset, size = struct.unpack_from("<QQ", raw, place)
                place += 16
                if not offset:
                    break
                found.append((offset, size))
            locations.append(found)
        self.text, self.problems = None, []     # the group's metadata here, and why an area was not read
        self.group: dict | None = None
        self.ignored = False                    # one of its areas is marked so: others have the metadata
        self.split = False                      # two of its areas hold different metadata with the same number
        found = []
        texts: dict[tuple[int, int], str] = {}      # (length, checksum) of those read: a second copy is no news
        self._left = 2 * MAX_METADATA               # to be read of them
        for offset in dict.fromkeys(offset for offset, _ in locations[1]):
            try:
                have = len(texts)
                text = self._area(offset, texts)
                group = _group_of(text) if len(texts) > have else None
            except (LvmError, ValueError, struct.error, RecursionError) as exc:
                self.problems.append(str(exc))
                continue
            if group:
                found.append(group)
                if self.group is None or group["seqno"] > self.group["seqno"]:
                    self.text, self.group = text, group
        for group in found:
            if group["id"] != self.group["id"]:     # left of an earlier use; Linux goes by the number all the same
                self.problems.append(f"it holds another volume group, {group['name']}, at change {group['seqno']}, and "
                                     f"{self.group['name']} is at change {self.group['seqno']}: the higher number "
                                     "counts, as in Linux")
            elif group["seqno"] == self.group["seqno"] and group != self.group:
                self.split = True
        self.areas = len(locations[1])
        # the header's extension: its version, and flags (PV_EXT_USED)
        self.used = place + 8 <= len(raw) and struct.unpack_from("<I", raw, place)[0] > 0 and \
            bool(struct.unpack_from("<I", raw, place + 4)[0] & 1)

    @property
    def alone(self) -> str:
        """What to say of one that no group at hand names."""
        if self.problems:
            return f"a physical volume whose metadata cannot be read: {'; '.join(self.problems)}"
        if self.areas and not self.ignored and not self.used:
            return "a physical volume that belongs to no volume group"
        return ("a physical volume " + ("whose metadata area is marked as not in use" if self.ignored else
                "that is marked as in use and holds no metadata" if self.areas else "with no metadata of its own") +
                "; if its volume group is on other disks, open it with vg:DISK1+DISK2")

    def _area(self, offset: int, texts: dict[tuple[int, int], str]) -> str | None:
        """The text a metadata area points to, put into `texts`; None when it holds none or is marked as ignored (it is
        then old)."""
        head = _read_at(self._seen, offset, MDA_HEADER)
        if self._seen.missed(offset, MDA_HEADER):
            raise LvmError(f"a metadata area's header, at byte {offset} of the physical volume, could not be read")
        if len(head) < MDA_HEADER or head[4:20] != MDA_MAGIC or _crc(head[4:]) != struct.unpack_from("<I", head)[0]:
            raise LvmError("a metadata area's header is damaged")
        version, start, whole = struct.unpack_from("<IQQ", head, 20)
        if version != 1:
            raise LvmError(f"a metadata area's header is of version {version}, which Linux does not read")
        at, length, checksum, flags = struct.unpack_from("<QQII", head, 40)
        if not at or flags & 1:
            self.ignored |= bool(at)
            return None
        if start != offset or not MDA_HEADER <= at < whole or not 0 < length <= min(whole - MDA_HEADER, MAX_METADATA):
            raise LvmError("a metadata area points outside itself")
        self._left -= length
        if self._left < 0:
            raise LvmError(f"more than {MAX_METADATA >> 19} MiB of metadata texts")
        first = min(length, whole - at)
        data = _read_at(self._seen, offset + at, first)
        if first < length:                          # a circular buffer: the rest begins after the header
            data += _read_at(self._seen, offset + MDA_HEADER, length - first)
        if len(data) < length and self._seen.lost:
            raise LvmError("a metadata text could not be read whole")
        if _crc(data) != checksum:
            raise LvmError("a metadata text does not match its checksum")
        texts[length, checksum] = text = data.decode("utf-8", "surrogateescape")
        return text


def _group_of(text: str) -> dict:
    """The volume group section of a metadata text, checked for what is used of it."""
    found = [(name, section) for name, section in parse_text(text).items() if isinstance(section, dict)]
    if len(found) != 1:
        raise LvmError(f"the metadata names {len(found)} volume groups")
    name, group = found[0]
    if not isinstance(group.get("id"), str) or type(group.get("seqno")) is not int \
            or type(group.get("extent_size")) is not int or group["extent_size"] <= 0:
        raise LvmError("the metadata of the volume group is not complete")
    group["name"] = name
    for part in ("physical_volumes", "logical_volumes"):
        if not isinstance(group.setdefault(part, {}), dict):
            raise LvmError("the metadata of the volume group is not complete")
    return group


class Group:
    """One volume group: the newest metadata any of its physical volumes holds, and the physical volumes at hand."""

    def __init__(self, meta: dict, pvs: list[Pv]):
        self.meta, self.name, self.id = meta, meta["name"], meta["id"]
        self.extent = meta["extent_size"] * SECTOR
        self.pvs, self.said = {}, []
        for name, section in meta["physical_volumes"].items():
            if not isinstance(section, dict):
                continue
            wanted = str(section.get("id", "")).replace("-", "")
            here = [pv for pv in pvs if pv.id == wanted]
            if len(here) > 1:
                raise LvmError(f"two of the disks are the same physical volume {name} of {self.name}: name one")
            if here:
                self.pvs[name] = here[0]
        self.split: str | None = None               # why it is not known which metadata is meant
        self._doubts = {name: f"physical volume {name} says itself that it belongs to another volume group, "
                        f"{pv.group['name']}: what this one has there may have been overwritten since"
                        for name, pv in self.pvs.items() if pv.group is not None and pv.group["id"] != self.id}
        self.away = {name for name in self.pvs if any("MISSING" in _list(meta["physical_volumes"][name].get(key))
                                                      for key in ("flags", "status"))}
        self._doubts.update((name, f"physical volume {name} was away when the group was last changed, and the group's "
                             "metadata still has it as missing: what it holds may be old (Linux does not use it)")
                            for name in self.away)
        self._opens = self._all_opens = self._parts = self._all_parts = 0
        self._pools: dict[str, ThinPool | None] = {}
        self._used: set[str] = set()                # the physical volumes the volume being opened lies on
        self.lvs = {name: lv for name, lv in meta["logical_volumes"].items() if isinstance(lv, dict)}
        # what is said about a volume by other volumes' segments: a classic snapshot is a segment of a hidden one
        self.snapshots: dict[str, tuple[str, int]] = {}
        self.merging: dict[str, tuple[str, int]] = {}
        self.cached: dict[str, str] = {}
        for name in self.lvs:
            for segment in self.segments(name, quiet=True):
                kind = _kind(segment)
                if kind == "snapshot":
                    chunk, origin = segment.get("chunk_size"), segment.get("origin")
                    cow, merging = segment.get("cow_store"), segment.get("merging_store")
                    if not isinstance(origin, str) or not isinstance(merging if cow is None else cow, str):
                        self.said.append(f"{name}, which says what is a snapshot of what, is damaged: a volume that is "
                                         "one is shown as what its store holds")
                        continue
                    if isinstance(merging, str):
                        self.merging[origin] = (merging, chunk)
                    if isinstance(cow, str):
                        self.snapshots[cow] = (origin, chunk)
                elif kind in ("cache", "writecache") and isinstance(segment.get("origin"), str):
                    self.cached[segment["origin"]] = name

        if odd := self._odd():
            self.said.append(f"{odd}: Linux does not use such metadata")

    def _odd(self) -> str | None:
        """What LVM refuses the whole text for (_read_segments, check_pv_segments), if anything."""
        places: dict[str, list[tuple[int, int, str]]] = {}
        for name, lv in self.lvs.items():
            segments = self.segments(name, quiet=True)
            if lv.get("segment_count") != len(segments):
                return f"the metadata says that {name} has {lv.get('segment_count')} segments, and has {len(segments)}"
            for segment in segments:
                key = {"striped": "stripes", "linear": "stripes", "mirror": "mirrors"}.get(_kind(segment), "")
                areas = _list(segment.get(key))
                each = segment["extent_count"] // (1 if key == "mirrors" else max(1, len(areas) // 2))
                for where, extent in zip(areas[::2], areas[1::2], strict=False):
                    if isinstance(where, str) and type(extent) is int and where in self.meta["physical_volumes"]:
                        places.setdefault(where, []).append((extent, extent + each, name))
        for where, used in places.items():
            used.sort()
            for (_, end, one), (start, _, two) in zip(used, used[1:], strict=False):
                if start < end:
                    return f"{one} and {two} have the same extents of physical volume {where}"
        return None

    def segments(self, name: str, quiet: bool = False) -> list[dict]:
        found = [part for part in self.lvs[name].values() if isinstance(part, dict)]
        for segment in found:
            if any(type(segment.get(key)) is not int or segment[key] < 0 for key in ("start_extent", "extent_count")):
                if quiet:
                    return []
                raise LvmError(f"{name}: a segment without its place")
        return sorted(found, key=lambda part: part["start_extent"])

    def size(self, name: str) -> int:
        return sum(_extents(segment) for segment in self.segments(name)) * self.extent

    def visible(self, name: str) -> bool:
        return "VISIBLE" in _list(self.lvs[name].get("status"))

    def place(self, name: str) -> tuple[Pv, int] | None:
        """(physical volume, byte in it) where a volume lies in one piece, when what is there is what Linux reads."""
        if name in self.snapshots or name in self.merging:
            return None
        segments = self.segments(name)
        if len(segments) != 1 or _kind(segments[0]) not in ("striped", "linear"):
            return None
        areas = _pairs(segments[0].get("stripes"))
        if len(areas) != 1 or areas[0][0] not in self.pvs:
            return None
        return self.pvs[areas[0][0]], self._pv_byte(areas[0][0], areas[0][1])

    _MADE_OF = ("stripes", "mirrors", "raids", "raid0_lvs", "origin", "metadata", "data", "pool", "thin_pool", "cache_pool",
                "writecache", "external_origin")

    def _on_away(self, name: str) -> bool:
        """Whether a volume lies, in any part, on a physical volume that the metadata has as missing."""
        seen, left = set(), [name] if self.away else []
        while left:
            if (one := left.pop()) in seen or one not in self.lvs:
                continue
            seen.add(one)
            for segment in self.segments(one, quiet=True):
                for part in (part for key in self._MADE_OF for part in (_list(segment.get(key)) or [segment.get(key)])
                             if isinstance(part, str)):
                    if part in self.away:
                        return True
                    if part not in self.meta["physical_volumes"]:
                        left.append(part)
        return False

    def cut_short(self) -> str | None:
        """What is said when an image the volume opened last lies on ends before its physical volume's last extent."""
        for name, pv in self.pvs.items():
            if name not in self._used:
                continue
            count = self.meta["physical_volumes"][name].get("pe_count")
            missing = self._pv_byte(name, count) - end_of(pv.fh) if type(count) is int and count >= 0 else 0
            if missing > 0:
                return (f"the image of physical volume {name} is cut short, {missing} bytes are missing: a volume "
                        "that has data there cannot be read whole")
        return None

    def _pv_byte(self, name: str, extent: int) -> int:
        start = self.meta["physical_volumes"][name].get("pe_start")
        if type(start) is not int or start < 0:
            raise LvmError(f"physical volume {name} does not say where its extents begin")
        at = start * SECTOR + extent * self.extent
        if at > MAX_BYTE:
            raise LvmError(f"an extent far outside physical volume {name}")
        return at

    # -- opening

    def open(self, name: str) -> tuple[BinaryIO, list[str]]:
        """(the volume's bytes as Linux gives them, what there is to say about them)."""
        if self.split:
            raise LvmError(self.split)
        said: list[str] = []
        self._opens, self._parts, self._used = 0, 0, set()
        if name in self.cached:
            said.append(f"{self.cached[name]} is this volume with its cache: what was written last can be missing here")
        try:
            return self._open(name, 0, said), list(dict.fromkeys(said))
        except BROKEN as exc:               # forged or damaged metadata costs the volume it is about, not the others
            raise LvmError(f"its metadata is damaged ({exc or type(exc).__name__})") from exc
        except OSError as exc:              # its own metadata, a pool's or a cache's, is damaged or past the image's end
            if damage(exc) is None:
                raise                       # the source did not answer
            if isinstance(exc, LvmError):
                raise LvmError(str(exc)) from exc
            raise LvmError(f"what says where its data is could not be read: {exc}") from exc

    def _open(self, name: str, depth: int, said: list[str], raw: bool = False):
        """`raw`: the volume's own extents, not the snapshot it stores or what is being merged into it."""
        self._opens += 1
        self._all_opens += 1
        if depth > MAX_DEPTH or self._opens > MAX_OPENS or self._all_opens > MAX_ALL_OPENS:
            raise LvmError("the volumes are made of each other without end")
        if name not in self.lvs:
            raise LvmError(f"logical volume not found: {name}")
        if not raw and name in self.snapshots:
            origin, chunk = self.snapshots[name]
            if origin not in self.lvs:
                raise LvmError(f"the snapshot's origin {origin} is not in the group")
            return SnapshotStream(self._open(origin, depth + 1, said, raw=True),
                                  self._store(name, depth + 1, said), chunk)
        if not raw and name in self.merging:
            store, chunk = self.merging[name]
            base = self._open(name, depth + 1, said, raw=True)
            try:
                merged = SnapshotStream(base, self._store(store, depth + 1, said), chunk, merging=True)
            except Invalid:
                said.append(f"the snapshot {store} was being merged into it, and Linux has marked {store} as invalid "
                            "since: read without it, as Linux does")
                return base
            said.append(f"the snapshot {store} was being merged into it: read as Linux reads it, merged")
            return merged
        parts, end, extents = [], 0, 0
        segments = self.segments(name)
        self._parts += len(segments)
        self._all_parts += len(segments)
        if self._parts > MAX_PARTS or self._all_parts > MAX_ALL_PARTS:
            raise LvmError(f"more than {MAX_PARTS if self._parts > MAX_PARTS else MAX_ALL_PARTS} segments to open, for " +
                           ("it alone" if self._parts > MAX_PARTS else "the volumes of the group together"))
        for segment in segments:
            if segment["start_extent"] != extents:
                raise LvmError(f"{name}: its segments do not follow each other")
            extents += segment["extent_count"]
            size = _extents(segment) * self.extent
            if _kind(segment) == "error":
                said.append(f"{name}: {size} bytes from byte {end} on are said to be lost (an 'error' segment): Linux "
                            "gives errors there, and so does cdexp")
            if size:
                parts.append((end, self._segment(name, segment, size, depth + 1, said)))
            end += size
        if end > MAX_BYTE:
            raise LvmError(f"{name}: a size of {end} bytes")
        if not parts:
            raise LvmError(f"{name} has no extents")
        return JoinedStream(parts, end)

    def _part(self, name: str, start: int, size: int, depth: int, said: list[str]):
        """`size` bytes from byte `start` of a volume that another one is made of. Linux does not activate one that
        goes on past the end of what it lies on ("too small for target"); here what is there is read, and said."""
        opened = self._open(name, depth, said)
        if start + size > opened.size:
            said.append(f"{name}, which it is made of, ends {start + size - opened.size} bytes too early: what would lie "
                        "past its end is refused (Linux does not activate such a volume)")
        return RangeStream(WholeReads(opened, f"volume {name}"), start, size)

    def _store(self, name: str, depth: int, said: list[str]):
        """A volume with a table to be read whole (a cache's, a snapshot's). No larger than the disks: a forged segment
        list can make any size of nothing."""
        opened = self._open(name, depth, said, raw=True)
        if opened.size > sum(end_of(pv.fh) for pv in self.pvs.values()):
            raise LvmError(f"{name}, with {opened.size} bytes, is larger than the disks it lies on")
        return opened

    def _area(self, area: tuple[str, int], size: int, depth: int, said: list[str]):
        """`size` bytes from an extent of a physical or a logical volume. A name both have is the physical volume's
        (text_import_areas): LVM names those itself, pv0, pv1, and a logical volume can be called the same."""
        name, extent = area
        pv = self.meta["physical_volumes"].get(name)
        if not isinstance(pv, dict):
            if name not in self.lvs:
                raise LvmError(f"no physical volume {name} in the group")
            return self._part(name, extent * self.extent, size, depth + 1, said)
        if name not in self.pvs:
            raise LvmError(f"Physical volume not found: {name} (id={pv.get('id')}, device={pv.get('device')})")
        self._used.add(name)
        if name in self._doubts:
            said.append(self._doubts[name])
        whole = WholeReads(self.pvs[name].fh, f"the image of physical volume {name}")
        return RangeStream(whole, self._pv_byte(name, extent), size)

    def _segment(self, name: str, segment: dict, size: int, depth: int, said: list[str]):
        kind = _kind(segment)
        if kind in ("striped", "linear"):
            areas = _pairs(segment.get("stripes"))
            if not areas or size % len(areas):
                raise LvmError(f"{name}: a segment of {len(areas)} stripes")
            opened = [self._area(area, size // len(areas), depth, said) for area in areas]
            if len(opened) == 1:
                return opened[0]
            return StripeStream(opened, _positive(segment, "stripe_size") * SECTOR, size)
        if kind == "mirror":
            return self._mirror(name, segment, size, depth, said)
        if kind.startswith("raid"):
            return self._raid(name, kind, segment, size, depth, said)
        if kind == "thin":
            return self._thin_volume(name, segment, size, depth, said)
        if kind == "cache":
            return self._cache(segment, size, depth, said)
        if kind == "writecache":
            origin = self._open(_text(segment, "origin"), depth, said)
            stream = WriteCacheStream(origin, self._store(_text(segment, "writecache"), depth, said), size)
            cache = segment["writecache"]
            said.append(_UNUSED.format(cache) if stream.unused else
                        f"what its write cache {cache} holds is read from there")
            return stream
        if kind == "integrity":
            if "meta_dev" not in segment:
                raise LvmError("its integrity data lies among its own: this layout is not read")
            said.append("its integrity checksums are not checked: Linux gives an error where one does not match")
            if segment.get("mode") not in ("B", "D"):
                said.append("its integrity journal is not read: what was written last can be there alone")
            return self._open(_text(segment, "origin"), depth, said)
        if kind == "zero":
            return AlignedZeros(size)
        if kind == "error":
            return AlignedErrors(size)
        if kind == "thin-pool":
            raise LvmError("a thin pool holds its volumes' data and is no volume itself")
        if kind == "cache-pool":
            raise LvmError("a cache pool is no volume itself")
        if kind == "snapshot":
            raise LvmError(f"it only says that {segment.get('cow_store') or segment.get('merging_store')} is a snapshot "
                           f"of {segment.get('origin')}, and is no volume itself")
        raise LvmError(f"segments of type {kind!r} are not read")

    def _mirror(self, name: str, segment: dict, size: int, depth: int, said: list[str]):
        """dm-raid1. A region not in step yet is read from, and written to, the first copy only (so while pvmove
        moves a segment, its old place stays whole until the end). A segment that pvmove has finished is used in its
        new place alone (_mirrored_add_target_line), while others are still to be moved."""
        areas = _pairs(segment.get("mirrors"))
        moving = "extents_moved" in segment or name.startswith("pvmove")
        moved = _number(segment, "extents_moved", 0)
        if moved > segment["extent_count"] or moved and len(areas) != 2:
            raise LvmError(f"{name}: {moved} of {segment['extent_count']} extents moved between {len(areas)} places")
        if moved and moved == segment["extent_count"]:
            said.append("it was being moved to another disk (pvmove): a part already moved is read from its new place, "
                        "as Linux does")
            return self._area(areas[1], size, depth, said)
        problems = []
        order = list(enumerate(areas))
        if not moving:                  # a copy that was away is older than the others
            order.sort(key=lambda one: one[1][0] in self.away if one[1][0] in self.meta["physical_volumes"] else
                       self._on_away(one[1][0]))
        for n, area in order:
            try:
                opened = self._area(area, size, depth, said)
            except LvmError as exc:
                problems.append(str(exc))
                if moving:
                    break               # the new place holds whatever was there before, until the move has ended
                continue
            if n:
                said.append(f"mirror {name}: read from copy {n + 1}, as the first is not here or was away; parts "
                            "of it may be older, if the mirror was not in step")
            elif moving:
                said.append("it was being moved to another disk (pvmove): read from its old place, as Linux does")
            return opened
        raise LvmError(problems[0] if problems else f"mirror {name} has no copies")

    # -- RAID

    _RAID = {"raid0": (0, 0), "raid0_meta": (0, 0), "raid1": (1, 0), "raid4": (5, 4), "raid5": (5, 2),
             "raid5_ls": (5, 2), "raid5_la": (5, 0), "raid5_rs": (5, 3), "raid5_ra": (5, 1), "raid5_n": (5, 5),
             "raid6": (6, 8), "raid6_zr": (6, 8), "raid6_nr": (6, 9), "raid6_nc": (6, 10), "raid6_ls_6": (6, 18),
             "raid6_rs_6": (6, 19), "raid6_la_6": (6, 16), "raid6_ra_6": (6, 17), "raid6_n_6": (6, 5),
             "raid10": (10, 0x102), "raid10_near": (10, 0x102)}     # dm-raid.c's raid_types

    def _raid(self, name: str, kind: str, segment: dict, size: int, depth: int, said: list[str]):
        """dm-raid: the kernel's md over the volumes NAME_rimage_N, each with a superblock on NAME_rmeta_N."""
        from dissect.volume.raid.raid import VirtualDisk

        from . import mdraid, needs

        needs.check("dissect.volume", LvmError)
        if kind not in self._RAID:
            raise LvmError(f"segments of type {kind!r} are not read")
        level, layout = self._RAID[kind]
        images = segment.get("raid0_lvs") or segment.get("raids")
        images = [part for part in _list(images) if isinstance(part, str)]
        if "raid0_lvs" in segment:
            pairs = [(None, image) for image in images]
        else:
            pairs = list(zip(images[::2], images[1::2], strict=False))
        count = len(pairs)
        if count < 1 or count != segment.get("device_count", segment.get("stripe_count", count)):
            raise LvmError(f"RAID {name} does not name its {segment.get('device_count')} images")
        chunk = 0 if level == 1 else _positive(segment, "stripe_size") * SECTOR
        members, supers, problems = {}, {}, []
        for n, (meta, _) in enumerate(pairs):
            try:
                supers[n] = _dm_raid_super(self._open(meta, depth, said)) if meta is not None else None
            except LvmError as exc:
                problems.append(str(exc))
            except OSError as exc:          # whether it is current is not known then
                if damage(exc) is None:
                    raise
                said.append(f"RAID {name}: the superblock of image {n} could not be read ({exc}): not read")
        copies = segment.get("data_copies", 2)
        if level == 10:
            if copies == 1:     # what LVM writes after a reshape: the RAID itself still has its copies
                copies = max((sb.layout & 0xFF for sb in supers.values() if sb and sb.level == 10), default=0)
                if not copies:
                    raise LvmError(problems[0] if problems else f"RAID {name}: its superblocks, which say how many "
                                   "copies it has, are lost")
            if type(copies) is not int or not 1 <= copies <= count:
                raise LvmError(f"RAID {name}: {copies} copies over {count} images")
            layout = 0x100 | copies
        data = {0: count, 1: 1, 5: count - 1, 6: count - 2}.get(level, 0)
        each = size * copies // count if level == 10 else size // data if data > 0 else 0
        for n, (_, image) in enumerate(pairs):
            if n not in supers:
                continue
            if level and self._on_away(image):
                del supers[n]
                said.append(f"RAID {name}: image {n} is on a physical volume that the group's metadata has as missing: "
                            "not read")
                continue
            try:                # the superblock says where its image's data begins: a reshape moves it
                start = supers[n].data_offset * SECTOR if supers[n] else 0
                members[n] = SimpleNamespace(fh=self._part(image, start, each, depth, said), offset=0, size=each)
            except LvmError as exc:
                problems.append(str(exc))
        if level:
            self._in_step(name, members, supers, level, said)
            self._shape(name, segment, supers, (level, layout, chunk, count))
        if not members:
            raise LvmError(problems[0] if problems else f"RAID {name} has no image to read from")
        if level in (4, 5, 6) and len(members) < count and any(sb and sb.resync != 0xFFFFFFFFFFFFFFFF
                                                               for sb in supers.values()):
            said.append(f"RAID {name} was not in step when it was last used (no clean end, or a first synchronizing not "
                        "finished), and an image is missing: what is rebuilt from its parity can be wrong (Linux does "
                        "not start it)")
        disk = VirtualDisk(name, name, size, level, 2 if level == 0 else layout, chunk, count,
                           {n: (0, member) for n, member in members.items()})
        try:
            stream = mdraid.open_stream(disk)
            if level == 10:
                for chunk in range(count):          # a member missing with its copy: found out now, not while reading
                    if not any(n in members for n, _ in mdraid._raid10_copies(stream, chunk)):
                        raise LvmError("too many of its images are missing")
        except Exception as exc:
            raise LvmError("; ".join([f"RAID {name}: {exc}", *problems])) from exc
        if problems:
            said.append(f"RAID {name}: {len(problems)} of its {count} images are not here: read from the others, "
                        "which may be older if the RAID went on without them")
        return stream

    @staticmethod
    def _in_step(name: str, members: dict, supers: dict, level: int, said: list[str]) -> None:
        """Takes out the images that are not current: dm-raid.c's analyse_superblocks and super_validate."""
        known = {n: sb for n, sb in supers.items() if n in members and sb is not None}
        if not known:
            said.append(f"RAID {name}: none of its images has a superblock, so nothing says which of them are current: "
                        "read as Linux reads it, which starts such a RAID anew, "
                        + ("from its first image" if level == 1 else "all of them taken for current"))
            return
        newest = max(known.values(), key=lambda sb: sb.events)
        if newest.flags & 1:
            raise LvmError(f"RAID {name} was stopped while being reshaped: this is not read")
        for n in list(members):
            sb = known.get(n)
            why = None
            if sb is None:
                why = "has no superblock (it was not part of the RAID yet, or that is lost)"
            elif sb.events + 1 < newest.events:
                why = f"is stale, {newest.events - sb.events} events behind"
            elif newest.failed >> n & 1:
                why = "failed"
            elif sb.recovered != 0xFFFFFFFFFFFFFFFF:
                why = "was still being rebuilt"
            elif sb.position != n:
                why = f"says it is image {sb.position}"
            if why:
                del members[n]
                said.append(f"RAID {name}: image {n} {why}: not read")

    @staticmethod
    def _shape(name: str, segment: dict, supers: dict, shape: tuple[int, int, int, int]) -> None:
        """Raises LvmError when the superblocks do not have the RAID the text has: (level, layout, chunk, images).
        LVM writes its text first and the RAID is reshaped after, so between the two the data still lies as before."""
        known = [sb for sb in supers.values() if sb]
        if not known:
            if segment.get("reshape_count"):
                raise LvmError(f"RAID {name} was reshaped, and its superblocks, which say where its data begins, are "
                               "lost")
            return
        newest = max(known, key=lambda sb: sb.events)
        if "data_offset" in segment:        # what the RAID is asked for before a reshape: a sector, 1 for the first
            asked = _number(segment, "data_offset")
            if (0 if asked == 1 else asked) != newest.data_offset:
                raise LvmError(f"RAID {name} was about to be reshaped: this is not read")
        has = (newest.level, newest.layout, newest.chunk, newest.count)
        which = {1: slice(0, 1), 0: slice(0, 3, 2)}.get(shape[0], slice(0, 4))
        if has[which] != shape[which]:
            raise LvmError("RAID {}: its superblocks have RAID{} layout {} in chunks of {} bytes over {} images, and the "
                           "group's metadata RAID{} layout {} in chunks of {} bytes over {}: it was being changed from "
                           "one to the other, or one of them is older; this is not read".format(name, *has, *shape))

    # -- thin

    def _thin(self, pool: str, depth: int) -> ThinPool:
        """The pool, opened once for all its volumes."""
        if pool not in self._pools:
            said: list[str] = []
            segment = next((segment for segment in self.segments(pool) if _kind(segment) == "thin-pool"), None)
            if segment is None:
                raise LvmError(f"{pool} is no thin pool")
            before, self._used = self._used, set()
            self._pools[pool] = None        # being opened: it may not lie on a volume of its own
            try:
                found = ThinPool(self._store(_text(segment, "metadata"), depth, said),
                                 self._open(_text(segment, "pool"), depth, said), said)
                found.used = self._used
                number = _number(segment, "transaction_id", 0)
                if number not in (0, found.transaction, found.transaction + 1):    # one ahead: about to be told to it
                    said.append(f"the thin pool {pool} is at transaction {found.transaction}, and the group's metadata "
                                f"has it at {number}: one of the two is older, and Linux does not start it")
                self._pools[pool] = found
            finally:
                self._used = before
                if self._pools[pool] is None:
                    del self._pools[pool]
        if self._pools[pool] is None:
            raise LvmError(f"the thin pool {pool} lies on a volume of its own")
        self._used |= self._pools[pool].used
        return self._pools[pool]

    def _thin_volume(self, name: str, segment: dict, size: int, depth: int, said: list[str]):
        pool_name = _text(segment, "thin_pool")
        if pool_name not in self.lvs:
            raise LvmError(f"its thin pool {pool_name} is not in the group")
        pool = self._thin(pool_name, depth)
        said += [what for what in pool.said if what not in said]
        origin = segment.get("external_origin")
        behind = None
        if origin is not None:          # a read-only volume outside the pool shows through where nothing was written
            behind = self._open(_text(segment, "external_origin"), depth, said)
        if "merge" in segment:
            said.append(f"the thin snapshot {segment['merge']} takes its place the next time it is activated: this is "
                        "the volume before that")
        return ThinStream(pool, _number(segment, "device_id"), size, behind)

    # -- cache

    def _cache(self, segment: dict, size: int, depth: int, said: list[str]):
        pool = _text(segment, "cache_pool")
        if pool not in self.lvs:
            raise LvmError(f"its cache {pool} is not in the group")
        origin = self._open(_text(segment, "origin"), depth, said)
        if "metadata_start" in segment:             # --cachevol: both parts in one volume
            whole = self._store(pool, depth, said)
            meta, data = (RangeStream(WholeReads(whole, f"volume {pool}"), _number(segment, f"{part}_start") * SECTOR,
                                      _number(segment, f"{part}_len") * SECTOR) for part in ("metadata", "data"))
        else:
            inner = next((s for s in self.segments(pool) if _kind(s) == "cache-pool"), None)
            if inner is None:
                raise LvmError(f"{pool} is no cache pool")
            meta = self._store(_text(inner, "metadata"), depth, said)
            data = self._open(_text(inner, "data"), depth, said)
        stream = CacheStream(origin, meta, data, size, said)
        said.append(_UNUSED.format(pool) if stream.unused else f"what its cache {pool} holds is read from there")
        return stream


_UNUSED = ("its cache {} has only zeros where its superblock belongs: it was never used, and is read as empty, as Linux "
           "does (were it erased, what was written last would be missing)")


def _kind(segment: dict) -> str:
    return str(segment.get("type", "")).split("+", 1)[0]


def _extents(segment: dict) -> int:
    """How many extents of the volume a segment is: a RAID that was reshaped keeps room for the next time in each image
    (reshape_count), and extent_count has it once for each image with data."""
    count, room = segment["extent_count"], segment.get("reshape_count", 0)
    if not room or not _kind(segment).startswith("raid"):       # an image's own segments have the word too
        return count
    level, _ = Group._RAID.get(_kind(segment), (0, 0))
    count -= _number(segment, "reshape_count") * (_number(segment, "device_count") - {5: 1, 6: 2}.get(level, 0))
    if not 0 < count <= segment["extent_count"]:
        raise LvmError(f"a RAID of {segment['extent_count']} extents, {room} in each image kept for a reshape")
    return count


def _list(value) -> list:
    return value if isinstance(value, list) else []


def _pairs(value) -> list[tuple[str, int]]:
    """An area list, ["pv0", 0, "pv1", 12], as pairs."""
    value = _list(value)
    pairs = list(zip(value[::2], value[1::2], strict=False))
    if len(value) % 2 or any(not isinstance(name, str) or type(extent) is not int or extent < 0
                             for name, extent in pairs):
        raise LvmError("a segment's list of places is damaged")
    return pairs


def _text(segment: dict, key: str) -> str:
    if not isinstance(segment.get(key), str):
        raise LvmError(f"a {_kind(segment)} segment without its {key}")
    return segment[key]


def _number(segment: dict, key: str, default: int | None = None) -> int:
    value = segment.get(key, default)
    if type(value) is not int or value < 0:
        raise LvmError(f"a {_kind(segment)} segment without its {key}")
    return value


def _positive(segment: dict, key: str) -> int:
    if not (value := _number(segment, key)):
        raise LvmError(f"a {_kind(segment)} segment with a {key} of 0")
    return value


def groups_of(pvs: list[Pv]) -> tuple[list[Group], list[Pv]]:
    """(the volume groups, the physical volumes that belong to none). Each group has the metadata with the highest
    sequence number on any of its physical volumes: one that was away while the group changed holds an old copy, which
    LVM does not use either. A physical volume with no metadata of its own is found by its id."""
    newest: dict[str, Pv] = {}
    for pv in pvs:
        if pv.group is not None:
            have = newest.get(pv.group["id"])
            if have is None or pv.group["seqno"] > have.group["seqno"]:
                newest[pv.group["id"]] = pv
    groups, used = [], set()
    for best in newest.values():
        try:
            group = Group(best.group, pvs)
        except BROKEN as exc:
            best.problems.append(f"the volume group {best.group['name']} is damaged ({exc})")
            continue
        for pv in pvs:
            if pv in group.pvs.values() or pv is best:
                group.said += [f"disk {pv.given}: {why}" for why in ([pv.doubt] if pv.doubt else [])]
                group.said += [f"disk {pv.given}: one of its metadata areas is not read: {why}" for why in pv.problems]
            behind = pv.group is not None and pv.group["id"] == group.id and best.group["seqno"] - pv.group["seqno"]
            if behind:
                group.said.append(f"disk {pv.given} holds metadata {behind} changes older than disk {best.given}'s: "
                                  "the newer one is used")
        disks = {pv.given: pv for pv in pvs if pv.group is not None and pv.group["id"] == group.id
                 and pv.group["seqno"] == best.group["seqno"] and (pv.split or pv.group != best.group)}
        if disks:
            group.split = (f"two different metadata of volume group {group.name} have the same number, "
                           f"{best.group['seqno']}" + (f" (disk {best.given}'s and disk {min(disks)}'s): each was changed "
                           "without the other, so name only disks that agree" if best not in disks.values() else
                           f", on disk {best.given}") + "; which of them is meant is not known (Linux takes the one it "
                           "sees first)")
        groups.append(group)
        used.update(id(pv) for pv in group.pvs.values())
        used.update(id(pv) for pv in pvs if pv.group is not None and pv.group["id"] == group.id)
    return groups, [pv for pv in pvs if id(pv) not in used]


# ---------------------------------------------------------------- the targets

class AlignedZeros(AlignedStream):
    def _read(self, offset: int, length: int) -> bytes:
        return bytes(length)


class AlignedErrors(AlignedStream):
    def _read(self, offset: int, length: int) -> bytes:
        raise LvmDamage("this part of the volume is lost: it is an 'error' segment")


def _read_at(fh, offset: int, length: int) -> bytes:
    if offset > MAX_BYTE:
        raise LvmError("a place far outside any disk")
    fh.seek(offset)
    return fh.read(length)


def _lose(lost: list[str], exc: Exception) -> None:
    """Keeps why a part of a table is not known (the first reasons are enough); raises a source's failure to answer."""
    if isinstance(exc, OSError) and damage(exc) is None:
        raise exc
    if len(lost) < 4:
        lost.append(str(exc))


class JoinedStream(AlignedStream):
    """A volume's segments, one after another. dissect's MappingStream sorts them again for each one added and looks for
    each read's from the first on: a volume of 16,000 segments took 11 s to open."""

    def __init__(self, parts: list, size: int):
        self.starts, self.parts = [start for start, _ in parts], [part for _, part in parts]
        super().__init__(size)

    @whole_read(LvmDamage, LvmError)
    def _read(self, offset: int, length: int) -> bytes:
        out, n = [], bisect_right(self.starts, offset) - 1
        while length > 0:
            end = self.starts[n + 1] if n + 1 < len(self.starts) else self.size
            wanted = min(length, end - offset)
            piece = _read_at(self.parts[n], offset - self.starts[n], wanted)
            if len(piece) < wanted:
                raise LvmDamage(f"segment {n + 1} of the volume ends {wanted - len(piece)} bytes too early")
            out.append(piece)
            offset, length, n = offset + wanted, length - wanted, n + 1
        return b"".join(out)


class _BlockStream(AlignedStream):
    """A stream whose blocks each come from one place: `_from` gives (stream, byte) for a block, None for zeros."""

    block = SECTOR

    def _from(self, number: int):
        raise NotImplementedError

    @whole_read(LvmDamage, LvmError)
    def _read(self, offset: int, length: int) -> bytes:
        out = []
        while length > 0:
            number, within = divmod(offset, self.block)
            wanted = min(length, self.block - within)
            source = self._from(number)
            piece = bytes(wanted) if source is None else _read_at(source[0], source[1] + within, wanted)
            if len(piece) < wanted:     # later data would move up into the gap
                raise LvmDamage(f"byte {offset} of the volume lies past the end of what it is made of")
            out.append(piece)
            offset += wanted
            length -= wanted
        return b"".join(out)


class StripeStream(_BlockStream):
    """dm-stripe: chunks from each area in turn."""

    def __init__(self, areas: list, chunk: int, size: int):
        self.areas, self.block = areas, chunk
        super().__init__(size)

    def _from(self, number: int):
        row, area = divmod(number, len(self.areas))
        return self.areas[area], row * self.block


class SnapshotStream(_BlockStream):
    """dm-snapshot with the persistent store (dm-snap-persistent.c): the origin, except for the chunks the store holds.
    The store: a header chunk, then areas of one chunk of (old chunk, new chunk) pairs and the chunks they name; the
    list ends at the first pair whose new chunk is 0."""

    MAGIC = 0x70416E53                  # "SnAp"

    def __init__(self, origin, store, chunk_sectors, merging: bool = False):
        self.origin, self.store = origin, store
        head = _read_at(store, 0, 16)
        magic, valid, version, chunk = struct.unpack("<4I", head) if len(head) == 16 else (0, 0, 0, 0)
        if magic == 0 and valid == 0:   # never activated: nothing was written to it
            chunk, self._map = chunk_sectors, {}
        elif magic != self.MAGIC or version != 1:
            raise LvmError("the snapshot's store has no header")
        elif not valid:
            raise Invalid("Linux marked the snapshot as invalid: its store ran out of space or failed, so it is no "
                          "copy of the volume any more")
        else:
            self._map = None
        if type(chunk) is not int or not 8 <= chunk <= 1 << 20 or chunk & (chunk - 1):
            raise LvmError(f"the snapshot's store has chunks of {chunk} sectors")
        self.block, self.merging = chunk * SECTOR, merging
        self.lost: list[str] = []       # why the store's list is not known to its end
        super().__init__(origin.size)

    @property
    def where(self) -> dict[int, int]:
        """{chunk of the volume: chunk of the store}, read when first needed."""
        if self._map is None:
            found = {}
            try:
                most = -(-self.origin.size // self.block)       # each chunk of the origin is stored once
                for count, (old, new) in enumerate(self._pairs()):
                    if not new:
                        break
                    if count >= most:
                        raise LvmError(f"the snapshot's store lists more than the {most} blocks the volume has")
                    found[old] = new
            except (LvmError, OSError) as exc:
                _lose(self.lost, exc)
            self._map = found
        return self._map

    PIECE = 1 << 16                     # of an area, read at once: a chunk can be 512 MiB, and the list one pair

    def _pairs(self):
        each, start, end = self.block // 16, self.block, self.store.seek(0, io.SEEK_END)
        while start + self.block <= end:        # past it the store is full
            for at in range(start, start + self.block, self.PIECE):
                wanted = min(self.PIECE, self.block)
                table = _read_at(self.store, at, wanted)
                if len(table) < wanted:
                    raise LvmError("the snapshot's store ends early")
                yield from struct.iter_unpack("<QQ", table)
            start += (each + 1) * self.block

    def _from(self, number: int):
        new = self.where.get(number)
        if new is None and self.lost:
            raise LvmError(f"whether block {number} was changed since the snapshot is not known: {self.lost[0]}")
        return (self.origin, number * self.block) if new is None else (self.store, new * self.block)


# -- persistent-data (drivers/md/persistent-data): B-trees and arrays in 4 KiB metadata blocks

class _Blocks:
    """The metadata device of a thin pool or a cache: its blocks, checked, and lookups in its trees."""

    SIZE = 4096
    NODE, ARRAY, THIN, CACHE = 121107, 595846735, 160774, 9031977      # what each kind's checksum is XORed with
    DEEPEST = 16                        # levels of a tree; Linux's have at most 7 for all numbers of 64 bits

    def __init__(self, fh):
        self.fh = fh
        self.block = lru_cache(4096)(self._block)
        self.node = lru_cache(4096)(self._node)

    def _block(self, number: int, kind: int) -> bytes:
        data = self._raw(number)
        if not self._right(data, kind):
            raise LvmError(f"metadata block {number} does not match its checksum")
        return data

    def _raw(self, number: int) -> bytes:
        data = _read_at(self.fh, number * self.SIZE, self.SIZE)
        if len(data) < self.SIZE:
            raise LvmError(f"metadata block {number} lies outside the metadata")
        return data

    @staticmethod
    def _right(data: bytes, kind: int) -> bool:
        """dm_bm_checksum: CRC-32C of all but the first 4 bytes, not inverted at the end."""
        from dissect.util.hash import crc32c

        return struct.unpack_from("<I", data)[0] == crc32c.crc32c(data[4:]) ^ 0xFFFFFFFF ^ kind

    def superblock(self, kind: int, magic: int, what: str, said: list[str]) -> bytes:
        """Block 0. There is no copy of it, and what it leads to has checksums of its own: one that does not match its
        checksum is used, and said to."""
        head = self._raw(0)
        if struct.unpack_from("<Q", head, 32)[0] != magic:
            raise LvmError(f"{what}'s metadata has no superblock")
        if not self._right(head, kind):
            said.append(f"the superblock of {what}'s metadata does not match its checksum: Linux does not use it; what "
                        "is read by it here may be wrong")
        return head

    def _node(self, number: int) -> tuple[bool, tuple, bytes, int]:
        """(leaf, keys, the values' bytes, size of one) of a B-tree node (btree_node, dm-btree-internal.h)."""
        data = self.block(number, self.NODE)
        _, flags, own, entries, most, size, _ = struct.unpack_from("<IIQIIII", data)
        if own != number or flags not in (1, 2) or entries > most or 32 + most * (8 + size) > self.SIZE \
                or flags == 1 and size != 8:
            raise LvmError(f"metadata block {number} is no tree node")
        keys = struct.unpack_from(f"<{entries}Q", data, 32)
        return flags == 2, keys, data[32 + most * 8:32 + most * 8 + entries * size], size

    def lookup(self, root: int, key: int) -> bytes | None:
        for _ in range(self.DEEPEST):
            leaf, keys, values, size = self.node(root)
            n = bisect_right(keys, key) - 1
            if n < 0:
                return None
            value = values[n * size:(n + 1) * size]
            if leaf:
                return value if keys[n] == key else None
            root = int.from_bytes(value, "little")
        raise LvmError("a metadata tree is too deep")

    def items(self, root: int, lost: list[str]):
        """Every (key, value) of a tree. What cannot be read of it is put into `lost`."""
        seen, left = set(), [(root, 1)]
        while left:
            number, level = left.pop()
            try:
                if number in seen:
                    raise LvmError("a metadata tree goes in circles")
                if level > self.DEEPEST:
                    raise LvmError("a metadata tree is too deep")
                seen.add(number)
                leaf, keys, values, size = self.node(number)
            except (LvmError, OSError) as exc:
                _lose(lost, exc)
                continue
            each = [values[n * size:(n + 1) * size] for n in range(len(keys))]
            if leaf:
                yield from zip(keys, each, strict=True)
            else:
                left += [(int.from_bytes(value, "little"), level + 1) for value in reversed(each)]


class ThinPool:
    """A thin pool's metadata (thin_disk_superblock, dm-thin-metadata.c) and data."""

    MAGIC = 27022010

    def __init__(self, meta, data, said: list[str]):
        self.data, self.said, self.blocks = data, said, _Blocks(meta)
        head = self.blocks.superblock(_Blocks.THIN, self.MAGIC, "the thin pool", said)
        flags = struct.unpack_from("<I", head, 4)[0]
        self.transaction = struct.unpack_from("<Q", head, 48)[0]
        self.mapping, self.devices, sectors, meta_sectors = struct.unpack_from("<QQII", head, 320)
        if not 128 <= sectors <= 1 << 21 or sectors % 128 or meta_sectors != 8:
            raise LvmError(f"the thin pool has blocks of {sectors} sectors")
        self.block = sectors * SECTOR
        if flags & 1:
            said.append("the thin pool's metadata is marked as needing a check: Linux gives it read-only")

    def tree(self, device: int) -> int:
        """The root of a device's mappings."""
        if self.blocks.lookup(self.devices, device) is None:
            raise LvmError(f"thin device {device} is not in the pool")
        root = self.blocks.lookup(self.mapping, device)
        if root is None:
            raise LvmError(f"thin device {device} has no mappings in the pool")
        return int.from_bytes(root[:8], "little")


class ThinStream(_BlockStream):
    """A thin volume: each block from the pool, or, where nothing was written, zeros or its external origin."""

    def __init__(self, pool: ThinPool, device: int, size: int, behind=None):
        self.pool, self.behind, self.block = pool, behind, pool.block
        self.root = pool.tree(device)
        super().__init__(size)

    def _from(self, number: int):
        value = self.pool.blocks.lookup(self.root, number)
        if value is not None:           # a block number and, in the low 24 bits, a time
            return self.pool.data, (int.from_bytes(value[:8], "little") >> 24) * self.block
        if self.behind is not None and number * self.block < self.behind.size:
            return _Padded(self.behind), number * self.block
        return None


class _Padded:
    """A stream with zeros after its end (an external origin smaller than the volume over it)."""

    def __init__(self, fh):
        self.fh, self.at = fh, 0

    def seek(self, at: int) -> None:
        self.at = seeking.position(self.at, None, at)

    def read(self, length: int) -> bytes:
        inside = max(0, min(length, self.fh.size - self.at))
        data = _read_at(self.fh, self.at, inside) if inside else b""
        return data + bytes(length - inside) if len(data) == inside else data


class CacheStream(_BlockStream):
    """dm-cache: every block the metadata maps is read from the cache, which holds it as new as the origin or newer
    (cache_disk_superblock and unpack_value, dm-cache-metadata.c)."""

    MAGIC = 0o6142003                   # written as an octal number in dm-cache-metadata.c

    def __init__(self, origin, meta, data, size: int, said: list[str]):
        self.blocks, self.origin, self.data = _Blocks(meta), origin, data
        self.lost: list[str] = []       # why some of the mappings are not known
        self.unused = not any(self.blocks._raw(0))      # attached and never started: the kernel makes one then
        if self.unused:
            self.where = {}
            super().__init__(size)
            return
        head = self.blocks.superblock(_Blocks.CACHE, self.MAGIC, "the cache", said)
        self.root = struct.unpack_from("<Q", head, 192)[0]
        sectors, meta_sectors, self.count = struct.unpack_from("<III", head, 232)
        if not 64 <= sectors <= 1 << 21 or sectors % 64 or meta_sectors != 8:
            raise LvmError(f"the cache has blocks of {sectors} sectors")
        self.block = sectors * SECTOR
        super().__init__(size)

    @cached_property
    def where(self) -> dict[int, int | None]:
        """{block of the volume: block of the cache, None for one mapped twice}, read when first needed."""
        found: dict[int, int | None] = {}
        most_here, seen = (self.blocks.SIZE - 24) // 8, set()
        for index, place in self.blocks.items(self.root, self.lost):    # an array (dm-array.c): a tree of blocks of values
            number = int.from_bytes(place, "little")
            try:
                if number in seen:
                    raise LvmError(f"metadata block {number} is in the cache's list of blocks twice")
                seen.add(number)
                array = self.blocks.block(number, _Blocks.ARRAY)
                _, most, entries, each, own = struct.unpack_from("<IIIIQ", array)
                if own != number or each != 8 or not entries <= most <= most_here:
                    raise LvmError(f"metadata block {number} is no array block")
            except (LvmError, OSError) as exc:
                _lose(self.lost, exc)
                continue
            for n, value in enumerate(struct.unpack_from(f"<{entries}Q", array, 24)):
                at = index * most + n
                if value & 1 and at < self.count:   # M_VALID
                    found[value >> 16] = None if value >> 16 in found else at
        return found

    def _from(self, number: int):
        at = self.where.get(number, -1)
        if at is None:
            raise LvmError(f"the cache's metadata maps block {number} twice")
        if at < 0 and self.lost:
            raise LvmError(f"whether the cache holds newer data for block {number} is not known: {self.lost[0]}")
        return (self.origin, number * self.block) if at < 0 else (self.data, at * self.block)


class WriteCacheStream(_BlockStream):
    """dm-writecache on a disk: a table of (sector of the volume, sequence number), one for each cached block. An
    entry not yet committed (its number not below the superblock's) is not there; of two, the later one counts."""

    MAGIC, NONE = 0x23489321, 0xFFFFFFFFFFFFFFFF
    MOST = 1 << 26                      # blocks: 256 GiB of 4 KiB
    PIECE = 1 << 20                     # of the table, read at once

    def __init__(self, origin, cache, size: int):
        magic, version, block, _, count, sequence = struct.unpack("<IIIIQQ", _read_at(cache, 0, 32).ljust(32, b"\1"))
        self.unused = magic == version == 0             # as in CacheStream
        if self.unused:
            block, count, sequence = 4096, 0, 0
        elif magic != self.MAGIC or version != 1:
            raise LvmError("the write cache has no superblock")
        if block not in (512, 1024, 2048, 4096) or count > self.MOST or 64 + count * (16 + block) > cache.size:
            raise LvmError(f"the write cache has {count} blocks of {block} bytes")
        self.block, self.origin, self.cache = block, origin, cache
        self.start = -(-(64 + count * 16) // block) * block
        self.count, self.sequence = count, sequence
        self.lost: list[str] = []       # why the table is not known: a later entry for any block can be in what is not
        super().__init__(size)

    @cached_property
    def where(self) -> dict[int, int]:
        """{block of the volume: block of the cache}, read when first needed."""
        newest: dict[int, tuple[int, int]] = {}
        last = self.size // SECTOR
        for start in range(0, self.count * 16, self.PIECE):
            length = min(self.PIECE, self.count * 16 - start)
            try:
                table = _read_at(self.cache, 64 + start, length)
                if len(table) < length:
                    raise LvmError("its table ends early")
            except (LvmError, OSError) as exc:
                _lose(self.lost, exc)
                break
            if not table.strip(b"\0"):  # never written: all entries are the same one
                table = table[:16]
            elif not table.strip(b"\xff"):
                continue                # none in use
            for n, (sector, number) in enumerate(struct.iter_unpack("<QQ", table), start // 16):
                if sector >= last or number >= self.sequence or sector * SECTOR % self.block:
                    continue
                at = sector * SECTOR // self.block
                if at not in newest or number > newest[at][0]:
                    newest[at] = (number, n)
        return {at: n for at, (_, n) in newest.items()}

    def _from(self, number: int):
        at = self.where.get(number)
        if self.lost:
            raise LvmError(f"what the write cache holds is not known: {self.lost[0]}")
        return (self.origin, number * self.block) if at is None else (self.cache, self.start + at * self.block)


def _dm_raid_super(fh) -> SimpleNamespace | None:
    """dm_raid_superblock (dm-raid.c), None when there is none."""
    head = _read_at(fh, 0, 512)
    if len(head) < 512 or head[:4] != b"DmRd":
        return None
    has, count, position, events, failed, recovered, resync, level, layout, chunk = struct.unpack_from("<IIIQQQQIII",
                                                                                                       head, 4)
    flags, data_offset = struct.unpack_from("<I32xQ", head, 60) if has & 1 else (0, 0)  # since dm-raid 1.9.0
    return SimpleNamespace(position=position, events=events, failed=failed, recovered=recovered, resync=resync,
                           flags=flags, count=count, level=level, layout=layout, chunk=chunk * SECTOR,
                           data_offset=data_offset)
