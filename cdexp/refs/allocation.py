"""ReFS allocation against references: clusters the allocators mark in use that nothing on the volume points at,
and clusters something points at that the allocators mark free (`check-volume --allocation`).

What is referenced: every metadata page of every tree (the checkpoint's roots, every object's table, every file
record), every run of every stream of every file and system object, the boot area, the superblock and its
copies, and the checkpoints the superblock names. What is allocated, worked out on the test volumes:

ReFS 3.x (Server 2019, 2022, 2025). Three allocator tables (checkpoint roots 1, 2 and 12: medium, container and
small allocator) have a row per container (key: first physical cluster, count): first cluster and count, a u16
free count at +0x10, and, when the container is partly used, a bitmap at +0x18, one bit per cluster, set when
allocated. On every row with a bitmap, its set bits equal count minus free. A row without a bitmap is all free (a
long free range carries a free count capped at 65,535). A container with no allocator row is described by its
container-table row (root 7): u64 size at +0x18, used at +0x20 and a third count at +0x28. Used = size and third
= 0: a full container (every cluster allocated). Used = size and third = size: the metadata log's reserved
space (the MLog records are in the first such container on every test volume; the rest is unused).

ReFS 1.2 (Server 2012 R2). The checkpoint's trees 1-3 are the large, medium and small allocators ($Allocator_Lrg,
_Med and _Sml in Nordvik et al. 2019 and Georges 2018, who described them first). Checkpoint tree 2 allocates
64 KiB clusters: rows of 4,096 16 KiB blocks (first block,
count), a u16 free count, and a bitmap of one bit per cluster at the end of the value, set when allocated.
Checkpoint tree 3 allocates 16 KiB blocks inside the metadata areas (the start of the volume, around the two
checkpoints, the end): first block, count, a u32 free count at +0x1C, and a bitmap at the offset in +0x30 (its
length at +0x34). On 1.x, data runs in system objects' tables (the upcase table, the volume-information data) are
found by their run descriptor (see v1.py), wherever they are.

Every set of clusters here is cut to the volume as the image holds it (store.readable_clusters), not to the size its
boot record claims, and is built from merged runs: crafted extents or allocator rows that claim the same clusters
many times cost no more than the volume itself.
"""

from __future__ import annotations

import struct

FIXED_BOOT = 30   # clusters (3.x) or blocks (1.x) before the superblock: the boot sector and reserved space


def _expand(runs, units: int) -> set[int]:
    """The units of (start, count) runs, cut to [0, units): merged first, so overlapping runs are not counted twice."""
    out: set[int] = set()
    end = 0
    for start, count in sorted(runs):
        start, stop = max(start, end, 0), min(start + count, units)
        if start < stop:
            out.update(range(start, stop))
            end = stop
    return out


def _check_total(rows, units: int, what: str) -> None:
    """One allocator table's rows partition the volume; rows that together claim it more than twice over are not a
    table this check can use (a crafted one would make it loop over the volume once per row)."""
    total = sum(count for _start, count in rows)
    if total > 2 * units:
        raise ValueError(f"{what}: its rows cover {total} units, more than twice the volume's {units}")


def _runs(items) -> list[tuple[int, int]]:
    out: list[list[int]] = []
    for x in sorted(items):
        if out and x == out[-1][1]:
            out[-1][1] = x + 1
        else:
            out.append([x, x + 1])
    return [(a, b - a) for a, b in out]


def _walk_files(fs, on_stream):
    """Every stream of every entry reachable from every object (system objects too)."""
    seen = set()

    def walk(oid, depth=0):
        if oid in seen or depth > 64:
            return
        seen.add(oid)
        try:
            entries = fs.list(oid)
        except Exception:   # an object that is not a directory table
            return
        for e in entries:
            try:
                for s in fs.streams(e):
                    on_stream(s)
            except Exception:
                pass
            if e.is_dir:
                walk(e.file_id[0], depth + 1)

    for oid in fs.store.objects():
        walk(oid)


def check(fs, log=lambda *_: None) -> tuple[dict, list[dict]]:
    if getattr(fs, "v1", False):
        return _check_v1(fs, log)
    return _check_v3(fs, log)


def _report(fs, unit: int, allocated: set, referenced: set, reserved: dict, unit_name: str, baseline=None):
    """The coverage line and findings: allocated and not referenced (all zero, or holding data), referenced and
    not allocated. reserved: label -> set of units that are allocated for a known reason without a reference.
    baseline(unit, data) -> a label for unreferenced data seen on every clean test volume (not a finding)."""
    store = fs.store
    findings = []
    known = set().union(*reserved.values()) if reserved else set()
    loose = sorted(allocated - referenced - known)
    sampled = len(loose) > 4096          # a large area: look at one unit in 64 rather than read it all
    zero, holding, seen = [], [], {}
    for n, u in enumerate(loose):
        if sampled and n % 64:
            continue
        data = store.read(u * unit, unit)
        label = baseline(u, data) if baseline and any(data) else None
        if label:
            seen.setdefault(label, []).append(u)
        else:
            (holding if any(data) else zero).append(u)
    per_page = max(1, 16384 // unit)
    pages, other = {}, []
    for u in holding:   # a 16 KiB metadata page spans several small clusters: name the page once
        first = u - u % per_page
        if store.read(first * unit, 4) == b"MSB+":
            pages.setdefault(first, []).append(u)
        else:
            other.append(u)
    for first in sorted(pages):
        findings.append({"check": "allocation", "severity": "note",
                         "detail": f"{unit_name} {first} ({first * unit:#x}): a metadata page (MSB+) that is allocated "
                                   f"but that no table of either checkpoint references (an earlier copy)"})
    for start, count in _runs(other):
        data = store.read(start * unit, unit)
        at = next(i for i, b in enumerate(data) if b)
        findings.append({"check": "allocation", "severity": "note",
                         "detail": f"{count} {unit_name}(s) at {start} ({start * unit:#x}) are allocated and hold data, "
                                   f"but nothing on the volume points at them (from byte {at}: {data[at:at + 16].hex()})"})
    missing = sorted(referenced - allocated)
    for start, count in _runs(missing):
        findings.append({"check": "allocation", "severity": "inconsistent",
                         "detail": f"{count} {unit_name}(s) at {start} are in use but the allocator marks them free"})
    parts = [f"{len(allocated)} {unit_name}s allocated, {len(referenced & allocated)} of them referenced"]
    parts += [f"{len(units & allocated)} {label}" for label, units in reserved.items() if units & allocated]
    parts += [f"{len(units)} {label} (unreferenced, as on every clean test volume)" for label, units in seen.items()]
    for label, units in reserved.items():
        if units - allocated and label.startswith("in pages only the older"):
            parts.append(f"{len(units - allocated)} more in pages only the older checkpoint reaches, already free")
    parts.append(f"{len(zero)} allocated, unreferenced and all zero; {len(holding)} allocated, unreferenced and "
                 f"holding data{' (one in 64 looked at)' if sampled else ''}; {len(missing)} referenced but marked free")
    return {"allocation": "; ".join(parts)}, findings


# -- ReFS 3.x ---------------------------------------------------------------------------------------------------

def _page_lcns(ref, slots: int) -> list:
    """The clusters a page reference names that its page is read from: the first `slots` (MinStore.read_page reads no
    more). The rest of its four are 0 or all ones on a volume of 64 KiB clusters, and were recorded as referenced:
    container 0's first cluster counted, or an unlisted container ending the check (the engineering review's
    D-509)."""
    return list(ref.lcns[:slots])


def _check_v3(fs, log):
    store = fs.store
    pages_virtual, pages_physical = set(), set()
    read_page = store.read_page

    def recording(ref, physical=False):
        (pages_physical if physical else pages_virtual).update(_page_lcns(ref, store.slots))
        return read_page(ref, physical)

    store.read_page = recording
    try:
        log("walking every table")
        for index, root in enumerate(store.checkpoint.roots):
            try:
                for _ in store.walk(root, physical=index in (7, 8, 12)):
                    pass
            except Exception:
                pass
        for obj in store.objects().values():
            try:
                for _ in store.walk(obj.root):
                    pass
            except Exception:
                pass
        data_runs = []
        units = store.readable_clusters
        cpc = store.container_clusters

        def on_stream(s):
            for e in s.extents:
                if e.sparse or not e.vlcn or e.length > units:   # a crafted run: not followed
                    continue
                done = 0                     # to physical clusters, a container at a time
                while done < e.length:
                    vlcn = e.vlcn + done
                    n = min(e.length - done, cpc - (vlcn & (cpc - 1)))
                    data_runs.append((store.translate(vlcn), n))
                    done += n

        log("reading every file record")
        _walk_files(fs, on_stream)
    finally:
        del store.read_page   # back to the class's method
    data = _expand(data_runs, units)
    referenced = {store.translate(c) for c in pages_virtual} | pages_physical | data
    # The older checkpoint stays valid until the next one is written: pages only it reaches may still be allocated,
    # or already freed by the allocators the current checkpoint describes.
    older = set()
    for lcn in _checkpoint_lcns(store):
        if lcn == store.checkpoint.lcn:
            continue
        try:
            roots = store._read_checkpoint(lcn).roots
        except Exception:
            continue
        seen_virtual, seen_physical = set(), set()

        def recording_older(ref, physical=False):
            (seen_physical if physical else seen_virtual).update(_page_lcns(ref, store.slots))
            return read_page(ref, physical)

        store.read_page = recording_older
        try:
            for index, root in enumerate(roots):
                try:
                    for _ in store.walk(root, physical=index in (7, 8, 12)):
                        pass
                except Exception:
                    pass
        finally:
            del store.read_page
        older |= ({store.translate(c) for c in seen_virtual} | seen_physical) - referenced

    log("reading the allocators")
    allocated, log_area = set(), set()
    covered = set()
    cpc = store.container_clusters
    rows = {index: [bytes(v) for _k, v in store.walk(store.checkpoint.roots[index], physical=index == 12)]
            for index in (1, 2, 12)}
    # The medium allocator hands ranges (whole containers, or a few clusters) to the container and small
    # allocators and counts them as used; inside each such range, the sub-allocator's bitmap is what counts.
    clusters = units
    for index in (1, 2, 12):
        _check_total([_bounded(value, clusters) for value in rows[index]], clusters, f"allocator table (root {index})")

    def row_allocation(value):
        start, count = _bounded(value, clusters)
        if len(value) >= 0x18 + (count + 7) // 8:
            bitmap = value[0x18:0x18 + (count + 7) // 8]
            return start, count, {start + i for i in range(count) if bitmap[i >> 3] >> (i & 7) & 1}
        if struct.unpack_from("<H", value, 0x10)[0] == 0:   # no bitmap, nothing free (3.7 and later)
            return start, count, set(range(start, start + count))
        return start, count, set()

    for index in (1, 2, 12):
        for value in rows[index]:
            start, count = _bounded(value, clusters)
            covered.update(range(start // cpc, (start + count + cpc - 1) // cpc))
    for value in rows[1]:
        allocated |= row_allocation(value)[2]
    for index in (2, 12):
        for value in rows[index]:
            start, count, inside = row_allocation(value)
            allocated -= set(range(start, start + count))
            allocated |= inside
    full, reserved_log = [], []
    for _key, value in store.walk(store.checkpoint.roots[7], physical=True):
        value = bytes(value)
        size, used, third = struct.unpack_from("<QQQ", value, 0x18)
        physical = struct.unpack_from("<Q", value, len(value) - 16)[0]
        if physical // cpc in covered or used != size or size > cpc or physical + size > clusters:   # 3.4 only: 3.7 and later leave these counts unset
            continue
        (reserved_log if third == size else full).append((physical, size))
    allocated |= _expand(full, clusters)
    log_area |= _expand(reserved_log, clusters)
    # 3.7 and later: the log's space is a run allocated whole with MLog records near its start
    referenced_now = referenced
    for start, count in _runs(allocated - referenced_now):
        if count >= 64 and any(store.read((start + k) * store.cluster, 4) == b"MLog" for k in range(16)):
            log_area.update(range(start, start + count))
    allocated |= log_area
    sb = store.superblock_lcn
    fixed = set(range(0, FIXED_BOOT + 1)) | {sb}
    clusters = store.boot.clusters
    fixed |= set(range(max(0, clusters - 4), clusters))          # the superblock copies at the end
    fixed |= {c for lcn in _checkpoint_lcns(store) for c in range(lcn, lcn + max(1, 16384 // store.cluster))}
    reserved = {"in the metadata log's reserved space": log_area,
                "reserved at the start and end of the volume, superblocks and checkpoints": fixed,
                "in pages only the older checkpoint reaches": older}
    version = bytes([store.boot.major, store.boot.minor])

    def baseline(cluster, data):
        # Seen on the 3.4, 3.7 and 3.14 test volumes, with nothing pointing at them: two copies of a metadata log
        # record of type 1 (the log's data records are type 2), identical but for two generation counters one apart
        # (written alternately, probably the log's restart area), and at cluster 35 the backup of the volume
        # information, which row 0x540 names and each mount rewrites (check.py, _volume_information).
        if data[:4] == b"MLog" and struct.unpack_from("<I", data, 0xA8)[0] == 1:
            return "in the metadata log's two control records (type 1, written alternately)"
        if cluster == 35 and not any(data[:128]) and data[128:130] == version:
            return "in the backup of the volume information (cluster 35)"
        return None

    return _report(fs, store.cluster, allocated, referenced, reserved, "cluster", baseline)


def _checkpoint_lcns(store) -> list[int]:
    """The checkpoints the superblock names (3.x: offset and count at +0x70/+0x74, as minstore.py reads them)."""
    page = store.read_clusters(store.superblock_lcn)
    offset, count = struct.unpack_from("<II", page, 0x70)
    if not 0 < count <= 4 or offset + 8 * count > len(page):
        return [store.checkpoint.lcn]
    return list(struct.unpack_from(f"<{count}Q", page, offset))


# -- ReFS 1.x ---------------------------------------------------------------------------------------------------

def _v1_bitmap(value: bytes, blocks: int):
    """(first block, bits, bitmap) of a ReFS 1.x allocator row, or None for one this reader does not understand: past
    the volume, a bitmap larger than the row, or one larger than its stated size (whose start went negative and read
    another part of the row as the bitmap: the engineering review's D-509)."""
    start, _count, size, bits = struct.unpack_from("<QQII", value, 0)
    if start >= blocks or size > len(value) or bits > 8 * len(value) or bits > blocks or bits // 8 > size:
        return None
    return start, bits, value[size - bits // 8:size]


def _check_v1(fs, log):
    from .v1 import BLOCK, SUPERBLOCK, Ref1, _digests1, parse_rows1

    store = fs.store
    live = set()
    read_page = store.read_page

    def recording(ref):
        live.add(ref.block)
        return read_page(ref)

    store.read_page = recording
    blocks = store.readable_clusters          # 16 KiB blocks the image holds (the boot record may claim more)
    data_runs = []
    try:
        log("walking every table")
        for root in store.checkpoint.roots:
            try:
                for _ in store.walk(root):
                    pass
            except Exception:
                pass
        objects = store.objects()
        for obj in objects.values():
            try:
                for key, value in store.walk(obj.root):
                    data_runs.extend(_run_list_in(bytes(value), blocks))
            except Exception:
                pass

        def on_stream(s):
            for e in s.extents:
                if not e.sparse and e.vlcn and e.vlcn + e.length <= blocks:
                    data_runs.append((e.vlcn, e.length))

        log("reading every file record")
        _walk_files(fs, on_stream)
    finally:
        del store.read_page
    data = _expand(data_runs, blocks)
    sb = store.read_clusters(SUPERBLOCK)
    offset, count = struct.unpack_from("<II", sb, 0x50)
    checkpoints = set(struct.unpack_from(f"<{min(count, 4)}Q", sb, offset))
    fixed = set(range(0, FIXED_BOOT)) | {SUPERBLOCK, blocks - 2, blocks - 3, blocks - 1} | checkpoints
    referenced = live | data

    log("reading the allocators")
    per_cluster = store.boot.cluster_size // BLOCK      # 4 blocks in a 64 KiB cluster
    allocated_clusters, metadata_area, allocated_blocks = set(), set(), set()
    for _key, value in store.walk(store.checkpoint.roots[2]):
        value = bytes(value)
        found = _v1_bitmap(value, blocks)
        if found is None:
            continue   # not an allocator row this reader understands (or a crafted one): never a huge loop
        start, bits, bitmap = found
        allocated_clusters.update(start // per_cluster + i for i in range(len(bitmap) * 8)
                                  if i < bits and bitmap[i >> 3] >> (i & 7) & 1)
    tree3 = [bytes(value) for _key, value in store.walk(store.checkpoint.roots[3])]
    _check_total([_bounded(value, blocks) for value in tree3], blocks, "block allocator (checkpoint tree 3)")
    for value in tree3:
        start, count = _bounded(value, blocks)
        at, length = struct.unpack_from("<II", value, 0x30)
        bitmap = value[at:at + length]
        metadata_area.update(range(start, start + count))
        allocated_blocks.update(start + i for i in range(count) if i >> 3 < len(bitmap) and bitmap[i >> 3] >> (i & 7) & 1)
    # Blocks: inside the metadata areas, the block allocator decides; elsewhere, a block is allocated when its
    # cluster is.
    allocated = set(allocated_blocks)
    for c in allocated_clusters:
        for b in range(c * per_cluster, (c + 1) * per_cluster):
            if b not in metadata_area:
                allocated.add(b)
    # A cluster holding a small file or one metadata block is allocated whole: its other blocks are part of it.
    used_clusters = {b // per_cluster for b in referenced if b not in metadata_area}
    tails = {b for c in used_clusters for b in range(c * per_cluster, (c + 1) * per_cluster)} - referenced
    reserved = {"the rest of clusters in use (a cluster is allocated whole)": tails,
                "reserved at the start and end of the volume, superblocks and checkpoints": fixed}
    return _report(fs, BLOCK, allocated, referenced, reserved, "16 KiB block")


def _bounded(value: bytes, units: int) -> tuple[int, int]:
    """(first, count) of an allocator row, cut to the volume: a crafted row cannot make a loop longer than it."""
    start, count = struct.unpack_from("<QQ", value, 0)
    start = min(start, units)
    return start, min(count, units - start)


def _runs_in(value: bytes, blocks: int) -> set[int]:
    """Blocks of the data runs in a 1.x table row (_run_list_in)."""
    return _expand(_run_list_in(value, blocks), blocks)


def _run_list_in(value: bytes, blocks: int) -> list[tuple[int, int]]:
    """The data runs in a 1.x table row, (first block, count): each run is (file offset, length, volume position) and
    a checksum descriptor (u16 0 or 1, type 0 or 2, size 8, u32 bytes that follow), which is what makes it
    recognisable."""
    out = []
    for at in range(0, len(value) - 31, 8):
        vcn, length, position = struct.unpack_from("<QQQ", value, at)
        present, kind, size, total = struct.unpack_from("<HBBI", value, at + 24)
        if size != 8 or present > 1 or kind not in (0, 2) or not 0 < length < 1 << 24 or not position \
                or position + length > blocks:
            continue
        if (present, kind, total) not in ((0, 0, 0), (1, 2, 8 * length)):
            continue
        out.append((position, length))
    return out
