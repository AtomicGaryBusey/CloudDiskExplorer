"""Experiment: ext4 two-batch prefetch (inode tables, then directory blocks), then full walk.
Usage: exttree.py PART MODE   MODE = prefetch | baseline   (VHD_URL env)"""
import sys, time
import vhdspike as v

fh = v.open_source("-")
label, mode = sys.argv[1], sys.argv[2]
base = next(p.offset for l, p, _ in v.volumes(fh) if l == label)
kind, fs = v.open_filesystem(v.get_volume(fh, label))
sb, bs = fs.sb, fs.block_size
ipg, isz = sb.s_inodes_per_group, sb.s_inode_size
print(f"ext: {fs.groups_count} groups, {ipg} inodes/group, block={bs}; {v.STATS}", flush=True)

def ranges_prefetch(ranges, label):
    """Coalesce (offset, length) ranges and prefetch them in parallel."""
    t = time.perf_counter()
    ranges.sort()
    merged = []
    for off, ln in ranges:
        if merged and off <= merged[-1][0] + merged[-1][1] + v.CHUNK:
            merged[-1][1] = max(merged[-1][1], off + ln - merged[-1][0])
        else:
            merged.append([off, ln])
    # Prefetch all chunks across all ranges in one parallel batch.
    idxs = sorted({i for off, ln in merged for i in range(off // v.CHUNK, (off + ln - 1) // v.CHUNK + 1)})
    lo, hi = idxs[0], idxs[-1]
    missing = [i for i in idxs if i not in fh.cache]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(16) as pool:
        for i, data in zip(missing, pool.map(fh._fetch, missing)):
            fh.cache[i] = data
    print(f"{label}: {len(ranges)} ranges -> {len(missing)} chunks in {time.perf_counter() - t:.1f}s; {v.STATS}", flush=True)

t0 = time.perf_counter()
if mode == "prefetch":
    # Batch 1: used part of every inode table.
    ranges, used_total = [], 0
    for g in range(fs.groups_count):
        gd = fs._read_group_desc(g)
        table = gd.bg_inode_table_lo | (getattr(gd, "bg_inode_table_hi", 0) << 32)
        unused = gd.bg_itable_unused_lo | (getattr(gd, "bg_itable_unused_hi", 0) << 16)
        used = 0 if gd.bg_flags & 0x1 else ipg - unused  # EXT4_BG_INODE_UNINIT
        if used:
            ranges.append((base + table * bs, used * isz))
            used_total += used
    ranges_prefetch(ranges, f"batch1 inode tables ({used_total} inode slots)")

    # Batch 2: blocks of every directory inode.
    ranges, dirs = [], 0
    for g in range(fs.groups_count):
        gd = fs._read_group_desc(g)
        unused = gd.bg_itable_unused_lo | (getattr(gd, "bg_itable_unused_hi", 0) << 16)
        used = 0 if gd.bg_flags & 0x1 else ipg - unused
        for i in range(used):
            ino = g * ipg + i + 1
            try:
                node = fs.get_inode(ino)
                if node.inode.i_links_count == 0 or (node.inode.i_mode & 0xF000) != 0x4000:
                    continue
                dirs += 1
                for blk, cnt in node.dataruns():
                    if blk is not None:
                        ranges.append((base + blk * bs, cnt * bs))
            except Exception:
                continue
    ranges_prefetch(ranges, f"batch2 directory blocks ({dirs} dirs)")

t = time.perf_counter()
before = v.STATS.requests
count = 0
stack = ["/"]
while stack:
    p = stack.pop()
    try:
        entries = list(v.entry_iter(kind, fs, p))
    except Exception:
        continue
    for name, is_dir, _ in entries:
        count += 1
        if is_dir:
            stack.append(p.rstrip("/") + "/" + name)
print(f"walk: {count} entries in {time.perf_counter() - t:.1f}s, {v.STATS.requests - before} requests during walk")
print(f"TOTAL {mode}: {time.perf_counter() - t0:.1f}s; {v.STATS}")
