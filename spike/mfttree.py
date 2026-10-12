"""Experiment: build the full directory tree from the $MFT alone (no index walks). Usage: mfttree.py PART (VHD_URL env)."""
import sys, time
from collections import defaultdict
import vhdspike as v
from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE, FILE_NAME_DOS
from dissect.ntfs.util import segment_reference

fh = v.open_source("-")
label = sys.argv[1]
base = next(p.offset for l, p, _ in v.volumes(fh) if l == label)
kind, fs = v.open_filesystem(v.get_volume(fh, label))
mft = fs.mft.get(0)
t = time.perf_counter()
for lcn, n in mft.dataruns():
    fh.prefetch(base + lcn * fs.cluster_size, n * fs.cluster_size, workers=16)
t_fetch = time.perf_counter() - t
print(f"prefetch {t_fetch:.1f}s; {v.STATS}", flush=True)

t = time.perf_counter()
children = defaultdict(list)
records = deleted = 0
for rec in fs.mft.segments():
    records += 1
    in_use = bool(rec.header.Flags & 0x0001)
    for attr in rec.attributes.get(ATTRIBUTE_TYPE_CODE.FILE_NAME, []):
        fn = attr.attribute if hasattr(attr, "attribute") else attr
        raw = fn.attr
        if raw.Flags == FILE_NAME_DOS:
            continue
        children[segment_reference(raw.ParentDirectory)].append((fn.file_name, rec.segment, in_use))
    if not in_use:
        deleted += 1
t_parse = time.perf_counter() - t
names = sum(len(c) for c in children.values())
print(f"parsed {records} records ({deleted} not in use) -> {names} names in {t_parse:.1f}s", flush=True)

# Count everything under /Windows by walking the in-memory tree.
win = next(seg for name, seg, _ in children[5] if name.lower() == "windows")
stack, count = [win], 0
while stack:
    for name, seg, _ in children.get(stack.pop(), []):
        count += 1
        stack.append(seg)
print(f"/Windows subtree: {count} entries (all depths); {v.STATS}")
