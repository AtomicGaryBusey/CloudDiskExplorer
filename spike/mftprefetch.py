"""Experiment: prefetch the whole $MFT in parallel, then walk. Usage: mftprefetch.py PART PATH DEPTH (VHD_URL env)."""
import faulthandler, sys, time
faulthandler.dump_traceback_later(1500, exit=True)
import vhdspike as v

fh = v.open_source("-")
vol_label, path, depth = sys.argv[1], sys.argv[2], int(sys.argv[3])
for label, part, _ in v.volumes(fh):
    if label == vol_label:
        base = part.offset
kind, fs = v.open_filesystem(v.get_volume(fh, vol_label))
mft = fs.mft.get(0)
runs = mft.dataruns()
cs = fs.cluster_size
total = sum(n for _, n in runs) * cs
print(f"$MFT: {total / 2**20:.0f} MiB in {len(runs)} runs")
t = time.perf_counter()
for lcn, n in runs:
    if lcn is not None:
        fh.prefetch(base + lcn * cs, n * cs, workers=32)
dt = time.perf_counter() - t
print(f"prefetch: {dt:.1f}s ({total / 2**20 / dt:.0f} MiB/s); {v.STATS}")
v.cmd_walk(fh, vol_label, path, depth)
print(v.STATS)
