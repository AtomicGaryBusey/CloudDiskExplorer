"""make-xfs-unfinished-maps.py SEED OUT (root, Linux 6.8, xfsprogs, in a VM of its own): OUT is a small XFS volume shut down in the middle of work. Even seeds: programs swap the extents of two files (XFS_IOC_SWAPEXT, as
xfs_fsr does); odd ones: programs share blocks and write over them. Each block says which
write it is. OUT.json is what Linux then has after its own replay of a copy: size, blocks, extents and SHA-256 of each file.
kernel-xfs-unfinished-maps is seed 334."""
import fcntl, hashlib, json, os, random, struct, subprocess, sys, threading, time
seed, out = int(sys.argv[1]), sys.argv[2]
r = random.Random(seed); img, m = f"/tmp/xfs-maps-{seed}.img", f"/tmp/xfs-maps-m{seed}"; swap = seed % 2 == 0
os.makedirs(m, exist_ok=True); run = lambda *a: subprocess.run(a, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
run("truncate", "-s", "304M", img)
run("mkfs.xfs", "-q", "-f", "-m", f"reflink=1,rmapbt={int(swap)}", "-l", "size=64m", img)
run("mount", "-o", "loop", img, m)
FICLONE = 0x40049409
text = lambda k, n, b: (b"%d %d %d;" % (k, n, b)).ljust(32, b".") * 128
base = b"".join(text(9, 0, i) for i in range(48))
N = 4 if swap else 3
if swap:
    for k in range(N):
        for f in "fd":                                  # each file in pieces: every other block first, then a sync
            fd = os.open(f"{m}/{f}{k}", os.O_CREAT | os.O_RDWR); order = list(range(48)); r.shuffle(order)
            for i in order[:40]: os.pwrite(fd, text(k, ord(f), i), i * 4096); os.fsync(fd)
            os.ftruncate(fd, 48 * 4096); os.fsync(fd); os.close(fd)
else:
    for i in range(3): open(f"{m}/b{i}", "wb").write(base)
os.sync(); stop = False; ops = [0] * N; errors = set()
def work(k):
    q = random.Random(seed * 100 + k); n = 0
    while not stop:
        n += 1
        try:
            if swap:
                p = subprocess.run(["xfs_io", "-c", f"swapext {m}/{'fd'[n % 2]}{k}", f"{m}/{'df'[n % 2]}{k}"], capture_output=True, text=True)
                if p.stderr: errors.add(p.stderr[:80])
            else:
                a, b = f"{m}/b{q.randrange(3)}", f"{m}/w{k}_{q.randrange(2)}"
                if q.random() < .4 or not os.path.exists(b):
                    with open(a, "rb") as s, open(b, "wb") as d: fcntl.ioctl(d.fileno(), FICLONE, s.fileno())
                fd = os.open(b, os.O_RDWR)
                try:
                    for _ in range(q.randrange(1, 9)): i = q.randrange(48); os.pwrite(fd, text(k, n, i), i * 4096)
                    os.fsync(fd)
                finally: os.close(fd)
            ops[k] += 1
        except OSError: return
threads = [threading.Thread(target=work, args=(k,)) for k in range(N)]
for t in threads: t.start()
time.sleep(.3 + r.random() * .5 if swap else .03 + r.random() * .1)
assert os.path.ismount(m); run("xfs_io", "-x", "-c", "shutdown", m); stop = True
for t in threads: t.join()
run("umount", m); run("cp", "--sparse=always", img, out)
run("mount", "-o", "loop", img, m); found = {}
for n in sorted(os.listdir(m)):
    fd = os.open(f"{m}/{n}", os.O_RDONLY); s = os.fstat(fd); ex = []; at = 0
    while True:
        b = bytearray(struct.pack("QQIIII", at, 2 ** 63, 0, 0, 2000, 0) + bytes(56 * 2000)); fcntl.ioctl(fd, 0xC020660B, b)   # FIEMAP
        k, = struct.unpack_from("I", b, 20)
        ex += [struct.unpack_from("QQQ", b, 32 + 56 * i) + struct.unpack_from("I", b, 72 + 56 * i) for i in range(k)]
        if not k or ex[-1][3] & 1: break
        at = ex[-1][0] + ex[-1][2]
    found[n] = [s.st_size, s.st_blocks, [(a // 512, p // 512, c // 512, f & 0x800) for a, p, c, f in ex], hashlib.sha256(os.read(fd, 1 << 24)).hexdigest()]
    os.close(fd)
run("umount", m); os.unlink(img); os.rmdir(m); open(out + ".json", "w", encoding="utf-8").write(json.dumps(found))
