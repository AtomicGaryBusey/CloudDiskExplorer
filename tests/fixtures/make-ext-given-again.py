"""make-ext-given-again.py SEED ext3|ext4 OUT, as root on Linux: random work on a small volume, many files deleted. Every 512 bytes of
a file say which file it is and where in it. ext4-given-again.img.xz is of seed 23 and ext4; the timing of the writes is not the same twice."""
import os, random, subprocess, sys, shutil
seed, fs, out = int(sys.argv[1]), sys.argv[2], sys.argv[3]
r = random.Random(seed); img, m = f"/tmp/ed/{seed}.img", f"/tmp/ed/m{seed}"
os.makedirs(m, exist_ok=True)
bs = r.choice((1024, 4096)); size = 24
subprocess.run(["truncate", "-s", f"{size}M", img], check=True)
subprocess.run([f"mkfs.{fs}", "-q", "-F", "-b", str(bs), "-E", "lazy_itable_init=0,lazy_journal_init=0", "-J", "size=4", img], check=True)
subprocess.run(["mount", "-o", "loop,commit=" + str(r.choice((2, 30))), img, m], check=True)
live, n = [], 0
def write(path, n, kb):
    way = r.random()
    if way < .5:            # past the page cache, or pushed out of it, with no commit
        import mmap
        kb = max(4, kb // 4 * 4); buf = mmap.mmap(-1, kb * 1024)
        buf.write(b"".join((b"FILE%08d:%06d;" % (n, i)).ljust(512, b".") for i in range(kb * 2)))
        fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_DIRECT, 0o644)
        try: os.write(fd, buf)
        finally: os.close(fd)
        return
    with open(path, "wb") as f:
        for i in range(kb * 2): f.write((b"FILE%08d:%06d;" % (n, i)).ljust(512, b"."))
        if r.random() < .15: f.flush(); os.fsync(f.fileno())
for step in range(r.randrange(150, 500)):
    x = r.random()
    if x < .55 or not live:
        n += 1; p = f"{m}/f{n}"
        try: write(p, n, r.choice((1, 3, 8, 20, 60, 200, 600))); live.append(p)
        except OSError:
            for q in live[:len(live) // 2]: os.unlink(q)
            if os.path.exists(p) and p not in live: os.unlink(p)
            live = live[len(live) // 2:]
    elif x < .9: os.unlink(live.pop(r.randrange(len(live))))
    elif x < .93: os.sync()
    else: subprocess.run(["sleep", "1"])
os.sync()
if seed % 2: subprocess.run(["umount", m], check=True); shutil.copy(img, out)
else: subprocess.run(["sync"]); shutil.copy(img, out); subprocess.run(["umount", m], check=True)
os.unlink(img); os.rmdir(m)
