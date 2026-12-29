"""Random Btrfs volumes that lost their power: each image as it lay, and what Linux lists before and after its replay. As root, in a
throwaway VM with btrfs-progs; no KVM is needed. The volumes tests/fixtures/btrfs-cut-N are its seeds N (Linux 6.8).
usage: gen.py OUTDIR FIRST LAST"""
import hashlib
import json
import os
import random
import subprocess
import sys
import time
from pathlib import Path

out, first, last = Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
out.mkdir(exist_ok=True)

def run(*a): return subprocess.run(a, check=True, capture_output=True, text=True)

def listing(top):
    rows = {}
    for folder, dirs, files in os.walk(os.fsencode(top)):
        for name in dirs + files:
            path = os.path.join(folder, name)
            st = os.lstat(path)
            row = {"mode": st.st_mode, "size": st.st_size, "mtime": st.st_mtime_ns, "ctime": st.st_ctime_ns, "uid": st.st_uid, "nlink": st.st_nlink}
            if os.path.islink(path): row["link"] = os.fsdecode(os.readlink(path))
            elif os.path.isfile(path): row["sha"] = hashlib.sha256(open(path, "rb").read()).hexdigest()
            try: row["xattr"] = {n: os.getxattr(path, n, follow_symlinks=False).hex() for n in sorted(os.listxattr(path, follow_symlinks=False))}
            except OSError: pass
            rows[os.fsdecode(os.path.relpath(path, os.fsencode(top)))] = row
    return rows

def work(top, rng, steps, sync):
    roots = [top, f"{top}/sub"]
    def pick(kind):
        found = []
        for r in roots:
            for folder, dirs, files in os.walk(r):
                if kind == "dir": found.append(folder)
                else: found += [os.path.join(folder, f) for f in files]
        found = sorted(set(found))
        return rng.choice(found) if found else None
    def fsync(path):
        if path and not os.path.islink(path) and os.path.exists(path):
            fd = os.open(path, os.O_RDONLY)
            try: (os.fdatasync if rng.random() < .2 else os.fsync)(fd)
            finally: os.close(fd)
    for n in range(steps):
        op = rng.choice("create create create append over trunc punch falloc unlink rename rename link symlink mkdir rmdir xattr rmxattr chmod replace reflink fsync fsync fsyncdir tmp exchange".split())
        try:
            f, d = pick("file"), pick("dir")
            new = os.path.join(d, f"n{rng.randrange(60)}" + "x" * rng.choice([0, 0, 0, 40, 200]))
            touched = f
            if op == "create":
                data = rng.randbytes(rng.choice([0, 5, 300, 2000, 5000, 70000, 300000]))
                if rng.random() < .4: data = data[:50] * 400
                fd = os.open(new, os.O_CREAT | os.O_RDWR, 0o644); os.write(fd, data); os.close(fd); touched = new
            elif op in ("append", "over") and f:
                with open(f, "r+b") as h:
                    h.seek(0, 2) if op == "append" else h.seek(rng.randrange(max(1, os.path.getsize(f))))
                    h.write(rng.randbytes(rng.choice([1, 100, 4096, 40000])))
            elif op == "trunc" and f: os.truncate(f, rng.randrange(0, 2 * os.path.getsize(f) + 5000))
            elif op == "punch" and f: run("fallocate", "-p", "-o", str(rng.randrange(20) * 4096), "-l", str(rng.randrange(1, 9) * 4096), f)
            elif op == "falloc" and f: run("fallocate", "-o", str(rng.randrange(60) * 4096), "-l", str(rng.randrange(1, 30) * 4096), f)
            elif op == "unlink" and f: os.unlink(f); touched = d
            elif op == "rename":
                src = f if rng.random() < .7 else pick("dir")
                if src and src not in roots: os.rename(src, new); touched = new
            elif op == "exchange" and f:
                pick("file")            # (nothing: kept so that a seed makes the same volume)
            elif op == "replace" and f:
                with open(f + ".tmp", "wb") as h: h.write(rng.randbytes(3000)); h.flush(); os.fsync(h.fileno())
                os.rename(f + ".tmp", f)
            elif op == "link" and f: os.link(f, new, follow_symlinks=False); touched = new
            elif op == "symlink": os.symlink("t" * rng.choice([3, 90]), new); touched = d
            elif op == "mkdir": os.mkdir(new); touched = new
            elif op == "rmdir":
                if d not in roots: os.rmdir(d); touched = os.path.dirname(d)
            elif op == "xattr" and f: os.setxattr(f, f"user.a{rng.randrange(4)}", rng.randbytes(rng.choice([0, 9, 900])))
            elif op == "rmxattr" and f: os.removexattr(f, f"user.a{rng.randrange(4)}")
            elif op == "chmod" and f: os.chmod(f, rng.choice([0o600, 0o755, 0o4755])); os.chown(f, rng.randrange(3), 0)
            elif op == "reflink" and f: run("cp", "--reflink=always", f, new); touched = new
            elif op == "fsyncdir": touched = d
            elif op == "tmp" and f and TMP:
                fd = os.open(f, os.O_RDWR); os.unlink(f); os.write(fd, b"left"); sync and os.fsync(fd); os.close(fd); touched = None
            if sync and (op.startswith("fsync") or rng.random() < .35): fsync(touched)
        except (OSError, subprocess.CalledProcessError): pass

for seed in range(first, last + 1):
    rng = random.Random(seed)
    TMP = seed % 10 == 9
    img, mnt = Path(f"/var/tmp/bx-{seed}.img"), f"/mnt/bx-{seed}"
    os.makedirs(mnt, exist_ok=True)
    with open(img, "wb") as h: h.truncate(rng.choice([120, 160, 300]) << 20)
    args = ["-q", "-f", "--csum", rng.choice(["crc32c", "crc32c", "xxhash", "sha256", "blake2"]), "-n", rng.choice(["4096", "16384", "16384", "65536"])]
    if rng.random() < .3: args += ["-O", "^no-holes"]
    run("mkfs.btrfs", *args, str(img))
    opts = "loop,commit=300" + rng.choice(["", "", ",compress-force=zstd", ",compress=lzo", ",nodatacow", ",max_inline=0"])
    run("mount", "-o", opts, str(img), mnt)
    result = {"seed": seed, "mkfs": args, "mount": opts}
    try:
        run("btrfs", "-q", "subvolume", "create", f"{mnt}/sub")
        work(mnt, rng, rng.randrange(5, 120), False)
        run("btrfs", "filesystem", "sync", mnt)
        if rng.random() < .3:
            subprocess.run(["btrfs", "-q", "subvolume", "snapshot", mnt, f"{mnt}/snap"]); run("btrfs", "filesystem", "sync", mnt)
        work(mnt, rng, rng.randrange(3, 90), True)
        live = out / f"{seed}.img"
        run("cp", "--sparse=always", str(img), str(live))
    finally: run("umount", mnt)
    for which, how in (("before", "loop,ro,rescue=nologreplay"), ("after", "loop,noatime")):
        for attempt in range(6):
            copy = Path(f"/var/tmp/bx-{seed}-{which}-{attempt}.img"); run("cp", "--sparse=always", str(live), str(copy))
            try:
                run("mount", "-o", how, str(copy), mnt); result[which] = listing(mnt); run("umount", mnt); break
            except subprocess.CalledProcessError as exc: refused = exc.stderr[-200:]; time.sleep(.3)
            finally: copy.unlink()
        else: result["refused"] = refused
    img.unlink(); os.rmdir(mnt)
    (out / f"{seed}.json").write_text(json.dumps(result))
    print(seed, len(result.get("after", ())), "differ" if result.get("before") != result.get("after") else "same", result.get("refused", ""), flush=True)
