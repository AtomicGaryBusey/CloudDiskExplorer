"""Random Btrfs, XFS or ext4 (with fast commits) volumes that lost their power: each image as it lay, and what Linux lists before and after its replay. As root,
in a throwaway VM with btrfs-progs and xfsprogs; no KVM is needed. The volumes tests/fixtures/btrfs-cut-N are its seeds N of btrfs,
xfs4-cut-N those of xfs4 (Linux 6.8). What Linux lists of XFS and ext4 is in guest.py's form, which compare.py reads.
usage: cuts.py OUTDIR btrfs|xfs4|xfs5|ext4 FIRST LAST"""
import hashlib
import json
import os
import random
import subprocess
import sys
import time
from pathlib import Path

out, FS, first, last = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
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
        if FS.startswith("xfs") and rng.random() < .04:        # all that is only in the log is written in place
            run("fsfreeze", "-f", top)
            run("fsfreeze", "-u", top)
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

def btrfs(rng, img, mnt, result):
    """Make, mount and use a Btrfs volume, up to where it is cut off."""
    args = ["-q", "-f", "--csum", rng.choice(["crc32c", "crc32c", "xxhash", "sha256", "blake2"]), "-n", rng.choice(["4096", "16384", "16384", "65536"])]
    if rng.random() < .3: args += ["-O", "^no-holes"]
    run("mkfs.btrfs", *args, str(img))
    opts = "loop,commit=300" + rng.choice(["", "", ",compress-force=zstd", ",compress=lzo", ",nodatacow", ",max_inline=0"])
    run("mount", "-o", opts, str(img), mnt)
    result.update(mkfs=args, mount=opts)
    run("btrfs", "-q", "subvolume", "create", f"{mnt}/sub")
    work(mnt, rng, rng.randrange(5, 120), False)
    run("btrfs", "filesystem", "sync", mnt)
    if rng.random() < .3:
        subprocess.run(["btrfs", "-q", "subvolume", "snapshot", mnt, f"{mnt}/snap"]); run("btrfs", "filesystem", "sync", mnt)
    work(mnt, rng, rng.randrange(3, 90), True)

def xfs(rng, img, mnt, result):
    block = rng.choice([512, 1024, 4096, 4096] if FS == "xfs4" else [1024, 4096, 4096])
    inode = rng.choice([n for n in ((256, 256, 512, 1024) if FS == "xfs4" else (512, 512, 1024)) if n * 2 <= block])
    args = ["-q", "-f", "-b", f"size={block}", "-i", f"size={inode}", "-d", f"agcount={rng.choice([1, 2, 4])}"]
    args += ["-m", "crc=0,finobt=0", "-n", f"ftype={rng.randrange(2)}"] if FS == "xfs4" else ["-m", "crc=1"]
    log = rng.choice([[], ["-l", "su=16k"], ["-l", "su=64k"]] + ([["-l", "lazy-count=0"]] if FS == "xfs4" else []))
    for size in rng.sample([["-l", f"size={n}m"] for n in (3, 5, 8)], 3) + [[]]:       # the smallest that it takes is by its options
        made = subprocess.run(["mkfs.xfs", *args, *log, *size, str(img)], capture_output=True, text=True, env=ANY_SIZE)
        if not made.returncode: break
    else: raise RuntimeError(f"{args + log}: {made.stderr}")
    result.update(mkfs=args + log + size, mount="loop,nouuid")
    run("mount", "-o", "loop,nouuid", str(img), mnt)
    os.mkdir(f"{mnt}/sub")
    work(mnt, rng, rng.randrange(5, 120), False)
    if rng.random() < .7: os.sync()
    work(mnt, rng, rng.choice([3, 20, 90, 300]), True)
    if seed >= 1000:                                    # inodes go to their place, and the log does not tell it yet
        Path("/proc/sys/fs/xfs/xfssyncd_centisecs").write_text("100", encoding="utf-8")
        for _ in range(rng.randrange(1, 4)):
            time.sleep(rng.random() * 1.5)
            work(mnt, rng, rng.choice([0, 1, 4]), True)

def ext4(rng, img, mnt, result):
    block = rng.choice([1024, 2048, 4096, 4096])
    args = ["-q", "-F", "-b", str(block), "-I", rng.choice(["128", "256", "256", "512"]), "-O", ",".join(["fast_commit"] + rng.sample(
        ["^metadata_csum", "inline_data", "^dir_index", "^64bit", "^huge_file", "^flex_bg", "orphan_file"], rng.choice([0, 0, 1, 2])))]
    if "inline_data" in args[-1] and args[5] == "128": args[5] = "256"
    args += ["-J", f"size={rng.choice([4, 8])}", "-N", str(rng.choice([400, 2000, 20000]))]
    run("mkfs.ext4", *args, str(img))
    result.update(mkfs=args, mount="loop,commit=300")
    run("mount", "-o", "loop,commit=300", str(img), mnt)
    os.mkdir(f"{mnt}/sub")
    work(mnt, rng, rng.randrange(5, 120), False)
    os.sync()                                           # a whole commit: what follows can be fast ones
    work(mnt, rng, rng.choice([2, 5, 15, 40, 120]), True)
    device = os.path.basename(run("findmnt", "-no", "SOURCE", mnt).stdout.strip())
    result["fast"] = Path(f"/proc/fs/ext4/{device}/fc_info").read_text(encoding="utf-8").split("Ineligible reasons")[0].split("\n")[1:3]

ANY_SIZE = {**os.environ, "TEST_DIR": "/tmp", "TEST_DEV": "/dev/null", "QA_CHECK_FS": "1"}
if FS == "btrfs":
    make, HOW = btrfs, (("before", "loop,ro,rescue=nologreplay"), ("after", "loop,noatime"))
else:
    import guest

    make, HOW = xfs, (("before", "loop,ro,norecovery,nouuid"), ("after", "loop,noatime,nouuid"))
    if FS == "ext4": make, HOW = ext4, (("before", "loop,ro,noload"), ("after", "loop,noatime"))
    def listing(top): return guest.view(os.fsencode(top))

for seed in range(first, last + 1):
    rng = random.Random(seed)
    TMP = seed % 10 == 9
    img, mnt = Path(f"/var/tmp/{FS}-{seed}.img"), f"/mnt/{FS}-{seed}"
    os.makedirs(mnt, exist_ok=True)
    with open(img, "wb") as h: h.truncate(rng.choice([24, 48, 100] if FS == "ext4" else [120, 160, 300]) << 20)
    result = {"seed": seed}
    try:
        make(rng, img, mnt, result)
        live, result["cut"] = out / f"{seed}.img", time.time_ns()
        run("cp", "--sparse=always", str(img), str(live))
    except Exception as exc:
        print(seed, "NOT MADE", exc, getattr(exc, "stderr", ""), flush=True)
        live = None
    finally: subprocess.run(["umount", mnt], capture_output=True)
    if live is None:
        img.unlink()
        os.rmdir(mnt)
        continue
    for which, how in HOW:
        for attempt in range(6):
            copy = Path(f"/var/tmp/{FS}-{seed}-{which}-{attempt}.img"); run("cp", "--sparse=always", str(live), str(copy))
            try:
                run("mount", "-o", how, str(copy), mnt); result[which] = listing(mnt); run("umount", mnt); break
            except subprocess.CalledProcessError as exc: refused = exc.stderr[-200:]; time.sleep(.3)
            finally: copy.unlink()
        else: result["refused"] = refused
    img.unlink(); os.rmdir(mnt)
    (out / f"{seed}.json").write_text(json.dumps(result), encoding="utf-8")
    print(seed, len(result.get("after", ())), "differ" if result.get("before") != result.get("after") else "same", result.get("refused", ""), flush=True)
