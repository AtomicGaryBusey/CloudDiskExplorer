#!/bin/bash
# Build tests/fixtures/hfs-finder.img.gz and hfs-finder.json (tests/test_dmg.py). macOS only (hdiutil, newfs_hfs; no
# administrator rights needed); from the repo root:  bash tests/fixtures/make-hfs-finder.sh
# A 4 MB HFS+ volume with no partition table, all through macOS:
#   /name-000.txt ...   files, their names' lengths changed until the hard links' private folder (macOS names it with four NULs
#                       first, and HFS+ sorts it last) is the first entry of a catalog node: libfshfs 20260922 then
#                       finds none of the root's entries in the node before by their IDs, though it lists them
#   /linked, /name-000.txt   one file under two names, for which macOS makes that folder
#   /typed.txt, /hidden, /masked, /link   Finder information: type and creator codes; a folder's invisible flag; the
#                       fields macOS keeps for itself, which it does not give back; a symlink, which has its own
#   /old.txt            written 1904-01-01 and 1969-12-31, before 1970
# hfs-finder.json: each entry's inode, Finder information, date added and modified, and its contents, as macOS gives them.
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
python3 - "$out" <<'PY'
import ctypes, gzip, json, os, random, re, struct, subprocess, sys, tempfile

libc = ctypes.CDLL(None, use_errno=True)
work = tempfile.mkdtemp()
image, mount = f"{work}/hfs.img", f"{work}/mnt"
os.mkdir(mount)


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def attach(*more):
    said = run("hdiutil", "attach", "-nobrowse", "-owners", "on", "-imagekey", "diskimage-class=CRawDiskImage", *more, image)
    return re.search(r"^(/dev/disk\d+)\s", said, re.M)[1]


def setx(path, name, value):
    if libc.setxattr(os.fsencode(path), name, value, ctypes.c_size_t(len(value)), 0, 1):
        raise SystemExit(f"setxattr {path}: errno {ctypes.get_errno()}")


def finder(path):
    buffer = ctypes.create_string_buffer(64)
    n = libc.getxattr(os.fsencode(path), b"com.apple.FinderInfo", buffer, ctypes.c_size_t(64), 0, 1)
    return buffer.raw[:n].hex() if n > 0 else None


def added(path):
    wanted = struct.pack("<HHIIIII", 5, 0, 0x10000000, 0, 0, 0, 0)        # ATTR_CMN_ADDEDTIME
    buffer = ctypes.create_string_buffer(64)
    if libc.getattrlist(os.fsencode(path), wanted, buffer, ctypes.c_size_t(64), ctypes.c_ulong(1)):
        if os.path.islink(path):        # HFS+ keeps none for a symlink
            return None
        raise SystemExit(f"getattrlist {path}: errno {ctypes.get_errno()}")
    seconds, ns = struct.unpack_from("<qq", buffer.raw, 4)
    return seconds * 10**9 + ns


def private_folder_first():
    """Whether the private folder is the first record of a catalog leaf."""
    data = open(image, "rb").read()
    header = data[1024:1536]
    block, = struct.unpack_from(">I", header, 0x28)
    start, = struct.unpack_from(">I", header, 0x110 + 16)
    catalog = data[start * block:]
    size, = struct.unpack_from(">H", catalog, 32)
    key = "\0\0\0\0HFS+ Private Data".encode("utf-16-be")
    for at in range(0, len(catalog) - size, size):
        node = catalog[at:at + size]
        if node[8:9] == b"\xff" and struct.unpack_from(">H", node, 10)[0]:
            first, = struct.unpack_from(">H", node, size - 2)
            if node[first + 8:first + 8 + len(key)] == key:
                return True
    return False


for seed in range(100):
    r = random.Random(seed)
    names = [f"name-{n:03}{'-long' * r.randrange(9)}.txt" for n in range(1, 60)]
    r.shuffle(names)
    with open(image, "wb") as f:
        f.truncate(4 << 20)
    device = attach("-nomount")
    try:
        run("newfs_hfs", "-v", "FINDER", "-b", "4096", device.replace("disk", "rdisk"))
    finally:
        run("hdiutil", "detach", device)
    device = attach("-mountpoint", mount)
    try:
        for name in ["name-000.txt", *names]:
            with open(f"{mount}/{name}", "w") as f:
                f.write(f"contents of {name}\n")
        os.link(f"{mount}/name-000.txt", f"{mount}/linked")
        for name in ("typed.txt", "masked", "old.txt"):
            with open(f"{mount}/{name}", "w") as f:
                f.write(name)
        os.mkdir(f"{mount}/hidden")
        os.symlink("typed.txt", f"{mount}/link")
        setx(f"{mount}/typed.txt", b"com.apple.FinderInfo", b"TEXTttxt" + bytes(24))
        setx(f"{mount}/hidden", b"com.apple.FinderInfo", bytes(8) + b"\x40" + bytes(23))
        setx(f"{mount}/masked", b"com.apple.FinderInfo", bytes(16) + b"\xff" * 16)
        os.utime(f"{mount}/old.txt", (-2082844800, -1))
        os.sync()
        told = {}
        for name in sorted(os.listdir(mount)):
            path = f"{mount}/{name}"
            if name.startswith("."):
                continue
            st = os.lstat(path)
            told[f"/{name}"] = {"inode": st.st_ino, "finder": finder(path), "added": added(path), "mtime": st.st_mtime_ns,
                                "contents": open(path).read() if os.path.isfile(path) and not os.path.islink(path) else None}
    finally:
        run("hdiutil", "detach", device)
    if private_folder_first():
        break
else:
    raise SystemExit("the private folder never began a catalog leaf")
with open(image, "rb") as f, open(f"{sys.argv[1]}/hfs-finder.img.gz", "wb") as g:
    g.write(gzip.compress(f.read(), 9, mtime=0))
with open(f"{sys.argv[1]}/hfs-finder.json", "w") as f:
    json.dump(told, f, indent=0)
    f.write("\n")
print("seed", seed, {k: v for k, v in told.items() if v["finder"]})
os.unlink(image)
PY
