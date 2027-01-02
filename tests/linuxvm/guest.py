"""Runs in the throwaway VM (init.sh starts it): for each case of the job, makes a file system on the case's disk with
mkfs options from the seed, runs a random sequence of operations on it, unmounts it or cuts it off, then writes what
Linux itself sees of it, and what was deleted, as JSON. The host (run.py) compares cdexp with that.

    guest.py JOB.json OUTPUT_DEVICE

Everything random comes from the case's seed, the clock too (it is set, and jumps between operations). What is not:
inode generations, and where the kernel puts blocks, which can differ a little from run to run.

A deleted file is recorded just before its last name goes, from Linux's own view of it: path, size, SHA-256, times,
and where its blocks are (FIEMAP), so the host can tell from the finished image whether they are still intact."""

import ctypes
import errno
import fcntl
import hashlib
import json
import os
import random
import shutil
import signal
import stat
import struct
import subprocess
import sys
import time
import traceback
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import filesystems  # noqa: E402

LIBC = ctypes.CDLL(None, use_errno=True)
MNT, RAW = b"/tmp/t", b"/tmp/s"
SECOND = 1_000_000_000
FIEMAP, FICLONE, FICLONERANGE = 0xC020660B, 0x40049409, 0x4020940D
KEEP_SIZE, PUNCH, COLLAPSE, ZERO_RANGE, INSERT = 1, 2, 8, 16, 32


def run(*command, check=True, env=None, **kw):
    done = subprocess.run(command, capture_output=True, env={**os.environ, **(env or {})}, **kw)
    if check and done.returncode:
        raise RuntimeError(f"{command}: {done.returncode}: {(done.stderr or done.stdout)[-400:]!r}")
    return done


def syscall(name, *args):
    if getattr(LIBC, name)(*args) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def mount(source, target, kind, options):
    run("mount", "-t", kind, "-o", options or "defaults", source, os.fsdecode(target))


def umount(target):
    for _ in range(50):
        if not run("umount", os.fsdecode(target), check=False).returncode:
            return
        time.sleep(.1)
    raise RuntimeError(f"cannot unmount {target}")


# -- what Linux sees -------------------------------------------------------------------------------------------------

def birth(path):
    """statx's birth time in ns, or None where the file system gives none."""
    buf = ctypes.create_string_buffer(256)
    if LIBC.statx(-100, path, 0x100, 0x800, buf) != 0:
        return None
    if not struct.unpack_from("<I", buf, 0)[0] & 0x800:
        return None
    seconds, nanos = struct.unpack_from("<qI", buf, 0x50)
    return seconds * SECOND + nanos


def fiemap(fd, sync=False):
    """[(file offset, address, length, flags)]: a volume byte address on ext and XFS, a logical one on Btrfs."""
    out, start = [], 0
    while len(out) < 20000:
        buf = bytearray(struct.pack("<QQIIII", start, (1 << 64) - 1 - start, int(sync), 0, 256, 0) + bytes(256 * 56))
        try:
            fcntl.ioctl(fd, FIEMAP, buf)
        except OSError:
            return None
        count = struct.unpack_from("<I", buf, 20)[0]
        for i in range(count):
            logical, physical, length = struct.unpack_from("<QQQ", buf, 32 + 56 * i)
            flags = struct.unpack_from("<I", buf, 32 + 56 * i + 40)[0]
            out.append((logical, physical, length, flags))
            if flags & 1:
                return out
        if not count:
            return out
        start = out[-1][0] + out[-1][2]
    return out


def data_segments(fd, size):
    """[(start, end)] of the parts that are data by SEEK_DATA and SEEK_HOLE, at most 1,000."""
    out, at = [], 0
    try:
        while at < size and len(out) < 1000:
            start = os.lseek(fd, at, os.SEEK_DATA)
            at = os.lseek(fd, start, os.SEEK_HOLE)
            out.append((start, at))
    except OSError as exc:
        if exc.errno != errno.ENXIO:
            return None
    return out


def digest(fd, blocks=None):
    """The file's SHA-256; with a list, the CRC-32 of each of its first 1,024 blocks of 4 KiB put in it, so a part of
    a file can be told from another file's bytes."""
    sha = hashlib.sha256()
    os.lseek(fd, 0, os.SEEK_SET)
    while data := os.read(fd, 1 << 20):
        sha.update(data)
        if blocks is not None:
            blocks.extend(zlib.crc32(data[at:at + 4096]) for at in range(0, len(data), 4096) if len(blocks) < 1024)
    return sha.hexdigest()


def generation(path):
    """The generation number of a file or folder (FS_IOC_GETVERSION), or None where the file system gives none."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOATIME)
        try:
            return struct.unpack("<I", fcntl.ioctl(fd, 0x80087601, bytes(8))[:4])[0]
        finally:
            os.close(fd)
    except OSError:
        return None


def describe(path, st=None, sync=False, blocks=None):
    """Everything Linux says of one path, its contents' SHA-256 and place included."""
    st = st or os.lstat(path)
    out = {"mode": st.st_mode, "uid": st.st_uid, "gid": st.st_gid, "size": st.st_size, "nlink": st.st_nlink,
           "ino": st.st_ino, "dev": st.st_dev, "atime": st.st_atime_ns, "mtime": st.st_mtime_ns,
           "ctime": st.st_ctime_ns, "btime": birth(path), "blocks": st.st_blocks}
    if stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode):
        out["generation"] = generation(path)
    if stat.S_ISLNK(st.st_mode):
        out["link"] = os.readlink(path).hex()
    if stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode):
        out["rdev"] = st.st_rdev
    try:
        names = os.listxattr(path, follow_symlinks=False)
        if names:
            out["xattrs"] = {os.fsencode(n).hex(): os.getxattr(path, n, follow_symlinks=False).hex() for n in names}
    except OSError as exc:
        out["xattr_error"] = exc.errno
    if stat.S_ISREG(st.st_mode):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOATIME)
            try:
                out["extents"] = fiemap(fd, sync)
                out["data"] = data_segments(fd, st.st_size)
                out["sha256"] = digest(fd, blocks)
            finally:
                os.close(fd)
        except OSError as exc:
            out["read_error"] = exc.errno
    return out


def view(root):
    """[entry] for everything under `root`, itself first (path "" as hex), with an "error" where Linux had one."""
    out, stack = [], [b""]
    while stack:
        rel = stack.pop()
        path = root + b"/" + rel if rel else root
        try:
            entry = {"path": rel.hex(), **describe(path)}
        except OSError as exc:
            out.append({"path": rel.hex(), "error": exc.errno})
            continue
        out.append(entry)
        if stat.S_ISDIR(entry["mode"]):
            try:
                names = os.listdir(path)
            except OSError as exc:
                entry["list_error"] = exc.errno
                continue
            stack.extend(rel + b"/" + n if rel else n for n in names)
    return out


# -- the operations --------------------------------------------------------------------------------------------------

WORDS = [b"invoice", b"photo", b"report final", b"notes", b"a", b"core", b"data", b"index", b"x" * 40, b"Mail"]
ODD = ["caf\u00e9", "cafe\u0301", "\u65e5\u672c\u8a9e", "\U0001f600", "tab\there", "line\nbreak", "back\\slash", "\\x41", "\\xff",
       "\\udcff", "...", " lead", "trail ", "trail.", "quote'\"", "%s%n", "-rf", "*?", "\u202egnp.exe", "\x01\x1b[31m",
       "CON", "a:b", "null\u2400", "\u00df", "\u0130", "~", "#1", "(deleted)", "(subvolume 5)", "nul\x7f"]


class Work:
    def __init__(self, fs, rng, root):
        self.fs, self.rng, self.root = fs, rng, root
        self.kinds = {}                 # path -> file, dir, symlink or special
        self.dirs = [b""]
        self.deleted, self.names_gone, self.errors = [], [], {}
        self.history = {}               # (dev, ino) -> [(sha256, size)] of the states a file was left in
        self.renames = []               # (when, old path, new path), a folder's too
        self.serial = 0
        self.syncs = []                 # when everything written until then was sent to the disk
        self.subvolumes = []            # btrfs: paths
        self.gone_subvolumes = []
        self.epoch = 0                  # counts sync and remounts
        self.changed = {}               # (dev, ino) -> epoch of its last change
        self.held = []                  # open descriptors of files with no name left: not freed until the end
        self.holding = False

    # -- time
    def tick(self):
        step = self.rng.choice([.002, .5, 1.1, 30, 3700, 90000]) * (.5 + self.rng.random())
        time.clock_settime(time.CLOCK_REALTIME, time.time() + step)

    # -- names and contents
    def name(self):
        r, rng = self.rng.random(), self.rng
        self.serial += 1
        tail = b"%d" % self.serial
        if r < .55:
            name = rng.choice(WORDS) + tail + rng.choice([b"", b".txt", b".jpg", b".tar.gz"])
        elif r < .75:
            name = rng.choice(ODD).encode() + rng.choice([b"", tail])
        elif r < .85 and self.fs.bad_names:
            name = bytes(rng.choice([i for i in range(1, 256) if i != 0x2F]) for _ in range(rng.randint(1, 24)))
        elif r < .93:
            name = (tail + b"n" * 300)[:rng.choice([self.fs.name_max, self.fs.name_max - 1, 100, 60])]
        else:
            name = tail
        return name[:self.fs.name_max] if name not in (b".", b"..") else tail

    def new_path(self):
        rng = self.rng
        parent = rng.choice(self.dirs) if rng.random() < .8 else self.dirs[-1]
        for _ in range(5):
            path = parent + b"/" + self.name() if parent else self.name()
            if path not in self.kinds and len(path) < 3000 and not os.path.lexists(self.at(path)):
                return path
        return None

    def at(self, path):
        return self.root + b"/" + path if path else self.root

    def bytes_of(self, size):
        """Contents, each file's its own: random, text or a repeated block (compressible), so whose bytes a wrong
        answer holds can be told."""
        rng = self.rng
        self.serial += 1
        kind = rng.random()
        if kind < .5:
            return rng.randbytes(size)
        if kind < .85:
            line = b"file %d line %%06d: %s\n" % (self.serial, rng.choice(WORDS).replace(b"%", b""))
            return b"".join(line % i for i in range(size // 24 + 1))[:size]
        return (struct.pack("<I", self.serial) * 1024 * (size // 4096 + 1))[:size]

    def size(self):
        rng = self.rng
        return rng.choice([0, rng.randint(1, 60), rng.randint(61, 200), rng.randint(200, 1000), rng.randint(1000, 5000),
                           rng.randint(5000, 20000), rng.randint(20000, 90000), rng.choice([512, 1024, 4096, 8192, 65536]),
                           rng.randint(90000, 600000), rng.randint(1, 60) if rng.random() < .8 else 3 << 20])

    def pick(self, *kinds):
        found = [p for p, k in self.kinds.items() if k in kinds]
        return self.rng.choice(found) if found else None

    def key(self, path):
        st = os.lstat(self.at(path))
        return st.st_dev, st.st_ino

    def touched(self, path):
        self.changed[self.key(path)] = self.epoch

    def before(self, path):
        """Keep the state a file is about to be changed from."""
        try:
            fd = os.open(self.at(path), os.O_RDONLY | os.O_NOATIME)
        except OSError:
            return
        try:
            blocks = []
            self.history.setdefault(self.key(path), []).append((digest(fd, blocks), os.fstat(fd).st_size, blocks))
        finally:
            os.close(fd)

    # -- operations; each may raise OSError (no space, not supported), which is counted
    def create(self):
        path = self.new_path()
        if path is None:
            return
        fd = os.open(self.at(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, self.rng.choice([0o644, 0o600, 0o4755, 0o777]))
        self.kinds[path] = "file"
        try:
            os.write(fd, self.bytes_of(self.size()))
            if self.rng.random() < .3:
                os.fsync(fd)
        finally:
            os.close(fd)
            self.touched(path)

    def write(self):
        path = self.pick("file")
        if path is None:
            return
        self.before(path)
        rng = self.rng
        fd = os.open(self.at(path), os.O_WRONLY)
        try:
            size = os.fstat(fd).st_size
            r = rng.random()
            if r < .4:
                at = size
            elif r < .7:
                at = rng.randint(0, size)
            elif "sparse" in self.fs.caps:
                at = size + rng.choice([1, 5000, 1 << 20, 50 << 20, rng.randint(1, 1 << 24)])
            else:
                at = size
            os.pwrite(fd, self.bytes_of(self.size()), at)
            if rng.random() < .3:
                os.fsync(fd)
        finally:
            os.close(fd)
            self.touched(path)

    def fragment(self):
        """Two files written a little at a time in turn, each piece forced to the disk."""
        a, b = self.new_path(), self.new_path()
        if a is None or b is None or a == b:
            return
        fds = []
        try:
            for p in (a, b):
                fds.append(os.open(self.at(p), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o640))
                self.kinds[p] = "file"
            for i in range(self.rng.choice([3, 8, 20, 60])):
                at = i * 4096 * self.rng.choice([1, 1, 2])
                for fd in fds:
                    os.pwrite(fd, self.bytes_of(4096), at)
                    os.fdatasync(fd)
        finally:
            for fd in fds:
                os.close(fd)
            for p in (a, b):
                if p in self.kinds:
                    self.touched(p)

    def truncate(self):
        path = self.pick("file")
        if path:
            self.before(path)
            size = os.lstat(self.at(path)).st_size
            os.truncate(self.at(path), self.rng.choice([0, size // 2, max(0, size - 1), size + 1, size + 100000]))
            self.touched(path)

    def allocate(self):
        path = self.pick("file")
        if path is None:
            return
        rng, size = self.rng, os.lstat(self.at(path)).st_size
        modes = [m for m, cap in ((0, "falloc"), (KEEP_SIZE, "falloc"), (PUNCH | KEEP_SIZE, "punch"),
                                  (ZERO_RANGE, "falloc"), (COLLAPSE, "collapse"), (INSERT, "collapse"))
                 if cap in self.fs.caps]
        if not modes:
            return
        self.before(path)
        mode = rng.choice(modes)
        at, length = rng.randint(0, size + 1), rng.choice([1, 4096, 10000, 65536, 300000])
        if mode in (COLLAPSE, INSERT):
            at, length = at // 65536 * 65536, 65536
        fd = os.open(self.at(path), os.O_RDWR)
        try:
            syscall("fallocate", fd, mode, ctypes.c_long(at), ctypes.c_long(length))
        finally:
            os.close(fd)
            self.touched(path)

    def reflink(self):
        source = self.pick("file")
        path = self.new_path()
        if source is None or path is None:
            return
        out = os.open(self.at(path), os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o644)
        self.kinds[path] = "file"
        fd = os.open(self.at(source), os.O_RDONLY | os.O_NOATIME)
        try:
            fcntl.ioctl(out, FICLONE, fd)
            if self.rng.random() < .5:
                os.pwrite(out, self.bytes_of(5000), self.rng.randint(0, 100000))
        finally:
            os.close(fd)
            os.close(out)
            self.touched(path)

    def mkdir(self):
        path = self.new_path()
        if path is not None and path.count(b"/") < 12:
            os.mkdir(self.at(path), 0o755)
            self.kinds[path] = "dir"
            self.dirs.append(path)

    def crowd(self):
        """A folder of many files, then many of them deleted: hashed, multi-block and leaf directories."""
        path = self.new_path()
        if path is None:
            return
        os.mkdir(self.at(path))
        self.kinds[path] = "dir"
        self.dirs.append(path)
        made = []
        for _ in range(self.rng.choice([15, 60, 250])):
            child = path + b"/" + self.name()
            if child in self.kinds or os.path.lexists(self.at(child)):
                continue
            with open(self.at(child), "xb") as f:
                self.kinds[child] = "file"
                f.write(self.bytes_of(self.rng.choice([0, 30, 300, 5000])))
            made.append(child)
        if self.rng.random() < .6:
            self.sync()
        for child in self.rng.sample(made, self.rng.randint(0, len(made)) // 2):
            self.unlink(child)

    def symlink(self):
        path = self.new_path()
        if path is not None:
            size = self.rng.choice([1, 10, 50, 59, 60, 61, 100, 300, 1000, 4000])
            target = (self.name() + b"/") * 300
            os.symlink(target[:size].rstrip(b"/") or b"t", self.at(path))
            self.kinds[path] = "symlink"

    def link(self):
        source, path = self.pick("file", "symlink", "special"), self.new_path()
        if source is not None and path is not None:
            os.link(self.at(source), self.at(path), follow_symlinks=False)
            self.kinds[path] = self.kinds[source]

    def special(self):
        path = self.new_path()
        if path is not None:
            kind = self.rng.choice([stat.S_IFIFO, stat.S_IFSOCK, stat.S_IFCHR, stat.S_IFBLK])
            os.mknod(self.at(path), kind | 0o644, os.makedev(self.rng.choice([1, 8, 300]), self.rng.choice([3, 70000])))
            self.kinds[path] = "special"

    def _moved(self, old, new):
        for p in [p for p in self.kinds if p == old or p.startswith(old + b"/")]:
            self.kinds[new + p[len(old):]] = self.kinds.pop(p)
        for listed in (self.dirs, self.subvolumes):
            listed[:] = [new + d[len(old):] if d == old or d.startswith(old + b"/") else d for d in listed]

    def rename(self):
        rng = self.rng
        old = self.pick("file", "file", "dir", "symlink", "special")
        if old is None:
            return
        over = self.pick("file") if self.kinds[old] != "dir" and rng.random() < .3 else None
        new = over or self.new_path()
        if new is None or new == old or new.startswith(old + b"/") or self.key(old) == (
                self.key(new) if over else None):
            return
        if over:
            self.gone(new, "renamed over")
        try:
            os.rename(self.at(old), self.at(new))
        except OSError:
            if over:
                self.deleted.pop() if not self.names_gone or self.names_gone[-1]["path"] != new.hex() \
                    else self.names_gone.pop()
            raise
        self.renames.append((time.time_ns(), old.hex(), new.hex()))
        if over:
            del self.kinds[new]
        self._moved(old, new)
        self.touched(new)

    def exchange(self):
        a, b = self.pick("file", "symlink"), self.pick("file", "symlink")
        if a is None or b is None or a == b:
            return
        syscall("renameat2", -100, self.at(a), -100, self.at(b), 2)
        self.kinds[a], self.kinds[b] = self.kinds[b], self.kinds[a]
        now = time.time_ns()            # as three renames, by a name no file has
        self.renames += [(now, a.hex(), "00"), (now, b.hex(), a.hex()), (now, "00", b.hex())]

    def attribute(self):
        path = self.pick("file", "dir", "symlink")
        if path is None:
            return
        rng = self.rng
        space = rng.choice(["user", "user", "trusted", "security"])
        if self.kinds[path] == "symlink":
            space = rng.choice(["trusted", "security"])
        name = f"{space}.{rng.choice(['note', 'k' * 100, 'e', 'mime_type'])}{rng.randint(0, 9)}"
        if rng.random() < .2:
            os.removexattr(self.at(path), name, follow_symlinks=False)
        else:
            os.setxattr(self.at(path), name, self.bytes_of(rng.choice([0, 1, 30, 200, 900, 3000, 20000])),
                        follow_symlinks=False)

    def acl(self):
        path = self.pick("file", "dir")
        if path is not None:
            run("setfacl", "-m", f"u:{self.rng.randint(1, 70000)}:r-x,g:{self.rng.randint(1, 70000)}:rwx",
                self.at(path), check=False)

    def chown(self):
        path = self.pick("file", "dir", "symlink")
        if path is not None:
            ids = [0, 1000, 65534, 65535, 65536, 100000, (1 << 32) - 2]
            os.chown(self.at(path), self.rng.choice(ids), self.rng.choice(ids), follow_symlinks=False)

    def chmod(self):
        path = self.pick("file", "dir")
        if path is not None:
            os.chmod(self.at(path), self.rng.choice([0, 0o7777, 0o1777, 0o2755, 0o400]))

    def utime(self):
        path = self.pick("file", "dir", "symlink")
        if path is not None:
            low, high = self.fs.times
            edges = [low, low + 1, -1, 0, 1, (1 << 31) - 1, 1 << 31, (1 << 32) - 1, 1 << 32, high - 1, high,
                     self.rng.randint(low, high), self.rng.randint(0, 1 << 31)]
            times = [min(high, max(low, self.rng.choice(edges))) * SECOND + self.rng.choice([0, 1, 999_999_999,
                                                                                               123_456_789]) for _ in "am"]
            times = [min(t, high * SECOND) for t in times]
            os.utime(self.at(path), ns=tuple(times), follow_symlinks=False)

    # -- deletion
    def gone(self, path, how):
        """Record what is about to lose the name `path`: a deleted file when it is its last, else a name."""
        full = self.at(path)
        st = os.lstat(full)
        key = (st.st_dev, st.st_ino)
        if st.st_nlink > 1 and not stat.S_ISDIR(st.st_mode):
            self.names_gone.append({"path": path.hex(), "ino": st.st_ino, "dev": st.st_dev, "left": st.st_nlink - 1,
                                    "when": time.time_ns(), "held": self.holding})
            return
        sync = self.rng.random() < .5           # else it may never have reached the disk
        blocks = []
        self.deleted.append({"path": path.hex(), "how": how, **describe(full, st, sync, blocks), "blocks4k": blocks,
                             "when": time.time_ns(), "held": self.holding, "history": self.history.pop(key, []),
                             "epochs_since_change": self.epoch - self.changed.pop(key, self.epoch)})

    def unlink(self, path=None):
        path = path or self.pick("file", "file", "file", "symlink", "special")
        if path is None:
            return
        if self.kinds[path] == "file" and self.rng.random() < .04 and len(self.held) < 5:
            self.held.append(os.open(self.at(path), os.O_RDONLY | os.O_NOATIME))
            self.holding = True
        self.gone(path, "unlinked")
        self.holding = False
        os.unlink(self.at(path))
        del self.kinds[path]

    def remove_tree(self):
        path = self.pick("dir")
        if path is None or sum(p.startswith(path + b"/") for p in self.kinds) > 80 or path in self.subvolumes or \
                any(s.startswith(path + b"/") for s in self.subvolumes):
            return
        for p in sorted((p for p in self.kinds if p.startswith(path + b"/")), reverse=True, key=len):
            self.gone(p, "unlinked")
            (os.rmdir if self.kinds[p] == "dir" else os.unlink)(self.at(p))
            del self.kinds[p]
        self.gone(path, "removed")
        os.rmdir(self.at(path))
        del self.kinds[path]
        self.dirs = [d for d in self.dirs if d in self.kinds or not d]

    def fill(self):
        """Use the free space up, so freed blocks are given to other files, then free some of it."""
        made = []
        try:
            for _ in range(self.rng.choice([5, 30])):
                path = self.new_path()
                if path is None:
                    continue
                with open(self.at(path), "xb") as f:
                    self.kinds[path] = "file"
                    made.append(path)
                    f.write(self.bytes_of(self.rng.choice([1 << 20, 4 << 20])))
        except OSError as exc:
            if exc.errno not in (errno.ENOSPC, errno.EDQUOT):
                raise
        for path in made[1:]:
            if self.rng.random() < .7:
                self.unlink(path)

    # -- subvolumes
    def subvolume(self):
        path = self.new_path()
        if path is None:
            return
        rng = self.rng
        full = os.fsdecode(self.at(path))
        r = rng.random()
        if r < .4:
            run("btrfs", "subvolume", "create", full, check=False)
            self.kinds[path] = "dir"
            self.subvolumes.append(path)
            self.dirs.append(path)
        elif r < .8:
            source = rng.choice([b"", *self.subvolumes])
            done = run("btrfs", "subvolume", "snapshot", *(["-r"] if rng.random() < .5 else []),
                       os.fsdecode(self.at(source)), full, check=False)
            if not done.returncode:
                self.subvolumes.append(path)    # its contents are not operated on, only looked at in the end
                self.kinds[path] = "dir"
        elif self.subvolumes:
            path = rng.choice(self.subvolumes)
            if any(p.startswith(path + b"/") for p in self.subvolumes):
                return
            seen = view(self.at(path))
            if not run("btrfs", "subvolume", "delete", os.fsdecode(self.at(path)), check=False).returncode:
                self.gone_subvolumes.append({"path": path.hex(), "when": time.time_ns(), "entries": seen})
                self.subvolumes.remove(path)
                for p in [p for p in self.kinds if p == path or p.startswith(path + b"/")]:
                    del self.kinds[p]
                self.dirs = [d for d in self.dirs if d in self.kinds or not d]

    def default_subvolume(self):
        if self.subvolumes and self.rng.random() < .3:
            run("btrfs", "subvolume", "set-default", os.fsdecode(self.at(self.rng.choice(self.subvolumes))), check=False)

    def compress(self):
        path = self.pick("file", "dir")
        if path is not None:
            run("btrfs", "property", "set", os.fsdecode(self.at(path)), "compression",
                self.rng.choice(["zlib", "lzo", "zstd", ""]), check=False)

    def sync(self):
        self.syncs.append(time.time_ns())
        os.sync()
        self.epoch += 1

    def step(self):
        caps, choices = self.fs.caps, []
        for operation, weight, cap in (
                (self.create, 18, None), (self.write, 12, None), (self.fragment, 3, None), (self.truncate, 4, None),
                (self.allocate, 5, None), (self.reflink, 5, "reflink"), (self.mkdir, 6, None), (self.crowd, 2, None),
                (self.symlink, 4, "symlink"), (self.link, 4, "link"), (self.special, 2, "special"),
                (self.rename, 8, None), (self.exchange, 1, "exchange"), (self.attribute, 6, "xattr"),
                (self.acl, 1, "acl"), (self.chown, 3, "chown"), (self.chmod, 2, "chmod"), (self.utime, 5, "times"),
                (self.unlink, 14, None), (self.remove_tree, 1, None), (self.fill, 1, None), (self.sync, 5, None),
                (self.subvolume, 4, "subvolume"), (self.default_subvolume, 1, "subvolume"),
                (self.compress, 2, "compress")):
            if cap is None or cap in caps:
                choices += [operation] * weight
        operation = self.rng.choice(choices)
        try:
            operation()
        except OSError as exc:
            key = f"{operation.__name__}: {errno.errorcode.get(exc.errno, exc.errno)}"
            self.errors[key] = self.errors.get(key, 0) + 1
        if self.rng.random() < .5:
            self.tick()


# -- a case ----------------------------------------------------------------------------------------------------------

def disk_of(lun):
    for name in os.listdir("/sys/block"):
        if name.startswith("sd") and os.path.realpath(f"/sys/block/{name}/device").endswith(f":{lun}"):
            return "/dev/" + name
    raise RuntimeError(f"no disk {lun}")


def writes_done(disk):
    with open(f"/sys/block/{os.path.basename(disk)}/stat", encoding="utf-8") as f:
        return f.read().split()[4]


def read_disk(disk, copy):
    """The disk's bytes, asked of the disk itself (SCSI READ(16) by SG_IO). Any read through the block device, a direct
    one too, first has Linux write what its cache holds for it, and ext keeps its metadata there: a volume copied so
    has all of its last transactions in place, as no pulled plug leaves it."""
    step = 256 << 10
    with open(disk, "rb", buffering=0) as f, open(copy, "wb") as out:
        total = os.lseek(f.fileno(), 0, os.SEEK_END)
        data, sense = ctypes.create_string_buffer(step), ctypes.create_string_buffer(32)
        for at in range(0, total, step):
            length = min(step, total - at)
            command = ctypes.create_string_buffer(struct.pack(">BBQIBB", 0x88, 0, at // 512, length // 512, 0, 0), 16)
            header = bytearray(struct.pack("@iiBBHIPPPIIiPBBBBHHiII", ord("S"), -3, 16, 32, 0, length,
                                           ctypes.addressof(data), ctypes.addressof(command), ctypes.addressof(sense),
                                           60_000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0).ljust(88, b"\0"))
            fcntl.ioctl(f, 0x2285, header)
            status, _, _, _, host, driver, left = struct.unpack_from("@BBBBHHi", header, 64)
            if status or host or left:
                raise RuntimeError(f"reading {disk} at {at}: status {status}, host {host}, driver {driver}, {left} left")
            block = data.raw[:length]
            if block.count(0) == length:
                out.seek(length, 1)
            else:
                out.write(block)
        out.truncate(total)


def cut(disk, size, finish):
    """The disk as it lies now, with nothing told of the end: kept, the file system unmounted (finish()), put back."""
    copy = "/tmp/cut.img"
    for _ in range(8):
        before = writes_done(disk)
        read_disk(disk, copy)
        if writes_done(disk) == before:
            break
    else:
        raise RuntimeError("the disk did not come to rest")
    finish()
    os.truncate(copy, size)
    run("dd", f"if={copy}", f"of={disk}", "bs=4M", "oflag=direct")
    return copy


def forget_caches():
    os.sync()
    with open("/proc/sys/vm/drop_caches", "w", encoding="utf-8") as f:
        f.write("3")


def make(fs, rng, disk, source=None, given=None):
    refused = []
    if given:                           # a case that names its own mkfs command
        fs.make(rng, disk, source)
        command = given.replace("DISK", disk).replace("SOURCE", source or "")
        run("sh", "-c", command)
        return [[command]], {}, refused
    for _ in range(12):
        commands, facts = fs.make(rng, disk, source)
        for command in commands:
            done = run(*command, check=False, env=getattr(fs, "environment", None))
            if done.returncode:
                refused.append([" ".join(command), (done.stderr or done.stdout).decode("utf-8", "replace")[-200:]])
                break
        else:
            return commands, facts, refused
    raise RuntimeError(f"mkfs refused every choice: {refused[-2:]}")


def views(fs, source, cut_copy, out):
    """What Linux sees read-only, and where the case was cut off, what it sees once the log is replayed."""
    forget_caches()
    try:
        raw_copy = fs.raw_source(cut_copy, run) if cut_copy and hasattr(fs, "raw_source") else None
        mount(raw_copy or source, RAW, fs.kernel_type, (fs.raw_view if cut_copy else fs.view) + ",loop" * bool(raw_copy))
        out["view_options"] = fs.raw_view if cut_copy else fs.view
        try:
            out["view"] = view(RAW)
        finally:
            umount(RAW)
    except RuntimeError as exc:
        out["view_error"] = str(exc)
        out["kernel_said"] = run("dmesg", check=False).stdout.decode("utf-8", "replace").splitlines()[-6:]
    if fs.name == "btrfs" and "view" in out:        # the top level, when another subvolume is the default
        mount(source, RAW, fs.kernel_type, "subvolid=5," + out["view_options"])
        try:
            out["top_view"] = view(RAW)
            listed = run("btrfs", "subvolume", "list", "-a", os.fsdecode(RAW), check=False).stdout
            out["subvolumes"] = listed.decode("utf-8", "surrogateescape").encode("utf-8", "backslashreplace").decode()
        finally:
            umount(RAW)
    if cut_copy and fs.replays:
        replay_wrote(fs, cut_copy, out)
        try:
            mount(cut_copy, RAW, fs.kernel_type, "loop,noatime")
            try:
                out["replayed"] = view(RAW)
            finally:
                umount(RAW)
        except RuntimeError as exc:
            out["replayed_error"] = str(exc)


def replay_wrote(fs, cut_copy, out):
    """The 512-byte sectors ([first, count]) Linux writes when it replays the log, mounted read-only so that little else
    is: the same copy before and after, compared."""
    other = "/tmp/replayed.img"
    try:
        run("cp", "--sparse=always", cut_copy, other)
        loop = run("losetup", "-f", "--show", other).stdout.decode().strip()     # a device it may write to
        try:
            mount(loop, RAW, fs.kernel_type, "ro,noatime")
            umount(RAW)
        finally:
            run("losetup", "-d", loop, check=False)
        runs = out["replay_wrote"] = []
        with open(cut_copy, "rb") as a, open(other, "rb") as b:
            at = 0
            while one := a.read(1 << 20):
                two = b.read(1 << 20)
                if one != two:
                    for i in range(0, len(one), 512):
                        if one[i:i + 512] != two[i:i + 512]:
                            sector = (at + i) // 512
                            if runs and sum(runs[-1]) == sector:
                                runs[-1][1] += 1
                            else:
                                runs.append([sector, 1])
                at += len(one)
    except RuntimeError as exc:
        out["replay_wrote_error"] = str(exc)
    finally:
        if os.path.exists(other):
            os.unlink(other)


def run_case(case):
    fs = filesystems.FILESYSTEMS[case["fs"]]()
    rng = random.Random(f"{case['fs']}:{case['seed']}")
    disk, size = disk_of(case["lun"]), case["size"]
    out = {"case": f"{case['fs']}:{case['seed']}", "fs": case["fs"], "seed": case["seed"]}
    base = rng.choice([1_000_000_000, 1_700_000_000, 1_790_000_000, 1_790_000_000, 2_147_400_000])
    time.clock_settime(time.CLOCK_REALTIME, base + rng.random())
    if fs.module:
        run("modprobe", fs.module)
    if hasattr(fs, "given"):            # made on the host: only looked at
        out.update(ending="unmounted", deleted=[], names_gone=[], gone_subvolumes=[], renames=[], mkfs=["given.py"])
        if hasattr(fs, "options"):
            fs.view = fs.options(case["seed"])
        copy = "/tmp/given.img" if fs.replays else None
        if copy:
            run("dd", f"if={disk}", f"of={copy}", "bs=4M", "conv=sparse")
            out["ending"] = "cut"
        views(fs, disk, copy, out)
        out["kernel_said"] = run("dmesg", check=False).stdout.decode("utf-8", "replace").splitlines()[-6:]
        return out
    staging = None
    if fs.from_directory:               # the operations run on ext4 in memory, then its image is made
        staging = "/tmp/staging.img"
        with open(staging, "wb") as f:
            f.truncate(300 << 20)
        run("mke2fs", "-F", "-q", "-t", "ext4", "-I", "256", staging)
        source, options, kind = staging, ["loop,noatime"], "ext4"
    else:
        commands, out["facts"], out["mkfs_refused"] = make(fs, rng, disk, None, case.get("mkfs"))
        out["mkfs"] = [" ".join(c) for c in commands]
        source, options, kind = fs.device(disk, run), fs.mount, fs.kernel_type
    out["mounts"] = [case.get("mount") or rng.choice(options)]
    mount(source, MNT, kind, out["mounts"][0])
    work = Work(fs, rng, MNT)
    ending = "unmounted" if fs.from_directory or rng.random() < .7 or not fs.can_cut else "cut"
    out["ending"] = case.get("ending") or ending
    failed = None
    try:
        for command in case.get("script", ()):          # a small case written by hand, in place of random operations
            run("sh", "-c", command, cwd=MNT)
        for _ in range(0 if "script" in case else case.get("steps") or rng.choice([15, 60, 150, 300])):
            work.step()
            if rng.random() < .015 and not work.held:
                work.syncs.append(time.time_ns())
                umount(MNT)
                out["mounts"].append(case.get("mount") or rng.choice(options))
                mount(source, MNT, kind, out["mounts"][-1])
                work.epoch += 1
        out["finished_at"] = time.time_ns()
        if out["ending"] == "cut" and rng.random() < .5:
            os.sync()
    except Exception:
        failed = traceback.format_exc()

    def finish():
        for fd in work.held:
            os.close(fd)
        umount(MNT)
    copy = None
    if fs.from_directory:
        commands, out["facts"], out["mkfs_refused"] = make(fs, rng, disk, os.fsdecode(MNT), case.get("mkfs"))
        out["mkfs"] = [" ".join(c) for c in commands]
        finish()
        os.unlink(staging)
        source = fs.device(disk, run)
    elif out["ending"] == "cut" and not failed:
        copy = cut(disk, size, finish)
    else:
        finish()
    if failed:
        raise RuntimeError(failed)
    out.update(deleted=work.deleted, names_gone=work.names_gone, gone_subvolumes=work.gone_subvolumes, renames=work.renames,
               op_errors=work.errors, syncs=work.syncs)
    views(fs, source, copy, out)
    fs.release(disk, run)
    if copy:
        os.unlink(copy)
    return out


def run_recipe(case):
    """A file system made by recipes.py's steps, not by chance, and Linux's view of it."""
    import recipes

    fs = filesystems.FILESYSTEMS[case["fs"]]()
    _, _, command, steps, *more = recipes.RECIPES[case["recipe"]]
    disk = disk_of(case["lun"])
    time.clock_settime(time.CLOCK_REALTIME, 1_790_000_000)
    if fs.module:
        run("modprobe", fs.module)
    ending = "cut" if "cut" in more or case["recipe"] in recipes.CUT else "unmounted"
    options = ",".join(["noatime", *(m for m in more if m != "cut")])
    source, folder, kind = disk, fs.from_directory, fs.kernel_type
    if folder:                          # the steps run on ext4 in memory, then its image is made
        source, kind = "/tmp/staging.img", "ext4"
        with open(source, "wb") as f:
            f.truncate(64 << 20)
        run("mke2fs", "-F", "-q", "-t", "ext4", "-I", "256", source)
    else:
        run(*command, disk, env=getattr(fs, "environment", None))
        source = fs.device(disk, run)
    out = {"case": f"{case['fs']}:{case['seed']}", "fs": case["fs"], "seed": case["seed"], "mkfs": [" ".join(command)],
           "ending": ending, "deleted": [], "names_gone": [], "gone_subvolumes": [], "renames": []}
    options = recipes.MOUNT.get(case["recipe"]) or {"btrfs": "noatime,subvolid=5"}.get(case["fs"], options)
    if folder:
        options += ",loop"

    def remount():
        umount(MNT)
        mount(source, MNT, kind, options)
    mount(source, MNT, kind, options)
    steps(os.fsdecode(MNT), remount)
    if folder:                          # (into a file: given a device, mkfs.erofs 1.7.1 --chunksize wrote zeros for all contents)
        run(*command, "/tmp/made.img", os.fsdecode(MNT))
        with open("/tmp/made.img", "rb") as made, open(disk, "r+b") as device:
            shutil.copyfileobj(made, device)
            os.fsync(device.fileno())
        os.unlink("/tmp/made.img")
    if ending == "cut":
        copy = cut(disk, case["size"], lambda: umount(MNT))
        views(fs, source, copy, out)
        os.unlink(copy)
    else:
        umount(MNT)
        views(fs, disk if folder else source, None, out)
    fs.release(disk, run)
    return out


def too_long(*_):
    raise TimeoutError("the case took too long")


def main(job_path, output):
    with open(job_path, encoding="utf-8") as f:
        job = json.load(f)
    signal.signal(signal.SIGALRM, too_long)
    with open(output, "wb", buffering=0) as sink:
        for case in job["cases"]:
            started = time.monotonic()
            signal.alarm(case.get("limit", 120))
            try:
                result = run_recipe(case) if "recipe" in case else run_case(case)
            except Exception:
                result = {"case": f"{case['fs']}:{case['seed']}", "fs": case["fs"], "seed": case["seed"],
                          "error": traceback.format_exc()}
                for target in (MNT, RAW):
                    run("umount", "-l", os.fsdecode(target), check=False)
            signal.alarm(0)
            result["seconds"] = round(time.monotonic() - started, 2)
            data = zlib.compress(json.dumps(result).encode(), 1)
            sink.write(struct.pack("<8sQ", b"CDEXPVM1", len(data)) + data)
            os.fsync(sink.fileno())
            print(result["case"], result["seconds"], "error" if "error" in result else result["ending"], flush=True)
        sink.write(struct.pack("<8sQ", b"CDEXPEND", 0))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
