"""Small file systems made step by step, each for faults found with the random ones: `fixtures.py` makes
tests/fixtures/kernel-*.img.xz from them, for tests that need no VM. A recipe is (file system, MB, mkfs command, steps,
mount options if any, "cut" if the disk is taken while mounted); the steps get the mounted root and `remount()`."""

from __future__ import annotations

import fcntl
import mmap
import os
import random
import struct
import subprocess
import threading
import time

import filesystems

S = 1_000_000_000
# the seconds at the edges of the 32-bit field and of its two epoch bits, and of XFS's bigtime
EDGES = [-(1 << 31), -1, 0, 1, (1 << 31) - 1, 1 << 31, (1 << 32) - 1, 1 << 32, (1 << 33) + 7, (1 << 34) - (1 << 31) - 1]


def write(path, data, at=0):
    fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o644)
    os.pwrite(fd, data, at)
    os.fsync(fd)
    os.close(fd)


def text(name, size):
    line = f"{name} ".encode()
    return (line * (size // len(line) + 1))[:size]


def times(root, seconds):
    os.mkdir(root + "/times")
    for s in seconds:
        path = f"{root}/times/{s}"
        write(path, b"x")
        os.utime(path, ns=(s * S, s * S + 999_999_999 if s != seconds[-1] else s * S))


def links(root, *lengths):
    os.mkdir(root + "/links")
    os.symlink(b"caf\xe9/\xff", root + "/links/latin1")
    for n in lengths:
        os.symlink(text("target", n), f"{root}/links/{n}")


def ext4(root, remount):
    times(root, EDGES)
    links(root, 59, 60, 61, 700)
    os.mkdir(root + "/inline")
    for size in (59, 60, 61, 120, 150):
        write(f"{root}/inline/file{size}", text(f"inline{size}", size))
    for count in (2, 4, 9):                 # in i_block alone, then in the rest of the inode too
        os.mkdir(f"{root}/inline/dir{count}")
        for n in range(count):
            write(f"{root}/inline/dir{count}/n{n}", text(f"n{n}", 10))
    for name in ("n0", "n5", "n8"):         # an entry's room given to the one before it
        os.unlink(f"{root}/inline/dir9/{name}")
    # a hole, then blocks preallocated and not written, then data
    path = root + "/hole-prealloc-data"
    write(path, text("start", 1024))
    fd = os.open(path, os.O_WRONLY)
    os.posix_fallocate(fd, 8 * 1024, 4 * 1024)
    os.close(fd)
    write(path, text("end", 1024), 20 * 1024)
    write(root + "/before", b"b")
    # a folder of one block whose last entry is 12 bytes, at the block's very end
    os.mkdir(root + "/full")
    write(root + "/full/abcdefgh", b"")     # 16 bytes; 12 + 12 + 16 + 82 * 12 = 1024
    for n in range(82):
        write(f"{root}/full/{n:02}", b"")


def ext4_deleted(root, remount):
    os.mkdir(root + "/d")
    for n in range(4):
        write(f"{root}/d/kept{n}.txt", text(f"kept{n}", 3000))
        write(f"{root}/d/gone{n}.txt", text(f"gone{n}", 3000))
        os.utime(f"{root}/d/gone{n}.txt", ns=((1_600_000_000 + n) * S, (1_500_000_000 + n) * S))
    remount()
    for n in range(4):
        os.unlink(f"{root}/d/gone{n}.txt")


def ext4_reused(root, remount):
    """Inode numbers and blocks used again: what the journal says of the first file is not the last one's."""
    def later():                            # a deletion time is in whole seconds: a minute between the steps
        remount()
        time.clock_settime_ns(time.CLOCK_REALTIME, time.time_ns() + 60 * S)

    fd = os.open(root + "/fill", os.O_CREAT | os.O_WRONLY)      # little room, so that freed blocks are used again
    os.posix_fallocate(fd, 0, 5 << 20)
    os.close(fd)
    os.mkdir(root + "/one")
    write(root + "/one/in-one.txt", text("in-one", 3000))
    os.mkdir(root + "/kept")
    write(root + "/kept/lost.bin", text("lost", 40_000))
    write(root + "/kept/old-name.txt", text("old", 2000))
    write(root + "/kept/grows.bin", text("grows", 1024))
    os.symlink("the/target", root + "/kept/link")
    os.mkdir(root + "/kept/folder")
    write(root + "/kept/folder/x", b"")
    os.symlink(text("long", 200), root + "/kept/long-link")
    later()
    for n in range(1, 8):                                       # its list of blocks no longer fits in the inode
        write(root + "/kept/grows.bin", text(f"grows{n}", 1024), n * 2048)
    later()
    os.unlink(root + "/one/in-one.txt")
    os.rmdir(root + "/one")
    os.unlink(root + "/kept/old-name.txt")
    later()
    os.mkdir(root + "/two")                                     # the inode and block of /one
    write(root + "/two/in-two.txt", text("in-two", 3000))
    later()
    os.rename(root + "/kept/folder/x", root + "/kept/folder/y") # its own block logged after the one that names it
    later()
    path = root + "/kept/never-logged.txt"                      # an inode used again, made and deleted in one commit
    with open(path, "wb") as f:
        f.write(b"x")
    os.unlink(path)
    os.unlink(root + "/kept/lost.bin")
    os.unlink(root + "/kept/link")
    os.unlink(root + "/kept/long-link")
    os.unlink(root + "/kept/grows.bin")
    os.unlink(root + "/kept/folder/y")
    os.rmdir(root + "/kept/folder")
    later()
    fd = os.open(root + "/kept/taker.bin", os.O_CREAT | os.O_WRONLY)    # every free block, "lost"'s too
    try:
        while True:
            os.write(fd, text("taker", 1 << 14))
    except OSError:
        pass
    os.fsync(fd)
    os.close(fd)
    later()
    os.unlink(root + "/kept/taker.bin")
    os.unlink(root + "/two/in-two.txt")
    os.rmdir(root + "/two")


def ext4_metadata(root, remount):
    """A deleted file's blocks used for other files' attributes since, which are gone too."""
    for n in range(8):
        write(f"{root}/kept{n}", b"")
    write(root + "/victim", text("victim", 8000))
    fd = os.open(root + "/fill", os.O_CREAT | os.O_WRONLY)      # no room, so that freed blocks are used again
    try:
        while True:
            os.write(fd, bytes(1 << 10))
    except OSError:
        pass
    os.close(fd)
    remount()
    os.unlink(root + "/victim")
    remount()
    for n in range(8):                                          # a block each: too long for the inode, all different
        os.setxattr(f"{root}/kept{n}", "user.long", text(f"value{n}", 900))
    remount()
    for n in range(8):
        os.removexattr(f"{root}/kept{n}", "user.long")


def ext4_journaled(root, remount):
    """Data that only the journal has (chattr +j, as data=journal does for every file), and a file in blocks that were
    folders', whose copies in the journal are not its data."""
    for n in range(20):
        os.mkdir(f"{root}/folder{n}")
    remount()
    for n in range(20):
        os.rmdir(f"{root}/folder{n}")
    remount()
    with open(root + "/taker.bin", "wb") as f:
        try:
            while True:
                f.write(text("taker", 1 << 14))
                f.flush()
        except OSError:
            pass
    os.sync()
    size = os.path.getsize(root + "/taker.bin")
    os.truncate(root + "/taker.bin", size - (64 << 10))
    os.sync()
    subprocess.run(["mount", "-o", "remount,nodelalloc", root], check=True)     # without which +j is not followed
    path = root + "/journaled.txt"
    write(path, b"")
    subprocess.run(["chattr", "+j", path], check=True)
    with open(path, "wb") as f:
        f.write(text("journaled", 5000))
    write(root + "/other", b"")                 # commits the journal, and journaled.txt is not written in place
    os.unlink(path)
    os.unlink(root + "/taker.bin")


def ext4_last_inode(root, remount):
    n = 0
    while True:                             # until there is no inode left: the last has the highest number
        try:
            write(f"{root}/f{n}", b"")
        except OSError:
            break
        n += 1


def ext4_bigalloc(root, remount):
    os.mkdir(root + "/d")
    for n in range(6):
        write(f"{root}/d/f{n}", text(f"f{n}", 3000 * (n + 1)))
    write(root + "/sparse", text("sparse", 5000), 100_000)
    remount()
    os.unlink(root + "/d/f3")


def xfs(root, remount):
    times(root, [s for s in EDGES if s <= (1 << 31) - 1])
    links(root, 60, 500, 1023)


def xfs_deleted(root, remount, grown=False):
    """Free inodes whose list of extents is not their last file's, or whose blocks held another file's data since."""
    os.mkdir(root + "/d")
    for name in ("spare", "first", "kept", "old"):
        write(f"{root}/d/{name}", text(name, 9000))
    for n in range(30):                             # a folder with blocks: it keeps names that were deleted
        write(f"{root}/d/more{n}", b"")
    if grown:
        write(root + "/d/grown", text("grown", 5000))
    remount()                                       # written in place
    os.unlink(root + "/d/spare")
    os.unlink(root + "/d/old")
    remount()                                       # their blocks are free now (XFS frees them after the unlink)
    fd = os.open(root + "/d/fill", os.O_CREAT | os.O_WRONLY)    # takes the inode of "spare", and every free block
    try:
        while True:
            os.write(fd, text("fill", 1 << 16))
    except OSError:
        pass
    os.fsync(fd)
    os.close(fd)
    os.unlink(root + "/d/fill")
    remount()
    os.unlink(root + "/d/first")
    write(root + "/d/second", text("second", 5000))     # the inode of "first" or "spare", other blocks
    os.sync()
    os.unlink(root + "/d/second")
    if grown:
        os.truncate(root + "/d/grown", 50_000)          # longer than its blocks
        os.sync()
        os.unlink(root + "/d/grown")


def xfs_folders(root, remount):
    """Folders renamed while files were in them: a file's path is its folder's at the time, not another of its names."""
    for folder in ("zold", "zold/in", "gone1"):
        os.mkdir(f"{root}/{folder}")
    for name in ("zold/moved", "zold/stays", "zold/in/deep", "gone1/x"):
        write(f"{root}/{name}", text(name, 3000))
    remount()
    write(root + "/other", b"other")                # the root is logged again, "zold" is not
    remount()
    os.rename(root + "/zold/moved", root + "/moved")
    remount()
    os.rename(root + "/zold", root + "/new")
    os.rename(root + "/gone1", root + "/gone2")
    remount()
    write(root + "/new/late", text("late", 3000))
    remount()
    os.rename(root + "/new", root + "/aend")
    remount()
    for name in ("aend/stays", "aend/late", "aend/in/deep", "moved", "gone2/x"):
        os.unlink(f"{root}/{name}")
    os.rmdir(root + "/gone2")
    remount()


def xfs_log(root, remount):
    """What the log cannot say of a deleted file, and where a name or a block in it is another file's."""
    os.mkdir(root + "/d")
    for n in range(40):                             # a folder with a block: it keeps names that were deleted
        write(f"{root}/d/a longer name {n}", b"")
    remount()
    for n in (12, 14, 13):                          # the last joins the two free regions: its own entry is not marked
        os.unlink(f"{root}/d/a longer name {n}")
        remount()
    for n in range(3):                              # they take the three inodes
        write(f"{root}/later{n}", b"later")
    remount()
    os.unlink(root + "/d/a longer name 15")         # and the block is logged again
    remount()
    write(root + "/grown", text("grown", 9000))
    fd = os.open(root + "/grown", os.O_WRONLY | os.O_APPEND)
    os.fsync(fd)
    os.write(fd, text("more", 9000))
    os.close(fd)
    os.unlink(root + "/grown")                      # its last copy with data has 9,000 bytes
    remount()
    write(root + "/first", text("first", 9000))
    write(root + "/victim", text("victim", 9000))
    remount()
    os.unlink(root + "/victim")
    remount()
    for n in range(20, 40):                         # attributes in a block each, on the blocks of "victim" too
        os.setxattr(f"{root}/d/a longer name {n}", "user.long", text("value", 900))
    remount()
    for n in range(20, 40):
        os.removexattr(f"{root}/d/a longer name {n}", "user.long")
    remount()
    os.unlink(root + "/first")
    remount()
    fd = os.open(root + "/second", os.O_CREAT | os.O_WRONLY | os.O_DIRECT)     # on the blocks of "first"
    data = mmap.mmap(-1, 9216)
    data.write(text("second", 9216))
    os.write(fd, data)
    os.close(fd)
    os.unlink(root + "/second")                     # nothing of its data in the log


def btrfs(root, remount):
    times(root, [-(1 << 40), *EDGES, 1 << 40])
    links(root, 60, 700)
    # a sector of inline data (compressed, so it fits), and the file made longer after it
    path = root + "/inline-then-hole"
    write(path, b"")
    subprocess.run(["btrfs", "property", "set", path, "compression", "zlib"], check=True)
    write(path, text("inline", 4096))
    remount()
    os.truncate(root + "/inline-then-hole", 12_288)
    sub = lambda *a: subprocess.run(["btrfs", "subvolume", *a], check=True, stdout=subprocess.DEVNULL)  # noqa: E731
    sub("create", root + "/outer")
    write(root + "/outer/o.txt", b"outer")
    sub("create", root + "/outer/nested")
    write(root + "/outer/nested/n.txt", b"nested")
    os.sync()
    sub("snapshot", root + "/outer", root + "/snap")    # Linux shows an empty folder at /snap/nested
    sub("create", root + "/holder")
    write(root + "/holder/before.txt", b"before")
    sub("create", root + "/holder/gone")
    write(root + "/holder/after.txt", b"after")
    sub("snapshot", root + "/holder", root + "/keeps")
    sub("delete", "--commit-after", root + "/holder/gone")      # /keeps/gone then names a subvolume that is no more
    subprocess.run(["btrfs", "subvolume", "sync", root], check=True, stdout=subprocess.DEVNULL)


def remove(root, *names):
    for name in names:
        os.unlink(f"{root}/{name}")
    os.sync()


def reiserfs_reused(root, remount):
    write(root + "/a1", b"A" * 12_288)
    write(root + "/a2", b"C" * 40_960)
    os.sync()
    remove(root, "a1", "a2")
    write(root + "/b", b"B" * 53_248)       # in the blocks of both
    os.sync()
    remove(root, "b")


def reiserfs_holes(root, remount):
    write(root + "/holes", b"first", 0)
    write(root + "/holes", b"last" * 1024, 81_920)
    os.sync()
    remove(root, "holes")


def reiserfs_moved(root, remount):
    for n in range(40):                     # small files, held in the leaves: each new one moves parts of others along
        write(f"{root}/{n * 7 % 40:02}", text(f"small{n * 7 % 40}", 1000 + 90 * (n * 7 % 40)))
        os.sync()
    for start in (1, 0, 2):
        remove(root, *(f"{n:02}" for n in range(start, 40, 4 if start != 1 else 2)))


def reiserfs_cut(root, remount):
    write(root + "/before", b"before")
    write(root + "/gone", b"gone")
    remount()                               # all of it in place
    write(root + "/after", text("after", 5000))         # its fsync writes the journal; in place only later
    write(root + "/small", text("small", 300))
    os.unlink(root + "/gone")
    write(root + "/small", text("small", 300))


def reiserfs_numbers(root, remount):
    os.mkdir(root + "/kept")
    os.mkdir(root + "/old")
    for n in range(4):
        write(f"{root}/old/a{n}", text(f"a{n}", 300))
        write(f"{root}/kept/k{n}", text(f"k{n}", 300))
    os.sync()
    remove(root, *(f"old/a{n}" for n in range(4)))
    os.rmdir(root + "/old")
    os.sync()
    os.mkdir(root + "/new")                 # given the key of /old
    os.sync()
    remove(root, *(f"kept/k{n}" for n in range(4)))


def f2fs_reused(root, remount):
    for n in range(8):
        write(f"{root}/old{n}", text(f"old{n}", 1 << 20))
    os.sync()
    remove(root, *(f"old{n}" for n in range(8)))
    for n in range(40):                     # round the volume's log and over the old ones, each deleted again
        write(f"{root}/new{n}", text(f"new{n}", 1 << 20))
        os.sync()
        remove(root, f"new{n}")
    write(root + "/last", text("last", 300_000))
    os.sync()
    remove(root, "last")


def f2fs_copies(root, remount):
    for version in range(1, 9):
        for name in "abcdefgh":
            write(f"{root}/{name}", text(f"{name}{version}", 6000 * version))
        os.sync()
    remove(root, *"abcdefgh")


def lines(size):
    return b"".join(b"line %07d\n" % n for n in range(size // 13 + 1))[:size]


def f2fs_compressed(root, remount):
    write(root + "/big.txt", lines(20 << 20))       # through both direct nodes into an indirect one


def f2fs_discarded(root, remount):
    os.mkdir(root + "/packed")
    subprocess.run(["chattr", "+c", root + "/packed"], check=True)
    write(root + "/packed/lines", lines(200_000))
    write(root + "/lines", lines(60_000))
    write(root + "/tiny", b"tiny")                      # in its inode
    os.sync()
    remove(root, "packed/lines", "lines", "tiny")       # unmounting discards their blocks


def f2fs(root, remount):
    times(root, EDGES)
    links(root, 60, 700)
    write(root + "/half", b"x")
    os.utime(root + "/half", ns=(S // 2, S // 2))


def f2fs_synced(root, remount):
    write(root + "/before", b"before")
    write(root + "/changed", b"one")
    os.sync()                               # the checkpoint
    write(root + "/changed", b"two and more")
    write(root + "/after", text("after", 5000))
    fd = os.open(root + "/not synced", os.O_CREAT | os.O_WRONLY)
    os.close(fd)


def reiserfs(root, remount):
    links(root, 60, 700)


def erofs(root, remount):
    times(root, EDGES)
    links(root, 60, 700)


def erofs_compressed(root, remount):
    write(root + "/a", lines(180_000))


def jffs2(root, remount):
    chance = random.Random(1)
    os.mkdir(root + "/d")
    write(root + "/d/a", b"a")
    write(root + "/gone", text("gone", 9000))
    write(root + "/twice", text("first", 5000))
    os.symlink("there", root + "/gonelink")
    os.setxattr(root + "/twice", "user.kept", b"kept")
    os.setxattr(root + "/twice", "user.gone", b"gone")
    os.sync()
    time.sleep(3)
    remove(root, "d/a", "gone", "gonelink")
    os.removexattr(root + "/twice", "user.gone")
    write(root + "/twice", text("again", 5000))
    write(root + "/d/b", b"b")
    write(root + "/filler", chance.randbytes(140_000))      # so the first block is full: its marker is obsolete
    remount()


JFFS2 = ["python3", "-c", filesystems.ERASE]
INODE = ["-b", "1024", "-I", "256", "-E", "lazy_itable_init=0,nodiscard,hash_seed=11111111-2222-4333-a444-555555555555"]
def cut_off(root, remount):
    """Changes that are only in the log when the plug is pulled: a file deleted, one renamed, one written over at the
    same size, one made; the last fsync puts them in the log, and nothing writes them in place."""
    os.mkdir(root + "/d")
    for name in ("deleted", "renamed", "written", "kept"):
        write(f"{root}/d/{name}.txt", text(name, 3000))
    remount()
    os.unlink(root + "/d/deleted.txt")
    os.rename(root + "/d/renamed.txt", root + "/d/new name.txt")
    with open(root + "/d/written.txt", "r+b") as f:      # no fsync of its own: with data=journal that writes it in place
        f.write(text("over", 3000))
    write(root + "/d/made.txt", text("made", 3000))
    fd = os.open(root + "/d", os.O_RDONLY)
    os.fsync(fd)
    os.close(fd)


def cut_off_fast(root, remount):
    """The same for ext4's fast commits, which an fsync of one file writes: a whole transaction, then files made."""
    os.mkdir(root + "/d")
    write(root + "/d/kept.txt", text("kept", 3000))
    os.sync()
    for n in range(3):
        write(f"{root}/d/made{n}.txt", text(f"made{n}", 3000))


def overlay(root, remount):
    """The layers of an overlayfs with metacopy and redirect_dir on, as Linux left them, and files with its mark made by hand."""
    def data(path, size):
        write(root + path, text(path, size))

    for folder in ("lower", "lower/dir", "lower/replaced", "upper", "work", "hand"):
        os.mkdir(f"{root}/{folder}")
    for name, size in (("mode.txt", 60_000), ("owner.txt", 9000), ("moved.txt", 9000), ("written.txt", 9000), ("gone.txt", 100),
                       ("small.txt", 40), ("dir/in.txt", 100), ("replaced/old.txt", 100), ("same.txt", 100)):
        data("/lower/" + name, size)
    write(root + "/lower/hole.bin", b"")
    os.truncate(root + "/lower/hole.bin", 50_000)
    subprocess.run(["modprobe", "overlay"], check=True)
    top = "/tmp/overlay"
    os.makedirs(top, exist_ok=True)
    subprocess.run(["mount", "-t", "overlay", "overlay", "-o", "metacopy=on,redirect_dir=on,index=off,xino=off,"
                    f"lowerdir={root}/lower,upperdir={root}/upper,workdir={root}/work", top], check=True)
    for name in ("mode.txt", "small.txt", "hole.bin"):
        os.chmod(f"{top}/{name}", 0o600)
    os.chown(top + "/owner.txt", 1000, 1000)
    os.rename(top + "/moved.txt", top + "/renamed.txt")
    write(top + "/written.txt", b"changed", 100)
    write(top + "/added.txt", text("added", 100))
    os.unlink(top + "/gone.txt")
    os.rename(top + "/dir", top + "/dir2")
    remove(top, "replaced/old.txt")
    os.rmdir(top + "/replaced")
    os.mkdir(top + "/replaced")
    write(top + "/replaced/new.txt", text("new", 100))
    subprocess.run(["umount", top], check=True)
    trusted, user = "trusted.overlay.metacopy", "user.overlay.metacopy"
    for name, mark in (("plain", None), ("user", user), ("nested", "trusted.overlay.overlay.metacopy"), ("lookalike", "user.overlay.metacopy2"),
                       ("reserved", trusted), ("whole", trusted), ("tail", trusted), ("inline", trusted), ("empty", trusted)):
        path = f"{root}/hand/{name}"
        write(path, {"whole": text("whole", 20_000), "inline": text("inline", 40)}.get(name, b""))
        if name == "reserved":
            fd = os.open(path, os.O_WRONLY)
            os.posix_fallocate(fd, 0, 20_000)
            os.close(fd)
        elif name not in ("whole", "inline", "empty"):
            os.truncate(path, 20_000)
        if name == "tail":
            write(path, b"the end", 19_993)
        if mark:
            os.setxattr(path, mark, b"")


def xfs_half_set(root, remount):
    """Files that are one hole, and a system that stops while it sets a large attribute of one: XFS writes the attribute's
    name, marked as not whole, then its value in blocks of its own, then takes the mark away, each in the log by itself. The file system is
    shut down in between, its log written first, and mounted again: tried until the mark is there to stay."""
    with open("/proc/self/mounts", encoding="utf-8") as mounts:
        device = next(line.split()[0] for line in mounts if line.split()[1] == root)
    for name in ("half", "whole"):
        write(f"{root}/{name}.bin", b"")
        os.truncate(f"{root}/{name}.bin", 50_000)
    os.setxattr(root + "/whole.bin", "user.large", b"w" * 60_000)
    path, chance = root + "/half.bin", random.Random(1)
    for _ in range(300):
        def setting():
            try:
                for n in range(1000):
                    os.setxattr(path, "user.large", bytes([n % 251]) * 60_000)
                    os.removexattr(path, "user.large")
            except OSError:                             # the file system is shut down
                pass
        os.sync()
        setter = threading.Thread(target=setting)
        setter.start()
        time.sleep(chance.uniform(0, .01))
        fd = os.open(root, os.O_RDONLY)
        fcntl.ioctl(fd, 0x8004587D, struct.pack("<I", 1))       # XFS_IOC_GOINGDOWN: the log is written, then nothing more
        os.close(fd)
        setter.join()
        remount()
        if not os.listxattr(path) and _half_set(device, os.stat(path).st_ino):
            return
        for name in os.listxattr(path):
            os.removexattr(path, name)
    raise RuntimeError("no attribute was left half set")


def _half_set(device, ino, block=1024):
    """Whether a leaf of inode `ino`'s attributes has an entry marked as not whole (XFS_ATTR_INCOMPLETE)."""
    with open(device, "rb") as fh:
        fcntl.ioctl(fh, 0x1261)                         # BLKFLSBUF: what is on the disk, not what was read before
        while leaf := fh.read(block):
            if leaf[8:10] == b"\x3b\xee" and leaf[48:56] == struct.pack(">Q", ino):
                count, = struct.unpack_from(">H", leaf, 56)
                if any(leaf[80 + 8 * i + 6] & 0x80 for i in range(min(count, (block - 80) // 8))):
                    return True
    return False


# recipes that end with the plug pulled, not an unmount; and those mounted with options of their own
CUT = {"xfs-cut", "xfs-cut-v4", "ext4-cut", "ext4-cut-fast"}
MOUNT = {"ext4-cut": "noatime,data=journal", "ext4-cut-fast": "noatime"}

RECIPES = {
    "ext4-cut": ("ext4", 8, ["mke2fs", "-F", "-q", "-t", "ext4", *INODE, "-O", "^resize_inode", "-J", "size=1", "-N",
                             "64"], cut_off),
    "ext4-cut-fast": ("ext4", 8, ["mke2fs", "-F", "-q", "-t", "ext4", *INODE, "-O", "^resize_inode,fast_commit", "-J",
                                  "size=2", "-N", "64"], cut_off_fast),
    "xfs-half-set": ("xfs", 24, ["mkfs.xfs", "-f", "-q", "-b", "size=1024", "-m", "crc=1,bigtime=1,rmapbt=0,reflink=0",
                                 "-d", "agcount=1"], xfs_half_set),
    "xfs-cut": ("xfs", 24, ["mkfs.xfs", "-f", "-q", "-b", "size=1024", "-m", "crc=1,bigtime=1,rmapbt=0,reflink=0",
                            "-d", "agcount=1"], cut_off),
    "xfs-cut-v4": ("xfs", 16, ["mkfs.xfs", "-f", "-q", "-b", "size=512", "-m", "crc=0,finobt=0", "-i",
                               "size=256,attr=2", "-n", "size=4096,ftype=1", "-d", "agcount=1", "-l", "size=4m"],
                   cut_off),
    "overlay-ext4": ("ext4", 8, ["mke2fs", "-F", "-q", "-t", "ext4", *INODE, "-O", "inline_data,^resize_inode", "-J", "size=1", "-N",
                                 "96"], overlay),
    "overlay-ext3": ("ext4", 8, ["mke2fs", "-F", "-q", "-t", "ext4", *INODE, "-O", "^extent,^64bit,^metadata_csum,^resize_inode", "-J",
                                 "size=1", "-N", "96"], overlay),
    "overlay-xfs": ("xfs", 24, ["mkfs.xfs", "-f", "-q", "-b", "size=1024", "-m", "crc=1,bigtime=1,rmapbt=0,reflink=0", "-i",
                                "nrext64=1", "-d", "agcount=1"], overlay),
    "overlay-xfs-v4": ("xfs", 16, ["mkfs.xfs", "-f", "-q", "-b", "size=512", "-m", "crc=0,finobt=0", "-i", "size=256,attr=2",
                                   "-n", "size=4096,ftype=1", "-d", "agcount=1", "-l", "size=4m"], overlay),
    "overlay-btrfs": ("btrfs", 32, ["mkfs.btrfs", "-q", "-f", "--mixed", "-n", "4096", "-s", "4096"], overlay),
    "overlay-btrfs-holes": ("btrfs", 32, ["mkfs.btrfs", "-q", "-f", "--mixed", "-n", "4096", "-s", "4096", "-O", "^no-holes"], overlay),
    "overlay-erofs": ("erofs", 1, ["mkfs.erofs", "--quiet", "--chunksize=4096"], overlay),
    "overlay-f2fs": ("f2fs", 48, ["mkfs.f2fs", "-f", "-q", "-O", "extra_attr,inode_crtime"], overlay),
    "ext4": ("ext4", 8, ["mke2fs", "-F", "-q", "-t", "ext4", *INODE, "-O", "inline_data,^metadata_csum,^dir_index,"
                         "^resize_inode", "-J", "size=1", "-N", "400"], ext4),
    "ext4-deleted": ("ext4", 8, ["mke2fs", "-F", "-q", "-t", "ext4", *INODE, "-O", "^resize_inode", "-J", "size=1", "-N",
                                 "64"], ext4_deleted),
    "ext4-reused": ("ext4", 8, ["mke2fs", "-F", "-q", "-t", "ext4", *INODE, "-O", "^resize_inode,^metadata_csum", "-J",
                                "size=1", "-N", "64"], ext4_reused),
    "ext4-reused-128": ("ext4", 8, ["mke2fs", "-F", "-q", "-t", "ext4", *INODE, "-I", "128", "-O",
                                    "^resize_inode,^metadata_csum", "-J", "size=1", "-N", "64"], ext4_reused),
    "ext4-journaled": ("ext4", 4, ["mke2fs", "-F", "-q", "-t", "ext4", *INODE, "-O", "^resize_inode", "-J", "size=1",
                                   "-N", "64"], ext4_journaled),
    "ext4-metadata": ("ext4", 8, ["mke2fs", "-F", "-q", "-t", "ext4", *INODE, "-O", "^resize_inode", "-J", "size=1", "-N",
                                  "64", "-m", "0"], ext4_metadata),
    "ext4-last-inode": ("ext4", 2, ["mke2fs", "-F", "-q", "-t", "ext4", *INODE, "-O", "^has_journal,^resize_inode",
                                    "-N", "32"], ext4_last_inode),
    "ext4-bigalloc": ("ext4", 8, ["mke2fs", "-F", "-q", "-t", "ext4", *INODE, "-O", "bigalloc,^resize_inode", "-C",
                                  "4096", "-J", "size=1", "-N", "64"], ext4_bigalloc),
    "xfs-v4": ("xfs", 16, ["mkfs.xfs", "-f", "-q", "-b", "size=512", "-m", "crc=0,finobt=0", "-i", "size=256,attr=2", "-n", "size=4096,ftype=1", "-d", "agcount=1", "-l",
                           "size=4m"], xfs),
    "xfs-v5": ("xfs", 24, ["mkfs.xfs", "-f", "-q", "-b", "size=1024", "-m", "crc=1,bigtime=0,rmapbt=0,reflink=0",
                           "-d", "agcount=1"], xfs),
    "xfs-folders": ("xfs", 24, ["mkfs.xfs", "-f", "-q", "-b", "size=1024", "-m", "crc=1,bigtime=1,rmapbt=0,reflink=0",
                                "-d", "agcount=1"], xfs_folders),
    "xfs-folders-v4": ("xfs", 16, ["mkfs.xfs", "-f", "-q", "-b", "size=512", "-m", "crc=0,finobt=0", "-i",
                                   "size=256,attr=2", "-n", "size=4096,ftype=1", "-d", "agcount=1", "-l", "size=4m"],
                       xfs_folders),
    "xfs-deleted": ("xfs", 24, ["mkfs.xfs", "-f", "-q", "-b", "size=1024", "-m", "crc=1,bigtime=1,rmapbt=0,reflink=0",
                                "-d", "agcount=1"], xfs_deleted),
    "xfs-grown": ("xfs", 24, ["mkfs.xfs", "-f", "-q", "-b", "size=1024", "-m", "crc=1,bigtime=1,rmapbt=0,reflink=0",
                              "-d", "agcount=1"], lambda root, remount: xfs_deleted(root, remount, grown=True)),
    "f2fs-reused": ("f2fs", 48, ["mkfs.f2fs", "-f", "-q", "-O", "extra_attr,inode_crtime"], f2fs_reused, "nodiscard"),
    "f2fs-copies": ("f2fs", 48, ["mkfs.f2fs", "-f", "-q", "-O", "extra_attr,inode_crtime"], f2fs_copies, "nodiscard"),
    "reiserfs-reused": ("reiserfs", 16, ["mkreiserfs", "-q", "-f", "-s", "1024"], reiserfs_reused),
    "f2fs-compressed": ("f2fs", 64, ["mkfs.f2fs", "-f", "-q", "-O", "extra_attr,compression"], f2fs_compressed,
                        "compress_algorithm=lz4,compress_log_size=2,compress_extension=*"),
    "f2fs-discarded": ("f2fs", 48, ["mkfs.f2fs", "-f", "-q", "-O", "extra_attr,inode_crtime,compression"], f2fs_discarded,
                       "discard,compress_algorithm=lz4"),
    "f2fs": ("f2fs", 48, ["mkfs.f2fs", "-f", "-q", "-O", "extra_attr,inode_crtime"], f2fs),
    "f2fs-synced": ("f2fs", 48, ["mkfs.f2fs", "-f", "-q", "-O", "extra_attr,inode_crtime"], f2fs_synced, "cut"),
    "f2fs-large-nat": ("f2fs", 48, ["mkfs.f2fs", "-f", "-q", "-i"], lambda root, remount: write(root + "/a", b"hi")),
    "reiserfs": ("reiserfs", 16, ["mkreiserfs", "-q", "-f", "-s", "1024"], reiserfs),
    "erofs": ("erofs", 1, ["mkfs.erofs", "--quiet", "-E", "force-inode-extended"], erofs),
    "erofs-1k-lz4": ("erofs", 1, ["mkfs.erofs", "--quiet", "-b", "1024", "-z", "lz4", "-E", "legacy-compress"],
                     erofs_compressed),
    "erofs-2k-lz4": ("erofs", 1, ["mkfs.erofs", "--quiet", "-b", "2048", "-z", "lz4", "-E", "legacy-compress"],
                     erofs_compressed),
    "erofs-512-deflate": ("erofs", 1, ["mkfs.erofs", "--quiet", "-b", "512", "-z", "deflate", "-E", "legacy-compress"],
                          erofs_compressed),
    "jffs2": ("jffs2", 2, JFFS2, jffs2),
    "reiserfs-numbers": ("reiserfs", 16, ["mkreiserfs", "-q", "-f", "-s", "1024"], reiserfs_numbers),
    "reiserfs-holes": ("reiserfs", 16, ["mkreiserfs", "-q", "-f", "-s", "1024"], reiserfs_holes),
    "reiserfs-moved": ("reiserfs", 16, ["mkreiserfs", "-q", "-f", "-s", "1024"], reiserfs_moved),
    "reiserfs-cut": ("reiserfs", 16, ["mkreiserfs", "-q", "-f", "-s", "1024"], reiserfs_cut, "cut"),
    "xfs-log": ("xfs", 24, ["mkfs.xfs", "-f", "-q", "-b", "size=1024", "-m", "crc=1,bigtime=1,rmapbt=0,reflink=0",
                            "-d", "agcount=1"], xfs_log),
    "btrfs": ("btrfs", 32, ["mkfs.btrfs", "-q", "-f", "--mixed", "-n", "4096", "-s", "4096"], btrfs),
}
