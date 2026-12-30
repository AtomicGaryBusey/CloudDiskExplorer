"""tests/fixtures/xfs-named-by-two.img.xz: two deleted files that name the same blocks, and no log that tells of either.

Run as root on Linux: python3 make-xfs-named-by-two.py OUT.img (then xz -9e). Every sector says whose it is. Six files
are made and deleted while nothing else on the volume is free; a seventh takes one's inode and the blocks of others, and
is deleted too. The attributes of a live file, changed over and over, then push all of that out of the log.
"""
import os
import subprocess
import sys
import tempfile

out = sys.argv[1]
with open(out, "wb") as f:
    f.truncate(48 << 20)
subprocess.run(["mkfs.xfs", "--unsupported", "-q", "-f", "-b", "size=1024", "-d", "agcount=2", "-l", "size=8m", out], check=True)
at = tempfile.mkdtemp()
subprocess.run(["mount", "-o", "loop", out, at], check=True)


def write(name, sectors):
    with open(f"{at}/{name}", "wb") as f:
        f.write(b"".join((b"%s:%06d;" % (name.encode(), i)).ljust(512, b".") for i in range(sectors)))
        os.fsync(f.fileno())


def settle():
    """Every inode to its place on the volume."""
    for way in "-f", "-u":
        subprocess.run(["fsfreeze", way, at], check=True)


for i in range(6):
    write(f"old{i}", 80)
write("live", 8)
settle()
stat = os.statvfs(at)
subprocess.run(["fallocate", "-l", str((stat.f_bavail - 300) * stat.f_frsize), f"{at}/fill"], check=True)
write("rest", 2 * (os.statvfs(at).f_bavail - 20))
settle()
for i in range(6):
    os.unlink(f"{at}/old{i}")
settle()
write("new", 200)
settle()
os.unlink(f"{at}/new")
settle()
with open(f"{at}/live", "ab") as f:
    for i in range(6000):
        os.setxattr(f.fileno(), b"user.a%d" % (i % 3), bytes([65 + i % 26]) * 700)
        os.fsync(f.fileno())
subprocess.run(["umount", at], check=True)
os.rmdir(at)
