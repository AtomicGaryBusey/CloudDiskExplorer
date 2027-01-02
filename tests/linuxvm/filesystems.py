"""What each file system needs: how to make it (random mkfs options from the case's seed), how to mount it, and what
the operations may use on it. Read by the guest (which makes and mounts) and by the host (which compares).

To add one, add a class here and its name to FILESYSTEMS; README.md says what each field is for."""

from __future__ import annotations

ALL = {"link", "symlink", "special", "xattr", "acl", "sparse", "punch", "falloc", "collapse", "exchange", "chown",
       "chmod", "times"}


class FileSystem:
    name = ""
    module = None               # the kernel module to load
    kernel_type = ""            # mount -t
    size_mb = (64, 192)
    caps = ALL
    name_max = 255              # bytes in a name
    bad_names = True            # names that are not UTF-8 are allowed
    mount = [""]                # mount options for the writing, one picked for each mount
    view = "ro"                 # options for the read-only view of a file system unmounted cleanly
    raw_view = "ro"             # ... of one cut off: the volume as it lies, with no journal or log replayed
    replays = True              # a cut file system is also viewed after its log is replayed (on a copy)
    times = (-(1 << 31), (1 << 31) - 1)     # the seconds utime may be given
    can_cut = True              # a case may end with the disk as it lies, while mounted
    from_directory = False      # a read-only image made from a directory (make() is given it): squashfs, erofs
    hidden = ()                 # folders Linux hides and cdexp lists on purpose: left out of the comparison
    analysis = None             # cdexp's own deleted-file analysis for it (host side: compare.py's DELETED)

    def make(self, rng, device: str, source: str | None = None):
        """(commands to run in order, facts about the choice that the host may need)."""
        raise NotImplementedError

    def device(self, disk: str, run) -> str:
        """The thing to mount for a case's disk: the disk itself, or an MTD device made over it."""
        return disk

    def release(self, disk: str, run) -> None:
        """Undo device()."""


def uuid_of(rng) -> str:
    h = f"{rng.getrandbits(128):032x}"
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:]}"


class Ext(FileSystem):
    analysis = "ext-deleted"
    raw_view = "ro,noload"

    def make(self, rng, device, source=None):
        v = self.name
        block = rng.choice([1024, 1024, 2048, 4096, 4096])
        inode = rng.choice([128, 256, 256, 256, 512, 1024] if v == "ext4" else [128, 256, 256, 512])
        inode = min(inode, block)
        on, extended = [], [f"hash_seed={uuid_of(rng)}", "nodiscard", f"lazy_itable_init={rng.choice([0, 1])}"]
        cluster = []
        if v == "ext4":
            for feature, chance in (("extent", .85), ("64bit", .7), ("metadata_csum", .7), ("inline_data", .5),
                                    ("flex_bg", .8), ("dir_index", .85), ("has_journal", .85), ("ea_inode", .2),
                                    ("large_dir", .2), ("sparse_super2", .15), ("huge_file", .8), ("dir_nlink", .8),
                                    ("uninit_bg", .3), ("project", .1), ("fast_commit", .15), ("metadata_csum_seed", .2),
                                    ("orphan_file", .3), ("extra_isize", .8), ("filetype", .9)):
                on.append(feature if rng.random() < chance else "^" + feature)
            have = {f for f in on if f[0] != "^"}

            def drop(*features):
                for f in features:
                    if f in have:
                        on[on.index(f)] = "^" + f
                        have.discard(f)
            if inode == 128:
                drop("inline_data", "project", "extra_isize", "ea_inode")
            if "extra_isize" not in have:
                drop("inline_data", "project")
            if "metadata_csum" in have:
                drop("uninit_bg")
            else:
                drop("metadata_csum_seed", "orphan_file")
            if "has_journal" not in have:
                drop("fast_commit", "orphan_file")
            if "extent" not in have:
                drop("64bit")
            if rng.random() < .15:
                drop("sparse_super2")
                on += ["meta_bg", "^resize_inode"]
            if "extent" in have and rng.random() < .15:
                on.append("bigalloc")
                cluster = ["-C", str(block * rng.choice([2, 4, 16]))]
            if "filetype" in have and rng.random() < .1 and "large_dir" not in have:
                on.append("casefold")
                extended.append("encoding=utf8")
        elif rng.random() < .2:
            on.append("^dir_index")
        if rng.random() < .3:
            extended.append(f"packed_meta_blocks={rng.choice([0, 1])}")
        command = [f"mke2fs", "-F", "-q", "-t", v, "-b", str(block), "-I", str(inode), "-U", uuid_of(rng),
                   "-E", ",".join(extended), "-m", str(rng.choice([0, 5])), *cluster]
        if on:
            command += ["-O", ",".join(on)]
        if rng.random() < .3:
            command += ["-g", str(8 * rng.choice([64, 128, 256]) if not cluster else 8 * block)] if not cluster else []
        if rng.random() < .3:
            command += ["-N", str(rng.choice([256, 1024, 5000]))]
        if v != "ext2" and "^has_journal" not in on:
            command += ["-J", f"size={rng.choice([4, 4, 8, 16])}"]
        command.append(device)
        old = inode == 128 or "^extra_isize" in on
        self.times = (-(1 << 31), (1 << 31) - 1) if old else (-(1 << 31), (1 << 34) - (1 << 31) - 1)
        self.mount = ["noatime", "relatime", "strictatime", "noatime,nodiscard"]
        if v != "ext2" and "^has_journal" not in on:
            self.mount += ["noatime,data=journal", "noatime,data=writeback", "noatime,commit=1"]
        return [command], {"block": block, "inode": inode, "journal": v != "ext2" and "^has_journal" not in on,
                           "inline": "inline_data" in on}


class Ext2(Ext):
    name = kernel_type = "ext2"
    replays = False
    raw_view = "ro"             # it has no journal, and Linux refuses noload for it
    caps = ALL - {"falloc", "punch", "collapse"}
    # ext2 and ext3 are mounted by the ext4 driver, as every current distribution does


class Ext3(Ext):
    name = kernel_type = "ext3"
    caps = ALL - {"falloc", "collapse"}


class Ext4(Ext):
    name = kernel_type = "ext4"
    caps = ALL


class Xfs(FileSystem):
    name = kernel_type = "xfs"
    module = "xfs"
    size_mb = (64, 256)
    caps = ALL | {"reflink"}
    raw_view = "ro,norecovery"
    analysis = "xfs-deleted"
    # mkfs.xfs refuses less than 300 MB unless its own test suite runs it, which it takes these to mean
    environment = {"TEST_DIR": "/tmp", "TEST_DEV": "/dev/null", "QA_CHECK_FS": "1"}

    def make(self, rng, device, source=None):
        v5 = rng.random() < .85
        block = rng.choice([1024, 2048, 4096, 4096, 4096]) if v5 else rng.choice([512, 1024, 4096, 4096])
        inode = rng.choice([512, 512, 1024, 2048] if v5 else [256, 512, 1024])
        inode = min(inode, max(block // 2, 256))
        if v5 and inode < 512:
            inode = 512
            block = max(block, 1024)
        flags = rng.random
        meta = [f"crc={int(v5)}", f"uuid={uuid_of(rng)}"]
        reflink = False
        node = [f"size={inode}"]
        if v5:
            reflink = flags() < .7
            meta += [f"finobt={int(flags() < .8)}", f"rmapbt={int(flags() < .5)}", f"reflink={int(reflink)}",
                     f"bigtime={int(flags() < .7)}"]
            finobt = "finobt=1" in meta
            meta.append(f"inobtcount={int(finobt and flags() < .7)}")
            node += [f"sparse={int(flags() < .7)}", f"nrext64={int(flags() < .3)}"]
        else:
            meta.append("finobt=0")
            node += [f"attr={2}", "projid32bit=1"]
        bigtime = "bigtime=1" in meta
        self.caps = ALL | {"reflink"} if reflink else ALL
        self.times = (-(1 << 31), 16299260424 if bigtime else (1 << 31) - 1)
        directory = rng.choice([d for d in (4096, 4096, 8192, 16384, 65536) if d >= block])
        command = ["mkfs.xfs", "-f", "-q", "-K", "-b", f"size={block}", "-m", ",".join(meta), "-i", ",".join(node),
                   "-n", f"size={directory}" + ("" if v5 else f",ftype={int(flags() < .5)}"),
                   "-d", f"agcount={rng.choice([1, 2, 4, 4, 7])}", device]
        self.mount = ["noatime", "relatime", "noatime,allocsize=64k", "noatime,inode64", "noatime,inode32",
                      "noatime,wsync"]
        return [command], {"block": block, "inode": inode, "v5": v5, "reflink": reflink}


class XfsLog(Xfs):
    """XFS version 5 with a log small enough to go round, in every record size and sector size, so that part of what it
    holds is in place already."""
    name = "xfs-log"

    def make(self, rng, device, source=None):
        [command], facts = super().make(rng, device, source)
        while not facts["v5"]:
            [command], facts = super().make(rng, device, source)
        log = f"size={rng.choice([2, 3, 4, 6, 8, 12, 16])}m"
        unit = rng.choice([0, 0, 16, 32, 64, 128, 256])
        log += f",su={unit}k" if unit and unit << 10 >= facts["block"] else ""
        command[-1:] = ["-l", log, *rng.choice([[], [], ["-s", "size=4096"]] if facts["block"] >= 4096 else [[]]), device]
        self.mount = [f"{m},logbsize={rng.choice([32, 64, 128, 256]) if unit < 256 else 256}k" for m in self.mount]
        return [command], {**facts, "log": log}


class Btrfs(FileSystem):
    name = kernel_type = "btrfs"
    module = "btrfs"
    size_mb = (128, 320)
    caps = ALL - {"collapse"} | {"reflink", "subvolume", "compress"}
    raw_view = "ro,rescue=nologreplay"
    times = (-(1 << 40), 1 << 40)

    def make(self, rng, device, source=None):
        mixed = rng.random() < .2
        node = 4096 if mixed else rng.choice([4096, 16384, 16384, 32768, 65536])
        features = ["^no-holes"] if rng.random() < .3 else []
        if rng.random() < .3:
            features.append("^extref" if rng.random() < .2 else "extref")
        if rng.random() < .25 and "^no-holes" not in features:
            features.append("block-group-tree")
        command = ["mkfs.btrfs", "-f", "-q", "-K", "-U", uuid_of(rng), "-s", "4096", "-n", str(node),
                   "--csum", rng.choice(["crc32c", "crc32c", "xxhash", "sha256", "blake2"])]
        if mixed:
            profile = rng.choice(["single", "dup"])
            command += ["-M", "-m", profile, "-d", profile]
        else:
            command += ["-m", rng.choice(["single", "dup", "dup"]), "-d", rng.choice(["single", "single", "dup"])]
        if features:
            command += ["-O", ",".join(features)]
        self.mount = ["noatime", "relatime", "noatime,compress=zlib", "noatime,compress-force=zstd",
                      "noatime,compress-force=lzo", "noatime,compress=zstd:3", "noatime,nodatacow",
                      "noatime,max_inline=0", "noatime,autodefrag", "noatime,compress-force=zlib:9"]
        self.mount = [m + ",subvolid=5" for m in self.mount]    # the operations' paths are the top level's
        return [[*command, device]], {"node": node, "mixed": mixed}


class Squashfs(FileSystem):
    """The example of an image made from a directory."""
    name = kernel_type = "squashfs"
    from_directory = True
    replays = False
    times = (0, (1 << 32) - 1)

    def make(self, rng, device, source=None):
        command = ["mksquashfs", source, device, "-noappend", "-quiet", "-no-progress", "-comp",
                   rng.choice(["gzip", "lzo", "xz", "zstd", "lz4"]), "-b", str(rng.choice([4096, 65536, 131072, 1 << 20]))]
        for flag, chance in (("-noI", .2), ("-noD", .2), ("-noF", .2), ("-noX", .2), ("-no-fragments", .2),
                             ("-always-use-fragments", .2), ("-no-duplicates", .2), ("-no-exports", .2),
                             ("-no-sparse", .1)):
            if rng.random() < chance:
                command.append(flag)
        if rng.random() < .15:
            command.append(rng.choice(["-no-xattrs", "-all-root", "-nopad", "-tailends"]))
        if command[7] == "xz" and rng.random() < .4:
            command += ["-Xbcj", rng.choice(["x86", "arm,arm64", "powerpc", "sparc", "x86,armthumb,ia64"])]
        if command[7] == "gzip" and rng.random() < .3:
            command += ["-Xcompression-level", str(rng.randint(1, 9)), "-Xwindow-size", str(rng.randint(8, 15))]
        if command[7] == "lz4" and rng.random() < .4:
            command.append("-Xhc")
        return [command], {}


class F2fs(FileSystem):
    name = kernel_type = "f2fs"
    module = "f2fs"
    size_mb = (96, 256)
    raw_view = "ro,disable_roll_forward"
    times = (-(1 << 40), 1 << 40)
    analysis = "f2fs-deleted"

    def make(self, rng, device, source=None):
        chance = rng.random
        features = []
        if chance() < .8:
            features.append("extra_attr")
            features += [f for f, p in (("inode_checksum", .6), ("flexible_inline_xattr", .4), ("inode_crtime", .7),
                                        ("compression", .5), ("project_quota", .2)) if chance() < p]
        features += [f for f, p in (("sb_checksum", .4), ("lost_found", .3), ("quota", .2), ("verity", .1),
                                    ("encrypt", .1)) if chance() < p]
        command = ["mkfs.f2fs", "-f", "-q", "-t", "0", "-a", str(rng.choice([0, 1])), "-s", str(rng.choice([1, 1, 1, 2]))]
        if chance() < .2:
            command += ["-C", "utf8"]
            features.append("casefold")
        if chance() < .3:
            command.append("-i")
        if features:
            command += ["-O", ",".join(features)]
        # what is not asked for is asked against: the kernel's defaults are inline data, dentries and attributes
        self.mount = ["noatime", "relatime", "noatime,noinline_data", "noatime,noinline_dentry", "noatime,noinline_xattr",
                      "noatime,mode=lfs", "noatime,active_logs=2", "noatime,noextent_cache", "noatime,fsync_mode=strict",
                      "noatime,inline_xattr,inline_xattr_size=100" if "flexible_inline_xattr" in features else "noatime"]
        if "compression" in features:
            self.mount = ["noatime"] + [f"noatime,compress_algorithm={a},compress_log_size={n},compress_extension=*{c}"
                          for a, n, c in (("lz4", 2, ""), ("lzo", 3, ""), ("lzo-rle", 2, ",compress_chksum"),
                                          ("zstd", 4, ""), ("lz4:9", 5, ""), ("zstd:6", 2, ",compress_chksum"))]
        return [[*command, device]], {"features": features, "created": "inode_crtime" in features}


class Erofs(FileSystem):
    name = kernel_type = "erofs"
    module = "erofs"
    from_directory = True
    name_max = 254              # mkfs.erofs 1.7.1 fails on a name of 255 bytes
    replays = False
    times = (-(1 << 31), 1 << 40)

    def make(self, rng, device, source=None):
        chance = rng.random
        command = ["mkfs.erofs", "--quiet", "-U", uuid_of(rng), "-x", str(rng.choice([-1, 0, 2, 2, 100]))]
        block = rng.choice([512, 1024, 4096, 4096, 4096])
        command += ["-b", str(block)]
        extended = [rng.choice(["force-inode-compact", "force-inode-extended"])] if chance() < .4 else []
        if chance() < .2:
            extended.append("noinline_data")
        if chance() < .2:
            extended.append("^xattr-name-filter")
        if chance() < .65:              # LZMA: this kernel has none
            command += ["-z", rng.choice(["lz4", "lz4", "lz4hc", "deflate", "deflate,9", "lz4hc:deflate"])]
            if chance() < .6:
                command += ["-C", str(rng.choice([4096, 16384, 65536, 262144, 1 << 20]))]
            extended += [f for f, p in (("legacy-compress", .15), ("ztailpacking", .4), ("fragments", .3), ("dedupe", .15),
                                        ("all-fragments", .1)) if chance() < p]
            if chance() < .2:
                command += ["--max-extent-bytes", str(rng.choice([4096, 65536, 1 << 20]))]
        elif chance() < .5:
            command += ["--chunksize", str(rng.choice([4096, 8192, 65536, 1 << 20]))]
            if chance() < .5:
                extended.append(rng.choice(["force-inode-blockmap", "force-chunk-indexes"]))
        if extended:
            command += ["-E", ",".join(extended)]
        if chance() < .1:
            command += ["-T", "1234567890"]
        if chance() < .1:
            command.append("--ignore-mtime")
        if chance() < .15:
            command += ["--xattr-prefix", "user.note"]
        return [[*command, device, source]], {"block": block}


class Reiserfs(FileSystem):
    name = kernel_type = "reiserfs"
    module = "reiserfs"
    size_mb = (64, 160)
    caps = {"link", "symlink", "special", "xattr", "acl", "sparse", "chown", "chmod", "times"}
    times = (0, (1 << 32) - 1)
    analysis = "reiserfs-deleted"
    hidden = ("/.reiserfs_priv",)       # Linux hides it; cdexp lists it as it is, and says so in reiserfs.py

    def make(self, rng, device, source=None):
        v = rng.choice(["3.6", "3.6", "3.6", "3.5"])
        block = rng.choice([4096, 4096, 4096, 1024, 2048])
        command = ["mkreiserfs", "-q", "-f", "-f", "--format", v, "-b", str(block), "-u", uuid_of(rng),
                   "-h", rng.choice(["r5", "r5", "tea", "rupasov"]), "-s", str(rng.choice([513, 1024, 4096, 8193]))]
        if v == "3.5":
            self.times = (0, (1 << 32) - 1)
            self.caps = self.caps - {"xattr", "acl"}
        self.mount = ["noatime", "relatime", "noatime,notail", "noatime,tails=on", "noatime,data=journal",
                      "noatime,data=writeback", "noatime,commit=1"]
        if v == "3.6":
            self.mount += ["noatime,user_xattr,acl", "noatime,user_xattr,tails=on", "noatime,user_xattr,notail"]
        return [[*command, device]], {"format": v, "block": block}

    def raw_source(self, copy, run):
        """The volume as it lies: ReiserFS replays its journal even read-only, so a copy whose journal is zeros."""
        import struct

        raw = "/tmp/raw.img"
        run("cp", "--sparse=always", copy, raw)
        with open(raw, "r+b") as f:
            f.seek(65536)
            sb = f.read(204)
            start, _, size = struct.unpack_from("<III", sb, 12)
            block = struct.unpack_from("<H", sb, 44)[0]
            for i in range(size):
                f.seek((start + i) * block)
                f.write(bytes(block))
            f.seek((start + size) * block)          # the journal's header: its last flush, not its parameters
            f.write(bytes(12))
        return raw


ERASE = "import sys;f=open(sys.argv[1],'r+b');n=f.seek(0,2);f.seek(0);[f.write(b'\\xff'*65536) for _ in range(n//65536)]"


class Jffs2(FileSystem):
    """On an MTD device over the disk (block2mtd), which Linux takes for NOR flash: obsolete nodes are marked in place."""
    name = kernel_type = analysis = "jffs2"
    module = "jffs2"
    size_mb = (8, 24)
    caps = {"link", "symlink", "special", "xattr", "acl", "sparse", "chown", "chmod", "times"}
    name_max = 254
    replays = False
    times = (0, (1 << 32) - 1)
    mount = ["noatime", "noatime,compr=none", "noatime,compr=zlib", "noatime,compr=lzo", "relatime"]
    erase = 131072

    def make(self, rng, device, source=None):
        self.erase = rng.choice([65536, 131072, 131072, 262144])
        return [["python3", "-c", ERASE, device]], {"erase": self.erase}

    def device(self, disk, run):
        run("modprobe", "block2mtd")
        with open("/sys/module/block2mtd/parameters/block2mtd", "w", encoding="utf-8") as f:
            f.write(f"{disk},{self.erase}")
        with open("/proc/mtd", encoding="utf-8") as f:
            return [line.split(":")[0] for line in f if line.startswith("mtd")][-1]

    def release(self, disk, run):
        run("modprobe", "-r", "block2mtd", check=False)


class Jffs2Nand(Jffs2):
    """On a simulated NAND chip in memory (nandsim: 16 MiB, pages of 512 bytes), whose data is copied to the disk at the
    end. There Linux marks nothing in place: it writes a directory entry that deletes the name."""
    name = "jffs2-nand"
    size_mb = (16, 16)
    can_cut = False

    def make(self, rng, device, source=None):
        return [["true"]], {}

    def device(self, disk, run):
        run("modprobe", "nandsim", "first_id_byte=0x20", "second_id_byte=0x33")
        with open("/proc/mtd", encoding="utf-8") as f:
            return [line.split(":")[0] for line in f if line.startswith("mtd")][-1]

    def release(self, disk, run):
        run("modprobe", "mtdblock")
        with open("/proc/mtd", encoding="utf-8") as f:
            chip = [line.split(":")[0] for line in f if line.startswith("mtd")][-1]
        run("dd", f"if=/dev/{chip}", f"of={disk}", "bs=1M")
        run("modprobe", "-r", "nandsim", check=False)


class Jffs2Image(Jffs2):
    """JFFS2 made by mkfs.jffs2 from a directory (firmware's way)."""
    name = "jffs2-image"
    from_directory = True
    size_mb = (160, 200)
    caps = Jffs2.caps - {"sparse"}       # mkfs.jffs2 writes holes out

    def make(self, rng, device, source=None):
        self.erase = rng.choice([65536, 131072, 262144])
        command = ["mkfs.jffs2", "-r", source, "-o", "/tmp/jffs2.img", "-e", str(self.erase), "-l",
                   "-m", rng.choice(["none", "priority", "size", "favourlzo"])]
        if rng.random() < .3:
            command.append("-n")
        if rng.random() < .3:
            command += ["-s", str(rng.choice([4096, 8192]))]
        for name in ("lzo", "zlib", "rtime"):
            if rng.random() < .3:
                command += ["-x", name]
        if rng.random() < .7:
            command.append("--with-xattr")
        return [command, ["python3", "-c", ERASE, device], ["dd", "if=/tmp/jffs2.img", f"of={device}", "bs=1M"],
                ["rm", "/tmp/jffs2.img"]], {"erase": self.erase}


class Cramfs(FileSystem):
    name = kernel_type = "cramfs"
    module = "cramfs"
    from_directory = True
    replays = False
    name_max = 252              # mkfs.cramfs writes a longer name's length as 0, which ends its folder for Linux too

    def make(self, rng, device, source=None):
        command = ["mkfs.cramfs", "-N", "little", "-e", str(rng.randint(0, 9)), "-n", f"seed{rng.randint(0, 99)}"]
        command += [f for f in ("-z", "-p") if rng.random() < .4]
        return [[*command, source, device]], {}


class Given(FileSystem):
    """Images made on the host (given.py) of what no tool here makes, only mounted and looked at."""
    given = True
    replays = False
    size_mb = (32, 32)

    @classmethod
    def image(cls, seed: int) -> bytes:
        import given

        return getattr(given, cls.name.replace("-", "_"))(seed)


class ExtJournal(Given):
    """ext4 not unmounted, its journal written on the host: sound, and damaged in every way a checksum can tell."""
    name = "ext-journal"
    kernel_type = "ext4"
    raw_view = "ro,noload"
    replays = True
    size_mb = (8, 8)


class XfsJournal(Given):
    """XFS version 5 not unmounted, its log written on the host: sound, and damaged."""
    name = "xfs-journal"
    kernel_type = module = "xfs"
    raw_view = "ro,norecovery"
    replays = True
    size_mb = (24, 24)


class CramfsDirect(Given):
    name = "cramfs-direct"
    kernel_type = module = "cramfs"


class Ufs(Given):
    name = kernel_type = module = "ufs"

    def options(self, seed):
        return "ro,ufstype=" + ("44bsd", "ufs2")[seed % 2]


class F2fsCluster(Given):
    name = "f2fs-cluster"
    kernel_type = module = "f2fs"
    size_mb = (64, 64)


class Qnx4(Given):
    name = kernel_type = module = "qnx4"


class Qnx6(Given):
    name = kernel_type = module = "qnx6"


FILESYSTEMS = {c.name: c for c in (Ext2, Ext3, Ext4, Xfs, XfsLog, Btrfs, Squashfs, F2fs, Erofs, Reiserfs, Jffs2, Jffs2Nand, Jffs2Image,
                                   Cramfs, ExtJournal, XfsJournal, CramfsDirect, Ufs, F2fsCluster, Qnx4, Qnx6)}
