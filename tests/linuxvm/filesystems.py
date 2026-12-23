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
    from_directory = False      # a read-only image made from a directory (make() is given it): squashfs, erofs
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
        return [command], {}


FILESYSTEMS = {c.name: c for c in (Ext2, Ext3, Ext4, Xfs, Btrfs, Squashfs)}
