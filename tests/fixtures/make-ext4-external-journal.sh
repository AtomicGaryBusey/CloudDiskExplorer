#!/bin/bash
# Build tests/fixtures/ext4-external-journal.img.gz: an MBR disk of two partitions, an ext4 file system (1 KiB blocks,
# 16 MiB, /a.txt) whose journal is on the second, an external journal device (mke2fs -O journal_dev, 4 MiB). mke2fs
# will not attach a journal device that is a file (-J device= wants a block device), so the file system is made with
# no journal and its superblock pointed at the device as -J device= would: has_journal set, s_journal_inum 0,
# s_journal_uuid the device's UUID (metadata_csum off, so there is no superblock checksum to redo). One transaction
# (sequence 7, committed 2019-10-16T14:02:47.25Z) logs the root directory's block, at device blocks 3 to 5: an
# external journal's block numbers are the device's. Run from the repo root; needs
# e2fsprogs' mke2fs (1.47.2 used, 2026-11-04) and python3.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/tree"
echo hello > "$work/tree/a.txt"
truncate -s 16M "$work/fs"
truncate -s 4M "$work/jdev"
mke2fs -q -O journal_dev -b 1024 -U 801705f8-4910-4c5a-bf30-c25123f976a5 -F "$work/jdev"
mke2fs -q -t ext4 -b 1024 -O ^has_journal,^metadata_csum -U 2f3c0d1e-5a6b-4c7d-8e9f-a0b1c2d3e4f5 -d "$work/tree" \
    -F "$work/fs"
python3 - "$work" <<'PY'
import struct, sys
work = sys.argv[1]
fs, jdev = bytearray(open(f"{work}/fs", "rb").read()), bytearray(open(f"{work}/jdev", "rb").read())
sb = 1024
uuid = bytes(jdev[sb + 0x68:sb + 0x78])
struct.pack_into("<I", fs, sb + 0x5C, struct.unpack_from("<I", fs, sb + 0x5C)[0] | 0x4)   # compat: has_journal
fs[sb + 0xD0:sb + 0xE0] = uuid                                                             # s_journal_uuid
struct.pack_into("<II", fs, sb + 0xE0, 0, 0)                                                # s_journal_inum, _dev
# the root directory's first block, from the root inode's extent (inode 2, inode table of group 0)
gd = struct.unpack_from("<I", fs, 2048 + 8)[0]                       # bg_inode_table_lo (descriptors at block 2)
isz = struct.unpack_from("<H", fs, sb + 0x58)[0]
root = gd * 1024 + isz                                                # inode 2
ext = root + 0x28 + 12                                                # the first extent after the header
root_block = struct.unpack_from("<I", fs, ext + 8)[0]
# one transaction in the journal device: the jbd2 superblock is device block 2 (after the ext superblock), and the
# journal's block numbers are the device's (s_first 3: the log starts at device block 3)
bs = 1024
jsb = 2 * bs
magic = 0xC03B3998
seq = 7
desc = struct.pack(">III", magic, 1, seq) + struct.pack(">IHH", root_block, 0, 8) + bytes(16)   # last tag, UUID
commit = bytearray(struct.pack(">III", magic, 2, seq).ljust(bs, b"\0"))
struct.pack_into(">QI", commit, 0x30, 1_571_234_567, 250_000_000)
s_first = struct.unpack_from(">I", jdev, jsb + 0x14)[0]               # the journal's first log block
for i, block in enumerate((desc.ljust(bs, b"\0"), bytes(fs[root_block * bs:(root_block + 1) * bs]), bytes(commit))):
    at = (s_first + i) * bs
    jdev[at:at + bs] = block
struct.pack_into(">II", jdev, jsb + 0x18, seq, s_first)               # s_sequence, s_start: the log not empty
# an MBR disk: the file system at 1 MiB, the journal device after it
disk = bytearray(1 << 20) + fs + jdev
for n, (start, size, kind) in enumerate(((2048, len(fs) // 512, 0x83), (2048 + len(fs) // 512, len(jdev) // 512, 0x83))):
    struct.pack_into("<B3sB3sII", disk, 446 + 16 * n, 0, b"\0\0\0", kind, b"\0\0\0", start, size)
disk[510:512] = b"\x55\xaa"
open(f"{work}/disk.img", "wb").write(disk)
PY
gzip -9 -c "$work/disk.img" > tests/fixtures/ext4-external-journal.img.gz
ls -l tests/fixtures/ext4-external-journal.img.gz
