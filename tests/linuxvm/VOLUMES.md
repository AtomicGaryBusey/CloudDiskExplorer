# LVM, md RAID and LUKS against Linux

    tests/linuxvm/volumes-root.sh DEBS BUILD
    python tests/linuxvm/volumes.py BUILD WORK [PREFIX ...] [--seed N] [--batch N] [--keep]
    python tests/linuxvm/volumes.py BUILD WORK --again [PREFIX ...]      # kept images again, after a fix: no VM
    python tests/linuxvm/volfixtures.py WORK CASE ...                    # a case's images into tests/fixtures/volumes

`DEBS` holds Ubuntu's `linux-image`, `linux-modules`, `kmod` and `libkmod2` (arm64 here). This machine's own `lvm`,
`mdadm`, `cryptsetup`, `dmsetup`, thin tools and their libraries are copied into the VM's root file system; on the host
they are never run. Needs `/dev/kvm`, QEMU and Docker with `python:3.12-slim` present. No root, no network.

`volcases.py` is the list of cases, `volguest.py` what runs in the VM, `volumes.py` boots it and compares. A case makes
its volumes on 1 to 8 small disks, writes a pattern whose sectors name themselves, and hands back the disks and what
Linux read from each assembled device. cdexp then reads the disks: SHA-256 of the whole volume, 150 scattered reads,
size, and what its listing says; for RAID also with every tolerable set of members missing. `SILENT` (other bytes, no
word) is the worst result, then `MISSED`; `WARNED` and `REFUSED` say what was said.

`voldamage.py` has the `damage-*` cases: superblocks, metadata and headers with wrong checksums, failed members, mirror
halves used apart, arrays not shut down cleanly, bad sectors. There the question is what Linux does (start it, give
errors for some blocks, or not start it): both are read 4 KiB at a time, and `SILENT` is cdexp reading other bytes, or a
volume that Linux does not start, without a word about it. Several disks are given in both orders, and each disk is
listed alone. `damage-lvm-*` also changes the metadata text itself (`retext`): numbers, flags, names, extents.

The file system comparison (run.py, on its own branch when this was written) has its own root file system and guest;
the two share no file. To join them: one root script with both package lists, and `vm.py`'s boot in place of `boot()`.
