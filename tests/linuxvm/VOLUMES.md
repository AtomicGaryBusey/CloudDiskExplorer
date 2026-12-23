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

The file system comparison (run.py, on its own branch when this was written) has its own root file system and guest;
the two share no file. To join them: one root script with both package lists, and `vm.py`'s boot in place of `boot()`.
