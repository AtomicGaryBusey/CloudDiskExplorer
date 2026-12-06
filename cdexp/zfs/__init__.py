"""ZFS: cdexp's own reader of OpenZFS pools (research backlog Z-1 on; the owner's choice of 2026-12-06).

Built in layers, each checked against a pool OpenZFS itself made (tests/fixtures/zfs) and that pool's own `zdb`:
label.py (the vdev labels, their XDR name-value list and the uberblock ring) first. Read-only throughout: nothing
here writes to a pool.

Sources: the OpenZFS on-disk format as its headers lay it out (include/sys/vdev_impl.h, uberblock_impl.h,
zio_checksum.h, include/sys/nvpair.h and the XDR encoding of nvpair.c), and Sun's "ZFS On-Disk Specification"
(2006). No code is taken from them.
"""
