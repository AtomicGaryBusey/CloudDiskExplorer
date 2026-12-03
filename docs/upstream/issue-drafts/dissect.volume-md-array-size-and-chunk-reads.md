# MD RAID: RAID5/6/10 arrays sized as one member, and reads across a chunk return too much

**dissect.volume 3.18, and `main`** (10a38c6)

Found reading ext4 file systems on arrays that Linux's own md driver made (mdadm, metadata 1.2, 64 KiB chunks,
under QEMU). Both faults are below.

## 1. The array's size

`MDVirtualDisk.__init__` takes `reference_disk.sb.size * SECTOR_SIZE` as the array's size for RAID1/4/5/6/10. In
metadata 1.x, `sb.size` is the "used size of component devices, in 512byte sectors" (`md_p.h`): one member's size,
not the array's. That is right for RAID1 only. A RAID5 of 3 members reads as half its size, and the rest of its
file system lies past the stream's end. The array is (n − 1) members for RAID4/5, (n − 2) for RAID6, and n / copies
for RAID10 (copies = near × far, from the layout).

## 2. Reads that cross a chunk

`RAID456Stream._read` (line 369 on `main`) and `RAID10Stream._read` (line 427) read `dd_dev.fh.read(length)` and
`device.fh.read(length)`. That is all the bytes still wanted, where `read_length` (what is left of this chunk) is
meant. `RAID0Stream._read` has it right (line 176). A read that crosses a chunk boundary therefore returns too much,
from the wrong places:

```python
from dissect.volume.md.md import MD

handles = [open(f"raid5-{i}.img", "rb") for i in range(3)]   # any 3-member RAID5 made by mdadm
vd = MD(handles).configurations[0].virtual_disks[0]
stream = vd.open()
stream.seek(1 << 20)
len(stream.read(3 << 20))   # 77070336 on our array: 3 MiB was asked for
```

Single aligned blocks inside one chunk read right. Arrays holding a raw test pattern don't show it.

## Suggested fix

Size the array by level as above. Read `read_length` in both loops. Cloud Disk Explorer works around both in
`cdexp/mdraid.py`, and checks the result against Linux's own read of every file on RAID5, RAID1, RAID0, RAID6 and
RAID10 arrays. Those fixture scripts (`make-mdraid.sh`, QEMU in Docker) could be shared. A pull request can follow
if welcome.

(Not a fault, but related: neither stream rebuilds a missing member's data from parity, though `max_degraded`
lets such an array open; a read of the missing member raises `KeyError`. Cloud Disk Explorer rebuilds it: XOR for
one member, and for RAID6 P and Q as `lib/raid6/recov.c` does.)
