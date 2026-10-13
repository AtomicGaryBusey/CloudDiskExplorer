#!/bin/bash
# Build the qemu-made VHDX and dynamic VHD fixtures (tests/test_vhdx.py) from the ReFS 2019 fixture. Needs docker and the repo's
# .venv; from the repo root:
#   bash tests/fixtures/make-vhdx.sh
# vhdx-dynamic.vhdx.xz  qemu-img convert, dynamic, 1 MiB blocks
# vhdx-fixed.vhdx.xz    qemu-img convert, fixed (qemu picks 16 MiB blocks)
# vhdx-dirty.vhdx.xz    the dynamic one after qemu-io wrote 64 KiB of 0x5a at 1536 MiB (a block not allocated
#                       before), made to need a log replay: qemu clears the header's LogGuid after every flush, so
#                       the header is pointed back at the log entry that write left (the block's BAT update; qemu
#                       starts each session's log at offset 0 with a new LogGuid, so it is the one entry that
#                       differs from the log before the write) and that BAT sector is put back as it was before
#                       the write. Read without replaying the log, the write is zeros; replayed, it is there.
# vhd-dynamic.vhd.xz    qemu-img convert to a dynamic VHD (version 1; 2 MiB blocks, size kept exact)
# The Windows-made fixtures (differencing chains) come from tests/azure/seed-vhdx.ps1.
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$out/../.." && pwd)"
W=$(mktemp -d)
xz -dc "$out/refs-2019.vhd.xz" > "$W/refs.vhd"
python3 - "$W/refs.vhd" <<'EOF'
import os, sys
p = sys.argv[1]; n = os.path.getsize(p)
with open(p, "r+b") as f:  # drop the fixed VHD's 512-byte footer: a raw disk
    f.seek(n - 512); assert f.read(8) == b"conectix"; f.truncate(n - 512)
EOF
printf 'FROM debian:bookworm\nRUN apt-get update -qq && apt-get install -y -qq qemu-utils && rm -rf /var/lib/apt/lists/*\n' \
  | docker build -q -t cdexp-qemu - >/dev/null
docker run --rm -v "$W:/w" -w /w cdexp-qemu bash -c '
  qemu-img convert -f raw -O vhdx -o subformat=dynamic,block_size=1M refs.vhd dynamic.vhdx
  qemu-img convert -f raw -O vhdx -o subformat=fixed refs.vhd fixed.vhdx
  qemu-img convert -f raw -O vpc -o subformat=dynamic,force_size=on refs.vhd dynamic.vhd
  cp dynamic.vhdx dirty.vhdx
  qemu-io -f vhdx -c "write -P 0x5a 1536M 64k" dirty.vhdx >/dev/null'
cd "$repo" && "$repo/.venv/bin/python" - "$W/dynamic.vhdx" "$W/dirty.vhdx" <<'EOF'
import struct, sys
from cdexp.refs.minstore import crc32c
before, path = sys.argv[1:]
with open(path, "r+b") as f:
    heads = []
    for at in (64 << 10, 128 << 10):
        f.seek(at); heads.append((struct.unpack_from("<Q", f.read(16), 8)[0], at))
    _, head_at = max(heads)
    f.seek(head_at + 0x48); log_offset, = struct.unpack("<Q", f.read(8))
    f.seek(head_at + 0x40); log_length, = struct.unpack_from("<I", f.read(8), 4)
    f.seek(log_offset); log = f.read(log_length)
    with open(before, "rb") as b:
        b.seek(log_offset); old_log = b.read(log_length)
    changed = [i for i in range(0, len(log), 4096) if log[i:i + 4] == b"loge" and log[i:i + 8192] != old_log[i:i + 8192]]
    assert len(changed) == 1, changed
    last = changed[0]
    seq, = struct.unpack_from("<Q", log, last + 16)
    guid = log[last + 32:last + 48]
    count, = struct.unpack_from("<I", log, last + 24)
    assert count == 1 and log[last + 64:last + 68] == b"desc"
    target, = struct.unpack_from("<Q", log, last + 64 + 16)
    with open(before, "rb") as b:
        b.seek(target); old = b.read(4096)
    f.seek(target); f.write(old)
    f.seek(head_at); h = bytearray(f.read(4096))
    h[0x30:0x40] = guid
    h[4:8] = b"\0\0\0\0"
    h[4:8] = struct.pack("<I", crc32c(bytes(h)))
    f.seek(head_at); f.write(h)
    print(f"dirty: header at {head_at:#x} now names log entry {seq} (BAT sector at {target:#x} reverted)")
EOF
for f in dynamic fixed dirty; do xz -9 -T0 -c "$W/$f.vhdx" > "$out/vhdx-$f.vhdx.xz"; done
xz -9 -T0 -c "$W/dynamic.vhd" > "$out/vhd-dynamic.vhd.xz"
ls -la "$out"/vhdx-*.vhdx.xz "$out"/vhd-dynamic.vhd.xz
rm -r "$W"
