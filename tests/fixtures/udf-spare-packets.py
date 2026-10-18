"""Remap packets of a UDF sparable partition to its spare area, in place, as a drive does with a failing packet.

Used for tests/fixtures/optical-sparable.img.gz (make-optical.sh sparable). Each packet named (by its first block in
the partition) is copied to the next spare packet that is still free, its old blocks are overwritten with 0xEE (so
a reader that ignores the sparing table reads garbage), and every copy of the sparing table gets the entry, sorted
by original location as UDF 2.2.12 requires, with its tag's checksum and CRC made again. The Linux UDF driver then
reads the files through the table; make-optical.sh checks that it does.

    python3 udf-spare-packets.py IMAGE PACKET [PACKET...]
"""

import struct
import sys

BLOCK = 2048


def crc_itu(data: bytes) -> int:
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = (crc << 1 ^ 0x1021 if crc & 0x8000 else crc << 1) & 0xFFFF
    return crc


def retag(descriptor: bytearray) -> None:
    length, = struct.unpack_from("<H", descriptor, 10)
    struct.pack_into("<H", descriptor, 8, crc_itu(descriptor[16:16 + length]))
    descriptor[4] = sum(descriptor[i] for i in range(16) if i != 4) & 0xFF


def main(path: str, packets: list[int]) -> None:
    with open(path, "r+b") as f:
        def read(sector, count=1):
            f.seek(sector * BLOCK)
            return bytearray(f.read(count * BLOCK))

        def write(sector, data):
            f.seek(sector * BLOCK)
            f.write(data)

        length, location = struct.unpack_from("<II", read(256), 16)
        start = lvd = None
        for i in range(length // BLOCK):
            d = read(location + i)
            tag, = struct.unpack_from("<H", d)
            if tag == 5:
                start, = struct.unpack_from("<I", d, 188)
            elif tag == 6:
                lvd = d
        pos = 440
        while lvd[pos] != 2 or not lvd[pos + 5:pos + 28].startswith(b"*UDF Sparable Partition"):
            pos += lvd[pos + 1]
        packet_len, count = struct.unpack_from("<HB", lvd, pos + 40)
        size, = struct.unpack_from("<I", lvd, pos + 44)
        tables = struct.unpack_from(f"<{count}I", lvd, pos + 48)
        sectors = (size + BLOCK - 1) // BLOCK
        copies = [read(t, sectors) for t in tables]
        n, = struct.unpack_from("<H", copies[0], 48)
        entries = [list(struct.unpack_from("<II", copies[0], 56 + 8 * i)) for i in range(n)]
        for packet in packets:
            if packet % packet_len:
                sys.exit(f"{packet} is not the first block of a packet ({packet_len} blocks)")
            spare = next(e for e in entries if e[0] == 0xFFFFFFFF)
            spare[0] = packet
            write(spare[1], read(start + packet, packet_len))
            write(start + packet, b"\xEE" * (packet_len * BLOCK))
            print(f"packet {packet} (sector {start + packet}) -> sector {spare[1]}")
        entries.sort(key=lambda e: e[0])
        for table, copy in zip(tables, copies):
            for i, (original, mapped) in enumerate(entries):
                struct.pack_into("<II", copy, 56 + 8 * i, original, mapped)
            retag(copy)
            write(table, copy)


if __name__ == "__main__":
    main(sys.argv[1], [int(p) for p in sys.argv[2:]])
