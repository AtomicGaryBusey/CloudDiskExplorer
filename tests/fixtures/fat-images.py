"""The files of each FAT test image (make-fat-images.sh): python fat-images.py KIND MOUNT. The names come from the
tests that read them, so the two cannot drift apart."""

import random
import shutil
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TESTS))
sys.path.insert(0, str(TESTS.parent))

kind, mount = sys.argv[1], Path(sys.argv[2])
if kind == "scrub":
    # every ._NAME file macOS wrote is deleted; what one held (com.apple.provenance) is zeroed where it is left: a
    # 4 KiB AppleDouble file starts with its magic at a sector boundary, and no test file does
    image = bytearray(mount.read_bytes())
    found = [at for at in range(0, len(image), 512) if image[at:at + 4] == b"\x00\x05\x16\x07"]
    for at in found:
        image[at:at + 4096] = bytes(len(image[at:at + 4096]))
    mount.write_bytes(image)
    print(f"{mount.name}: {len(found)} AppleDouble remnant(s) zeroed")
elif kind == "fat32-test":
    (mount / "Windows" / "System32").mkdir(parents=True)
    (mount / "Windows" / "System32" / "hello.txt").write_text("hello from fat\n", encoding="utf-8")
    (mount / "big.bin").write_bytes(random.Random(64).randbytes(3 * 1024 * 1024 + 123))
elif kind == "fat16-zip":
    shutil.copy(TESTS / "fixtures" / "archives" / "basic.zip", mount / "loot.zip")
elif kind == "fat32-cloud":
    from test_cloud_targets import ON_IMAGE

    for name, text in ON_IMAGE.items():
        (mount / name).parent.mkdir(parents=True, exist_ok=True)
        (mount / name).write_text(text, encoding="utf-8")
elif kind == "fat32-names":
    from test_fat_names import NAMES

    (mount / "config").mkdir()
    for name in NAMES:
        if name != "config":
            (mount / "config" / name).write_text(f"this is {name}\n", encoding="utf-8")
elif kind == "fat32-pcap":
    fixtures = TESTS / "fixtures"
    (mount / "captures").mkdir()
    shutil.copyfile(fixtures / "pcap-loopback.pcap", mount / "captures" / "lo.pcap")
    shutil.copyfile(fixtures / "pcap-loopback.pcapng", mount / "captures" / "lo.pcapng")
    (mount / "screen.cap").write_bytes(b"not a capture" * 10)
    shutil.copyfile(fixtures / "pcap-loopback.pcap", mount / "interception")        # no extension: found by content
    (mount / "README").write_bytes(b"not a capture either" * 3)
    (mount / "memory.dmp").write_bytes(b"PAGEDU64" + bytes(100))
else:
    raise SystemExit(f"unknown image {kind}")
