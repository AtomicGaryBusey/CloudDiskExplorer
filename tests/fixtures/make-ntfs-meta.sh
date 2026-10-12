#!/bin/bash
# Build tests/fixtures/ntfs-meta.img.gz: an NTFS volume (written by ntfs-3g) holding metadata that
# the native NT API sets and Explorer never shows (see http://undocumented.ntinternals.net):
# extended attributes (NtSetEaFile / NtCreateFile EaBuffer) on a file and a directory, an object ID
# with birth IDs (FSCTL_SET_OBJECT_ID), 8.3 short names set by hand (FileShortNameInformation /
# SetFileShortName), a security descriptor with a domain user as owner (NtSetSecurityObject), and
# file slack left by shrinking a file (FileEndOfFileInformation), and a timestomped file
# (SetFileTime-style whole seconds). ntfs-meta.json is the ground truth.
# Needs Docker with FUSE; run from the repo root:
#   docker run --rm --privileged -v "$PWD/tests/fixtures:/out" debian:bookworm bash /out/make-ntfs-meta.sh
set -euo pipefail
apt-get update -qq && apt-get install -y -qq ntfs-3g attr python3 >/dev/null
W=$(mktemp -d); cd $W
truncate -s 16M ntfs.img
mkntfs -q -F -f -c 4096 -L meta ntfs.img >/dev/null 2>&1
mkdir m && ntfs-3g ntfs.img m
python3 - <<'PY'
import json, os, struct, subprocess, uuid

m = "m"
def setx(path, name, value: bytes):
    subprocess.run(["setfattr", "-n", name, "-v", "0x" + value.hex(), path], check=True)

def ea(name: bytes, value: bytes, flags=0, last=False) -> bytes:
    # The on-disk form: every entry, the last one too, gives its padded size as the next offset.
    body = struct.pack("<BBH", flags, len(name), len(value)) + name + b"\0" + value
    size = 4 + len(body)
    pad = (-size) % 4
    return struct.pack("<I", size + pad) + body + b"\0" * pad

truth = {}
# Extended attributes: a hidden payload with FILE_NEED_EA, and a WSL-style $LXUID.
open(f"{m}/ea.txt", "w").write("ordinary text")
payload = b"MZ\x90\x00" + b"payload hidden in an extended attribute" * 4
eas = ea(b"PAYLOAD.BIN", payload, 0x80) + ea(b"$LXUID", struct.pack("<I", 1000), last=True)
setx(f"{m}/ea.txt", "system.ntfs_ea", eas)
os.mkdir(f"{m}/eadir")
setx(f"{m}/eadir", "system.ntfs_ea", ea(b"CONFIG", b"c2=203.0.113.7:443", last=True))
truth["ea"] = {"/ea.txt": {"PAYLOAD.BIN": payload.hex(), "$LXUID": struct.pack("<I", 1000).hex()},
               "/eadir": {"CONFIG": b"c2=203.0.113.7:443".hex()}}
# Object ID with birth volume and object IDs (version 1 UUIDs: time and node) and an empty domain ID.
open(f"{m}/objid.txt", "w").write("tracked")
obj = uuid.UUID("5c4ad1e0-2b4e-11ef-9a3c-0a1b2c3d4e5f")
vol = uuid.UUID("1e7c1a80-2b4d-11ef-9a3c-0a1b2c3d4e5f")
setx(f"{m}/objid.txt", "system.ntfs_object_id", obj.bytes_le + vol.bytes_le + obj.bytes_le + b"\0" * 16)
truth["object_id"] = {"/objid.txt": {"object_id": str(obj), "birth_volume_id": str(vol), "node": "0a:1b:2c:3d:4e:5f"}}
# 8.3 names: one set to something unrelated, one that looks generated.
open(f"{m}/invoice.pdf", "w").write("not an exe")
open(f"{m}/Long File Name.txt", "w").write("long")
setx(f"{m}/invoice.pdf", "system.ntfs_dos_name", b"EVIL~1.EXE")
setx(f"{m}/Long File Name.txt", "system.ntfs_dos_name", b"LONGFI~1.TXT")
truth["short"] = {"/invoice.pdf": ["EVIL~1.EXE", False], "/Long File Name.txt": ["LONGFI~1.TXT", True]}
# Owner: a self-relative security descriptor, owner S-1-5-21-111-222-333-1001, group BUILTIN\\Users.
def sid(*parts):
    rev, auth, *sub = parts
    return struct.pack("<BB", rev, len(sub)) + auth.to_bytes(6, "big") + b"".join(struct.pack("<I", s) for s in sub)
owner, group = sid(1, 5, 21, 111, 222, 333, 1001), sid(1, 5, 32, 545)
sd = struct.pack("<BBHIIII", 1, 0, 0x8000, 20, 20 + len(owner), 0, 0) + owner + group
open(f"{m}/owned.txt", "w").write("whose?")
setx(f"{m}/owned.txt", "system.ntfs_acl", sd)
truth["owner"] = {"/owned.txt": "S-1-5-21-111-222-333-1001"}
# File slack: write 8 KiB, then shrink the file to 5000 bytes (the cluster tail keeps old data).
with open(f"{m}/slack.bin", "wb") as f:
    f.write(b"S" * 8192)
os.truncate(f"{m}/slack.bin", 5000)
truth["slack"] = {"/slack.bin": {"size": 5000}}
# Timestamp forgery as SetFileTime-based tools leave it (Galhuber and Luh, ARES 2021): created,
# modified and accessed set to whole seconds in the past; ntfs-3g, like Windows, sets "changed" to now.
open(f"{m}/stomped.txt", "w").write("timestomped")
E = 116444736000000000
ft = lambda unix: unix * 10_000_000 + E
setx(f"{m}/stomped.txt", "system.ntfs_times", struct.pack("<4Q", ft(1262347200), ft(1262347200), ft(1262347200), 0))
truth["stomped"] = {"/stomped.txt": {"si_unix": 1262347200}}
json.dump(truth, open("/tmp/meta.json", "w"), indent=1)
PY
getfattr -n system.ntfs_dos_name m/invoice.pdf 2>/dev/null | tail -2 || true
sync; umount m
gzip -9 -c ntfs.img > /out/ntfs-meta.img.gz
cp /tmp/meta.json /out/ntfs-meta.json
echo done
