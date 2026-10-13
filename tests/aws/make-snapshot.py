#!/usr/bin/env python3
"""Make an EBS snapshot from a local disk image, with no instance or volume (the EBS direct write APIs).

    python tests/aws/make-snapshot.py IMAGE [--profile P] [--region R] [--name NAME]

Uploads only the 512 KiB blocks that hold data, so a mostly empty image is quick and cheap. The snapshot is
tagged CreatedBy=CloudDiskExplorer, so `cdexp aws close NAME --delete-snapshot` can remove it after a test.
Prints the snapshot ID. Used for the real-AWS test of `cdexp aws open` (docs/design/aws.md).
"""

import argparse
import base64
import gzip
import hashlib
import sys
from concurrent.futures import ThreadPoolExecutor

import boto3

BLOCK = 512 * 1024
GiB = 1 << 30


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("image", help="a raw disk image (.gz is read through)")
    parser.add_argument("--profile")
    parser.add_argument("--region")
    parser.add_argument("--name", default="cdexp-test")
    args = parser.parse_args()

    opener = gzip.open if args.image.endswith(".gz") else open
    with opener(args.image, "rb") as fh:
        data = fh.read()
    size_gib = max(1, -(-len(data) // GiB))
    ebs = boto3.Session(profile_name=args.profile, region_name=args.region).client("ebs")
    snapshot = ebs.start_snapshot(VolumeSize=size_gib, Description=f"Cloud Disk Explorer test image {args.name}",
                                  Tags=[{"Key": "CreatedBy", "Value": "CloudDiskExplorer"},
                                        {"Key": "Name", "Value": args.name}], Timeout=60)["SnapshotId"]
    print(f"started {snapshot} ({size_gib} GiB)", file=sys.stderr)

    def put(index):
        block = data[index * BLOCK:(index + 1) * BLOCK].ljust(BLOCK, b"\0")
        ebs.put_snapshot_block(SnapshotId=snapshot, BlockIndex=index, BlockData=block, DataLength=BLOCK,
                               Checksum=base64.b64encode(hashlib.sha256(block).digest()).decode(),
                               ChecksumAlgorithm="SHA256")

    blocks = [i for i in range(-(-len(data) // BLOCK)) if any(data[i * BLOCK:(i + 1) * BLOCK])]
    with ThreadPoolExecutor(16) as pool:
        list(pool.map(put, blocks))
    ebs.complete_snapshot(SnapshotId=snapshot, ChangedBlocksCount=len(blocks))
    print(f"wrote {len(blocks)} blocks", file=sys.stderr)
    print(snapshot)


if __name__ == "__main__":
    main()
