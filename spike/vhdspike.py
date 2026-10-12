"""Phase-0 spike: browse filesystems inside an Azure fixed VHD over a SAS URL using HTTP range reads.

Throwaway code to measure feasibility and performance. Uses dissect (AGPL) for parsing; the
real tool will not.

Usage:
  vhdspike.py SOURCE info                     # partitions, filesystems, VHD footer, request stats
  vhdspike.py SOURCE ls PART PATH             # list a directory (PART = index from `info`, or lvm:VG/LV)
  vhdspike.py SOURCE cat PART PATH > out      # stream a file to stdout
  vhdspike.py SOURCE walk PART PATH DEPTH     # recursive listing, timed
  vhdspike.py SOURCE pageranges               # allocated-page map via Get Page Ranges

SOURCE is a SAS URL (https://...) or a local image path. Set VHD_URL env var and pass "-" to avoid
putting the SAS on the command line.
"""

import io
import os
import sys
import threading
import time
from defusedxml import ElementTree as ET
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor

import requests

CHUNK = int(os.environ.get("CHUNK_KB", "1024")) * 1024
CACHE_CHUNKS = int(os.environ.get("CACHE_CHUNKS", "2048"))  # 2 GiB at 1 MiB chunks
X_MS_VERSION = "2021-08-06"


class Stats:
    def __init__(self):
        self.requests = 0
        self.bytes = 0
        self.net_seconds = 0.0
        self.cache_hits = 0

    def __str__(self):
        return (
            f"requests={self.requests} fetched={self.bytes / 2**20:.1f}MiB "
            f"net={self.net_seconds:.2f}s cache_hits={self.cache_hits}"
        )


STATS = Stats()


class RemoteDisk(io.RawIOBase):
    """Read-only, seekable file object over HTTP range GETs with an aligned-chunk LRU cache."""

    def __init__(self, url):
        self.url = url
        self._local = threading.local()
        r = self.session.head(url, timeout=30)
        r.raise_for_status()
        self.size = int(r.headers["Content-Length"])
        self.headers = r.headers
        self.pos = 0
        self.cache = OrderedDict()

    @property
    def session(self):
        # requests.Session is not thread-safe; one per thread.
        s = getattr(self._local, "session", None)
        if s is None:
            s = self._local.session = requests.Session()
            s.headers["x-ms-version"] = X_MS_VERSION
        return s

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        if whence == io.SEEK_SET:
            self.pos = offset
        elif whence == io.SEEK_CUR:
            self.pos += offset
        else:
            self.pos = self.size + offset
        return self.pos

    def _fetch(self, idx):
        start = idx * CHUNK
        end = min(start + CHUNK, self.size) - 1
        for attempt in range(5):
            t = time.perf_counter()
            try:
                r = self.session.get(self.url, headers={"Range": f"bytes={start}-{end}"}, timeout=(10, 20))
            except requests.RequestException:
                if attempt == 4:
                    raise
                time.sleep(0.5 * 2**attempt)
                continue
            finally:
                STATS.net_seconds += time.perf_counter() - t
                STATS.requests += 1
            if r.status_code in (500, 503) and attempt < 4:
                time.sleep(0.5 * 2**attempt)
                continue
            r.raise_for_status()
            if r.status_code != 206:
                raise IOError(f"expected 206 Partial Content, got {r.status_code}")
            STATS.bytes += len(r.content)
            return r.content

    def _chunk(self, idx):
        data = self.cache.get(idx)
        if data is not None:
            STATS.cache_hits += 1
            self.cache.move_to_end(idx)
            return data
        data = self._fetch(idx)
        self.cache[idx] = data
        if len(self.cache) > CACHE_CHUNKS:
            self.cache.popitem(last=False)
        return data

    def prefetch(self, offset, length, workers=16):
        """Fill the cache for a byte range using parallel requests."""
        first, last = offset // CHUNK, (offset + length - 1) // CHUNK
        missing = [i for i in range(first, last + 1) if i not in self.cache]
        done = 0
        with ThreadPoolExecutor(workers) as pool:
            for idx, data in zip(missing, pool.map(self._fetch, missing)):
                self.cache[idx] = data
                done += 1
                if done % 16 == 0:
                    print(f"  prefetched {done}/{len(missing)} chunks; {STATS}", file=sys.stderr, flush=True)

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self.pos
        n = max(0, min(n, self.size - self.pos))
        out = bytearray()
        while n:
            idx, off = divmod(self.pos, CHUNK)
            piece = self._chunk(idx)[off : off + n]
            if not piece:
                break
            out += piece
            self.pos += len(piece)
            n -= len(piece)
        return bytes(out)

    def readinto(self, b):
        data = self.read(len(b))
        b[: len(data)] = data
        return len(data)


def open_source(src):
    if src == "-":
        src = os.environ["VHD_URL"]
    if src.startswith("http"):
        return RemoteDisk(src)
    fh = open(src, "rb")
    fh.size = os.path.getsize(src)
    return fh


def vhd_footer(fh):
    fh.seek(fh.size - 512)
    footer = fh.read(512)
    if footer[:8] != b"conectix":
        return None
    disk_type = {2: "fixed", 3: "dynamic", 4: "differencing"}.get(int.from_bytes(footer[60:64], "big"), "?")
    current_size = int.from_bytes(footer[48:56], "big")
    return f"VHD footer: type={disk_type} current_size={current_size} ({current_size / 2**30:.2f} GiB)"


def open_filesystem(fh):
    from dissect.extfs import ExtFS
    from dissect.fat import exfat, fat
    from dissect.ntfs import NTFS
    from dissect.xfs import XFS

    for name, ctor in (("ntfs", NTFS), ("ext", ExtFS), ("xfs", XFS), ("fat", fat.FATFS), ("exfat", exfat.ExFAT)):
        try:
            fh.seek(0)
            return name, ctor(fh)
        except Exception:
            continue
    return None, None


def volumes(fh):
    """Yield (label, file-like) for each partition and each LVM logical volume."""
    from dissect.volume.disk import Disk
    from dissect.volume.lvm import LVM2

    fh.seek(0)
    disk = Disk(fh)
    for i, part in enumerate(disk.partitions):
        pfh = part.open()
        yield str(i), part, pfh
        try:
            pfh.seek(0)
            lvm = LVM2([pfh])
        except Exception:
            continue
        for lv_name, lv in lvm.logical_volumes.items() if isinstance(lvm.logical_volumes, dict) else (
            (lv.name, lv) for lv in lvm.logical_volumes
        ):
            yield f"lvm:{lvm.metadata.name}/{lv_name}", None, lv.open() if hasattr(lv, "open") else lv


def get_volume(fh, label):
    for lbl, _, vfh in volumes(fh):
        if lbl == label:
            return vfh
    raise SystemExit(f"no volume {label!r}")


def entry_iter(kind, fs, path):
    """Yield (name, is_dir, size) for a directory."""
    if kind == "ntfs":
        rec = fs.mft.get(path)
        # Use the $FILE_NAME copy in the directory index (like Explorer does) instead of
        # dereferencing every child's MFT record. Sizes there can be stale.
        for name, entry in rec.listdir().items():
            if name in (".", ".."):
                continue
            fn = entry.attribute
            yield name, fn.is_dir(), (fn.file_size if not fn.is_dir() else 0)
    elif kind in ("ext", "xfs"):
        node = fs.get(path)
        for name, child in node.listdir().items():
            if name in (".", ".."):
                continue
            is_dir = child.filetype == 0o040000 if kind == "ext" else child.filetype == 0o040000
            yield name, is_dir, (child.size if not is_dir else 0)
    else:
        node = fs.get(path)
        for child in node.iterdir():
            yield child.name, child.is_directory(), child.size


def open_file(kind, fs, path):
    if kind == "ntfs":
        return fs.mft.get(path).open()
    return fs.get(path).open()


def cmd_info(fh):
    print(f"size={fh.size} ({fh.size / 2**30:.2f} GiB)")
    print(vhd_footer(fh) or "no VHD footer (raw image)")
    for label, part, vfh in volumes(fh):
        t = time.perf_counter()
        kind, fs = open_filesystem(vfh)
        desc = f"offset={part.offset} size={part.size / 2**30:.2f}GiB type={part.type} name={part.name}" if part else ""
        print(f"[{label}] {desc} fs={kind} ({time.perf_counter() - t:.2f}s)")


def cmd_ls(fh, label, path):
    kind, fs = open_filesystem(get_volume(fh, label))
    for name, is_dir, size in sorted(entry_iter(kind, fs, path)):
        print(f"{'d' if is_dir else '-'} {size:>14} {name}")


def cmd_walk(fh, label, path, depth):
    kind, fs = open_filesystem(get_volume(fh, label))
    count = 0
    t = time.perf_counter()

    def rec(p, d):
        nonlocal count
        try:
            entries = list(entry_iter(kind, fs, p))
        except Exception as exc:
            print(f"! {p}: {exc}", file=sys.stderr)
            return
        for name, is_dir, _ in entries:
            count += 1
            if is_dir and d > 0:
                rec(p.rstrip("/") + "/" + name, d - 1)

    rec(path, depth)
    print(f"walked {count} entries in {time.perf_counter() - t:.2f}s")


def cmd_cat(fh, label, path):
    kind, fs = open_filesystem(get_volume(fh, label))
    src = open_file(kind, fs, path)
    out = sys.stdout.buffer
    while chunk := src.read(4 * 2**20):
        out.write(chunk)


def cmd_pageranges(fh):
    """Query allocated pages in 1 GiB windows; managed-disk SAS should support comp=pagelist."""
    total = 0
    ranges = 0
    t = time.perf_counter()
    step = 2**30
    for start in range(0, fh.size, step):
        end = min(start + step, fh.size) - 1
        r = fh.session.get(fh.url + "&comp=pagelist", headers={"x-ms-range": f"bytes={start}-{end}"}, timeout=60)
        r.raise_for_status()
        for pr in ET.fromstring(r.content).iter("PageRange"):
            s, e = int(pr.find("Start").text), int(pr.find("End").text)
            total += e - s + 1
            ranges += 1
    print(f"{ranges} allocated ranges, {total / 2**30:.2f} GiB of {fh.size / 2**30:.2f} GiB "
          f"({100 * total / fh.size:.1f}%) in {time.perf_counter() - t:.2f}s")


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    fh = open_source(sys.argv[1])
    cmd, args = sys.argv[2], sys.argv[3:]
    t = time.perf_counter()
    if cmd == "info":
        cmd_info(fh)
    elif cmd == "ls":
        cmd_ls(fh, *args)
    elif cmd == "walk":
        cmd_walk(fh, args[0], args[1], int(args[2]))
    elif cmd == "cat":
        cmd_cat(fh, *args)
    elif cmd == "pageranges":
        cmd_pageranges(fh)
    else:
        raise SystemExit(__doc__)
    print(f"-- total {time.perf_counter() - t:.2f}s; {STATS}", file=sys.stderr)


if __name__ == "__main__":
    main()
