"""Read-only random access to a disk image over HTTP range requests.

The disk is split into fixed-size chunks. Each chunk is fetched at most once and kept in a
persistent on-disk cache, so reopening a disk reuses everything already downloaded. If the blob
supports Get Page Ranges (Azure page blobs and managed-disk exports do), chunks that were never
written are served as zeros without a request.

Every network request is appended to an audit log (JSONL) for chain-of-custody purposes. This
module only ever issues HEAD and GET requests.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

import requests
from defusedxml import ElementTree

X_MS_VERSION = "2021-08-06"
DEFAULT_CHUNK = 1 << 20
DEFAULT_WORKERS = 16
RETRIES = 5


class Stats:
    def __init__(self):
        self.lock = threading.Lock()
        self.requests = 0
        self.bytes = 0
        self.cache_hits = 0
        self.zero_chunks = 0

    def __str__(self):
        return (
            f"{self.requests} requests, {self.bytes / 2**20:.1f} MiB downloaded, "
            f"{self.cache_hits} cache hits, {self.zero_chunks} unwritten chunks skipped"
        )


def redact(url: str) -> str:
    """Drop the query string (the SAS token) from a URL for display and logs."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}{parts.path}"


class ChunkStore:
    """Persistent chunk cache: a sparse data file plus a bitmap of which chunks are present."""

    def __init__(self, directory: Path, size: int, chunk: int):
        directory.mkdir(parents=True, exist_ok=True)
        self.chunk = chunk
        self.count = (size + chunk - 1) // chunk
        self.data_path = directory / "chunks.bin"
        self.bitmap_path = directory / "chunks.bitmap"
        self.lock = threading.Lock()
        fd = os.open(self.data_path, os.O_RDWR | os.O_CREAT, 0o600)
        self.data = os.fdopen(fd, "r+b", buffering=0)
        if self.bitmap_path.exists():
            self.bitmap = bytearray(self.bitmap_path.read_bytes())
        else:
            self.bitmap = bytearray((self.count + 7) // 8)
        self.dirty = 0

    def has(self, idx: int) -> bool:
        return bool(self.bitmap[idx >> 3] & (1 << (idx & 7)))

    def get(self, idx: int) -> bytes | None:
        if not self.has(idx):
            return None
        with self.lock:
            self.data.seek(idx * self.chunk)
            return self.data.read(self.chunk)

    def put(self, idx: int, data: bytes) -> None:
        with self.lock:
            self.data.seek(idx * self.chunk)
            self.data.write(data)
            # Mark present only after the data is written.
            self.bitmap[idx >> 3] |= 1 << (idx & 7)
            self.dirty += 1
            if self.dirty >= 64:
                self._flush()

    def _flush(self) -> None:
        tmp = self.bitmap_path.with_suffix(".tmp")
        tmp.write_bytes(self.bitmap)
        os.replace(tmp, self.bitmap_path)
        self.dirty = 0

    def close(self) -> None:
        with self.lock:
            self._flush()
            self.data.close()


class RemoteDisk(io.RawIOBase):
    """Seekable, read-only file object over a blob SAS URL (or any HTTP server with Range support)."""

    def __init__(
        self,
        url: str,
        cache_dir: Path | None = None,
        chunk: int = DEFAULT_CHUNK,
        workers: int = DEFAULT_WORKERS,
        memory_chunks: int = 256,
        use_page_ranges: bool = True,
    ):
        self.url = url
        self.chunk_size = chunk
        self.workers = workers
        self.stats = Stats()
        self._local = threading.local()
        self._pos = 0
        self._memory: OrderedDict[int, bytes] = OrderedDict()
        self._memory_max = memory_chunks
        self._memory_lock = threading.Lock()
        self._inflight: dict[int, threading.Event] = {}
        self._inflight_lock = threading.Lock()
        self.store = None
        self.audit = None
        self.cache_path = None
        self._pending_log: list[str] = []  # entries logged before the audit file exists

        head = self._request("HEAD", None)
        self.size = int(head.headers["Content-Length"])
        self.etag = head.headers.get("ETag", "").strip('"')
        self.last_modified = head.headers.get("Last-Modified", "")
        self.blob_type = head.headers.get("x-ms-blob-type", "")

        self.identity = hashlib.sha256(
            f"{redact(url)}|{self.size}|{self.etag}|{self.last_modified}".encode()
        ).hexdigest()[:24]
        if cache_dir is not None:
            directory = Path(cache_dir) / self.identity
            self.store = ChunkStore(directory, self.size, chunk)
            self.audit = open(directory / "audit.jsonl", "a", buffering=1)
            self.audit.writelines(self._pending_log)
            self._pending_log.clear()
            meta = directory / "source.json"
            if not meta.exists():
                meta.write_text(json.dumps({
                    "url": redact(url), "size": self.size, "etag": self.etag,
                    "last_modified": self.last_modified, "blob_type": self.blob_type, "chunk": chunk,
                }, indent=2))
            self.cache_path = directory

        self.allocated: list[tuple[int, int]] | None = None
        if use_page_ranges and self.blob_type == "PageBlob":
            self.allocated = self._load_page_ranges()

    # -- HTTP -------------------------------------------------------------------------------

    @property
    def _session(self) -> requests.Session:
        # requests.Session is not thread-safe, so keep one per thread.
        session = getattr(self._local, "session", None)
        if session is None:
            session = self._local.session = requests.Session()
            session.headers["x-ms-version"] = X_MS_VERSION
        return session

    def _request(self, method: str, byte_range: tuple[int, int] | None, url: str | None = None,
                 headers: dict | None = None) -> requests.Response:
        headers = dict(headers or {})
        if byte_range is not None:
            headers["Range"] = f"bytes={byte_range[0]}-{byte_range[1]}"
        last_error = None
        for attempt in range(RETRIES):
            start = time.perf_counter()
            status = None
            try:
                response = self._session.request(method, url or self.url, headers=headers, timeout=(10, 30))
                status = response.status_code
                if status in (429, 500, 503) and attempt < RETRIES - 1:
                    last_error = f"HTTP {status}"
                else:
                    response.raise_for_status()
                    if method == "GET" and byte_range is not None and status != 206:
                        raise OSError(f"server ignored Range header (HTTP {status})")
                    with self.stats.lock:
                        self.stats.requests += 1
                        self.stats.bytes += len(response.content) if method == "GET" else 0
                    return response
            except requests.RequestException as exc:
                last_error = repr(exc)
                if attempt == RETRIES - 1:
                    raise
            finally:
                self._log(method, byte_range, status, time.perf_counter() - start, headers)
            time.sleep(0.5 * 2**attempt)
        raise OSError(f"giving up after {RETRIES} attempts: {last_error}")

    def _log(self, method, byte_range, status, seconds, headers):
        entry = {"t": time.time(), "method": method, "status": status, "seconds": round(seconds, 4)}
        if byte_range is not None:
            entry["range"] = list(byte_range)
        if "x-ms-range" in headers:
            entry["x-ms-range"] = headers["x-ms-range"]
        line = json.dumps(entry) + "\n"
        if self.audit is None:
            self._pending_log.append(line)
        else:
            self.audit.write(line)

    def _load_page_ranges(self) -> list[tuple[int, int]] | None:
        """Fetch the allocated-page map, in parallel 1 GiB windows. Cached alongside the chunks."""
        cached = self.cache_path / "pageranges.json" if self.cache_path else None
        if cached and cached.exists():
            return [tuple(r) for r in json.loads(cached.read_text())]
        sep = "&" if "?" in self.url else "?"
        url = f"{self.url}{sep}comp=pagelist"
        window = 1 << 30

        def fetch(start):
            end = min(start + window, self.size) - 1
            response = self._request("GET", None, url=url, headers={"x-ms-range": f"bytes={start}-{end}"})
            return [(int(r.find("Start").text), int(r.find("End").text) + 1)
                    for r in ElementTree.fromstring(response.content).iter("PageRange")]

        try:
            with ThreadPoolExecutor(self.workers) as pool:
                ranges = sorted(r for part in pool.map(fetch, range(0, self.size, window)) for r in part)
        except (requests.RequestException, OSError):
            return None  # Not fatal: just read everything.
        if cached:
            cached.write_text(json.dumps(ranges))
        return ranges

    # -- chunk access ------------------------------------------------------------------------

    def _chunk_bounds(self, idx: int) -> tuple[int, int]:
        start = idx * self.chunk_size
        return start, min(start + self.chunk_size, self.size)

    def _is_unwritten(self, idx: int) -> bool:
        if self.allocated is None:
            return False
        start, end = self._chunk_bounds(idx)
        # Binary search for any allocated range overlapping [start, end).
        lo, hi = 0, len(self.allocated)
        while lo < hi:
            mid = (lo + hi) // 2
            if self.allocated[mid][1] <= start:
                lo = mid + 1
            else:
                hi = mid
        return lo == len(self.allocated) or self.allocated[lo][0] >= end

    def _remember(self, idx: int, data: bytes) -> None:
        with self._memory_lock:
            self._memory[idx] = data
            self._memory.move_to_end(idx)
            while len(self._memory) > self._memory_max:
                self._memory.popitem(last=False)

    def has_chunk(self, idx: int) -> bool:
        return idx in self._memory or (self.store is not None and self.store.has(idx)) or self._is_unwritten(idx)

    def get_chunk(self, idx: int) -> bytes:
        """Return one chunk, from memory, the disk cache, the page map, or the network."""
        with self._memory_lock:
            data = self._memory.get(idx)
            if data is not None:
                self._memory.move_to_end(idx)
        if data is not None:
            with self.stats.lock:
                self.stats.cache_hits += 1
            return data

        # Make concurrent readers of the same chunk wait for a single fetch.
        with self._inflight_lock:
            event = self._inflight.get(idx)
            owner = event is None
            if owner:
                event = self._inflight[idx] = threading.Event()
        if not owner:
            event.wait()
            return self.get_chunk(idx)

        try:
            start, end = self._chunk_bounds(idx)
            data = self.store.get(idx) if self.store else None
            if data is not None:
                data = data[: end - start]
                with self.stats.lock:
                    self.stats.cache_hits += 1
            elif self._is_unwritten(idx):
                data = bytes(end - start)
                with self.stats.lock:
                    self.stats.zero_chunks += 1
            else:
                data = self._request("GET", (start, end - 1)).content
                if len(data) != end - start:
                    raise OSError(f"short read for chunk {idx}: {len(data)} of {end - start} bytes")
                if self.store:
                    self.store.put(idx, data)
            self._remember(idx, data)
            return data
        finally:
            with self._inflight_lock:
                del self._inflight[idx]
            event.set()

    def prefetch_ranges(self, ranges, progress=None) -> int:
        """Fetch every chunk overlapping the given (offset, length) ranges in parallel.

        Only the disk cache is filled, so prefetching more than fits in memory is fine. Returns the
        number of chunks fetched from the network.
        """
        wanted = set()
        for offset, length in ranges:
            if length <= 0:
                continue
            wanted.update(range(offset // self.chunk_size, (offset + length - 1) // self.chunk_size + 1))
        missing = sorted(i for i in wanted if not self.has_chunk(i))
        if not missing:
            return 0
        done = 0
        with ThreadPoolExecutor(self.workers) as pool:
            for _ in pool.map(self.get_chunk, missing):
                done += 1
                if progress:
                    progress(done, len(missing))
        return len(missing)

    # -- file object -------------------------------------------------------------------------

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=io.SEEK_SET):
        if whence == io.SEEK_SET:
            self._pos = offset
        elif whence == io.SEEK_CUR:
            self._pos += offset
        elif whence == io.SEEK_END:
            self._pos = self.size + offset
        return self._pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self._pos
        n = max(0, min(n, self.size - self._pos))
        out = bytearray()
        while n:
            idx, offset = divmod(self._pos, self.chunk_size)
            piece = self.get_chunk(idx)[offset : offset + n]
            if not piece:
                break
            out += piece
            self._pos += len(piece)
            n -= len(piece)
        return bytes(out)

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)

    def close(self):
        if self.store is not None and not self.closed:
            self.store.close()
        if self.audit is not None and not self.audit.closed:
            self.audit.close()
        super().close()


class LocalDisk(io.FileIO):
    """A local image file with the same small interface as RemoteDisk."""

    def __init__(self, path):
        super().__init__(path, "rb")
        self.size = os.path.getsize(path)
        self.cache_path = None
        self.allocated = None
        self.stats = Stats()

    def prefetch_ranges(self, ranges, progress=None) -> int:
        return 0
