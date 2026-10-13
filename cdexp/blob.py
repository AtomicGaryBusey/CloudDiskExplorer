"""Read-only random access to a disk image over HTTP range requests.

The disk is cached in small fixed-size pages (64 KiB), but requests are made in larger runs:
adjacent missing pages are merged into one GET of up to 4 MiB, and cold reads add 1 MiB of
read-ahead. Small, scattered reads (fragmented files) therefore don't drag in whole megabytes,
while bulk metadata prefetches still use large parallel requests.

Pages are kept in a persistent on-disk cache, so reopening a disk reuses everything already
downloaded. If the blob supports Get Page Ranges (Azure page blobs and managed-disk exports do),
pages that were never written are served as zeros without a request.

Every network request is appended to an audit log (JSONL) for chain-of-custody purposes. This
module only ever issues HEAD and GET requests.
"""

from __future__ import annotations

import hashlib
import io
import re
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
PAGE = 64 << 10
READAHEAD = 1 << 20
MAX_REQUEST = 4 << 20
DEFAULT_WORKERS = 16
RETRIES = 5


class Stats:
    def __init__(self):
        self.lock = threading.Lock()
        self.requests = 0
        self.bytes = 0
        self.cache_hits = 0
        self.zero_pages = 0

    def __str__(self):
        return (
            f"{self.requests} requests, {self.bytes / 2**20:.1f} MiB downloaded, "
            f"{self.cache_hits} cache hits, {self.zero_pages} unwritten pages skipped"
        )


class RemoteError(OSError):
    """A request to the blob failed. The message never contains a SAS token."""


_BARE_SAS_QUERY = re.compile(r"\?[^\s'\"<>)?]*\bsig=[^\s'\"<>)]*")
_SAS_QUERY = re.compile(r"(https?://[^\s?'\"<>]+)\?[^\s'\"<>)]*")


def scrub(text: str) -> str:
    """Remove query strings (SAS tokens) from any URLs in text, e.g. exception messages."""
    text = _SAS_QUERY.sub(r"\1?<redacted>", str(text))
    # Libraries also quote bare paths ("url: /disk.vhd?sv=...&sig=..."): drop any query with a signature.
    return _BARE_SAS_QUERY.sub("?<redacted>", text)


def redact(url: str) -> str:
    """Drop the query string (the SAS token) from a URL for display and logs."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}{parts.path}"


class PageStore:
    """Persistent page cache: a sparse data file (laid out like the disk) plus a presence bitmap."""

    def __init__(self, directory: Path, size: int, page: int):
        directory.mkdir(parents=True, exist_ok=True)
        self.page = page
        self.count = (size + page - 1) // page
        self.data_path = directory / "chunks.bin"
        self.bitmap_path = directory / f"pages-{page}.bitmap"
        self.lock = threading.Lock()
        fd = os.open(self.data_path, os.O_RDWR | os.O_CREAT, 0o600)
        self.data = os.fdopen(fd, "r+b", buffering=0)
        if self.bitmap_path.exists():
            self.bitmap = bytearray(self.bitmap_path.read_bytes())
        else:
            self.bitmap = bytearray((self.count + 7) // 8)
            self._import_legacy(directory)
        self.dirty = 0

    def _import_legacy(self, directory: Path) -> None:
        """Adopt a v0.1 cache (1 MiB chunk bitmap over the same data file)."""
        legacy = directory / "chunks.bitmap"
        meta = directory / "source.json"
        if not legacy.exists() or not meta.exists():
            return
        chunk = json.loads(meta.read_text(encoding="utf-8")).get("chunk")
        if not chunk or chunk % self.page:
            return
        ratio = chunk // self.page
        old = legacy.read_bytes()
        for idx in range(len(old) * 8):
            if old[idx >> 3] & (1 << (idx & 7)):
                for page in range(idx * ratio, min((idx + 1) * ratio, self.count)):
                    self.bitmap[page >> 3] |= 1 << (page & 7)
        self._flush()

    def has(self, page: int) -> bool:
        return bool(self.bitmap[page >> 3] & (1 << (page & 7)))

    def get(self, page: int, length: int) -> bytes:
        with self.lock:
            self.data.seek(page * self.page)
            return self.data.read(length)

    def put_run(self, first: int, data: bytes) -> None:
        with self.lock:
            self.data.seek(first * self.page)
            self.data.write(data)
            # Mark present only after the data is written.
            for page in range(first, first + (len(data) + self.page - 1) // self.page):
                self.bitmap[page >> 3] |= 1 << (page & 7)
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
        page: int = PAGE,
        readahead: int = READAHEAD,
        max_request: int = MAX_REQUEST,
        workers: int = DEFAULT_WORKERS,
        memory_pages: int = 4096,
        use_page_ranges: bool = True,
        cache_key: str | None = None,
    ):
        self.url = url
        self.page = page
        self.readahead_pages = max(1, readahead // page)
        self.max_run = max(1, max_request // page)
        self.workers = workers
        self.stats = Stats()
        self._local = threading.local()
        self._pos = 0
        self._memory: OrderedDict[int, bytes] = OrderedDict()
        self._memory_max = memory_pages
        self._memory_lock = threading.Lock()
        self._inflight: dict[int, threading.Event] = {}
        self._inflight_lock = threading.Lock()
        self.store = None
        self.audit = None
        self.cache_path = None
        self._pending_log: list[str] = []  # entries logged before the audit file exists

        try:
            head = self._request("HEAD", None)
        except RemoteError:
            # The cache directory is named after the blob's identity, which needs this HEAD. Keep
            # the failed attempts in a shared log so they are not lost from the audit trail.
            if cache_dir is not None:
                Path(cache_dir).mkdir(parents=True, exist_ok=True)
                with open(Path(cache_dir) / "unopened-requests.jsonl", "a", encoding="utf-8") as log:
                    log.writelines(json.dumps({**json.loads(line), "url": redact(url)}) + "\n"
                                   for line in self._pending_log)
            raise
        if "Content-Length" not in head.headers:
            raise RemoteError(f"{redact(url)} did not report a size (no Content-Length in the HEAD response)")
        self.size = int(head.headers["Content-Length"])
        self.pages = (self.size + page - 1) // page
        self.etag = head.headers.get("ETag", "").strip('"')
        self.last_modified = head.headers.get("Last-Modified", "")
        self.blob_type = head.headers.get("x-ms-blob-type", "")

        # The cache is named after what is read. `cache_key` names it when the URL does not stay the same
        # (a GCP reader VM reached through a tunnel on a different local port each time).
        self.identity = hashlib.sha256(
            f"{cache_key or redact(url)}|{self.size}|{self.etag}|{self.last_modified}".encode()
        ).hexdigest()[:24]
        if cache_dir is not None:
            directory = Path(cache_dir) / self.identity
            directory.mkdir(parents=True, exist_ok=True)
            meta = directory / "source.json"
            if not meta.exists():
                meta.write_text(json.dumps({
                    "url": redact(url), "size": self.size, "etag": self.etag,
                    "last_modified": self.last_modified, "blob_type": self.blob_type,
                }, indent=2), encoding="utf-8")
            self.store = PageStore(directory, self.size, page)
            self.audit = open(directory / "audit.jsonl", "a", buffering=1, encoding="utf-8")
            self.audit.writelines(self._pending_log)
            self._pending_log.clear()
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
        target = redact(url or self.url)
        for attempt in range(RETRIES):
            start = time.perf_counter()
            status = None
            try:
                response = self._session.request(method, url or self.url, headers=headers, timeout=(10, 30))
                status = response.status_code
                if status in (429, 500, 503) and attempt < RETRIES - 1:
                    last_error = f"HTTP {status}"
                elif status >= 400:
                    hint = {403: " (the SAS may have expired or been revoked)", 404: " (blob not found)"}.get(status, "")
                    raise RemoteError(f"HTTP {status} {response.reason} from {target}{hint}")
                else:
                    if method == "GET" and byte_range is not None and status != 206:
                        raise RemoteError(f"{target} ignored the Range header (HTTP {status})")
                    with self.stats.lock:
                        self.stats.requests += 1
                        self.stats.bytes += len(response.content) if method == "GET" else 0
                    return response
            except requests.RequestException as exc:
                last_error = scrub(f"{type(exc).__name__}: {exc}")
                if attempt == RETRIES - 1:
                    raise RemoteError(f"request to {target} failed: {last_error}") from None
            finally:
                self._log(method, byte_range, status, time.perf_counter() - start, headers)
            time.sleep(0.5 * 2**attempt)
        raise RemoteError(f"giving up on {target} after {RETRIES} attempts: {last_error}")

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
        """Fetch the allocated-page map, in parallel 1 GiB windows. Cached alongside the pages."""
        cached = self.cache_path / "pageranges.json" if self.cache_path else None
        if cached and cached.exists():
            return [tuple(r) for r in json.loads(cached.read_text(encoding="utf-8"))]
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
            cached.write_text(json.dumps(ranges), encoding="utf-8")
        return ranges

    # -- pages -------------------------------------------------------------------------------

    def _page_length(self, page: int) -> int:
        return min(self.page, self.size - page * self.page)

    def _is_unwritten(self, page: int) -> bool:
        if self.allocated is None:
            return False
        start = page * self.page
        end = start + self._page_length(page)
        # Binary search for any allocated range overlapping [start, end).
        lo, hi = 0, len(self.allocated)
        while lo < hi:
            mid = (lo + hi) // 2
            if self.allocated[mid][1] <= start:
                lo = mid + 1
            else:
                hi = mid
        return lo == len(self.allocated) or self.allocated[lo][0] >= end

    def _cached(self, page: int) -> bool:
        return page in self._memory or (self.store is not None and self.store.has(page))

    def has_page(self, page: int) -> bool:
        return self._cached(page) or self._is_unwritten(page)

    def _remember(self, page: int, data: bytes) -> None:
        with self._memory_lock:
            self._memory[page] = data
            self._memory.move_to_end(page)
            while len(self._memory) > self._memory_max:
                self._memory.popitem(last=False)

    def _runs(self, pages) -> list[tuple[int, int]]:
        """Group sorted page numbers into (first, count) runs of consecutive pages, capped in size."""
        runs: list[list[int]] = []
        for page in pages:
            if runs and page == runs[-1][0] + runs[-1][1] and runs[-1][1] < self.max_run:
                runs[-1][1] += 1
            else:
                runs.append([page, 1])
        return [tuple(r) for r in runs]

    def _fetch_run(self, first: int, count: int) -> None:
        start = first * self.page
        end = min((first + count) * self.page, self.size)
        data = self._request("GET", (start, end - 1)).content
        if len(data) != end - start:
            raise OSError(f"short read at {start}: {len(data)} of {end - start} bytes")
        if self.store:
            self.store.put_run(first, data)
        for i in range(count):
            self._remember(first + i, data[i * self.page : (i + 1) * self.page])

    def _ensure(self, pages, parallel: bool = False, progress=None) -> int:
        """Make sure every page in `pages` is cached. Returns the number of pages downloaded."""
        claimed, waiting = [], []
        with self._inflight_lock:
            for page in sorted(set(pages)):
                if self.has_page(page):
                    continue
                event = self._inflight.get(page)
                if event is not None:
                    waiting.append(event)
                else:
                    self._inflight[page] = threading.Event()
                    claimed.append(page)
        runs = self._runs(claimed)
        try:
            if parallel and len(runs) > 1:
                done = 0
                with ThreadPoolExecutor(self.workers) as pool:
                    for _ in pool.map(lambda run: self._fetch_run(*run), runs):
                        done += 1
                        if progress:
                            progress(done, len(runs))
            else:
                for run in runs:
                    self._fetch_run(*run)
        finally:
            with self._inflight_lock:
                for page in claimed:
                    self._inflight.pop(page).set()
        for event in waiting:
            event.wait()
        return len(claimed)

    def get_page(self, page: int) -> bytes:
        """Return one page, from memory, the disk cache, the page map, or the network."""
        for _ in range(3):
            with self._memory_lock:
                data = self._memory.get(page)
                if data is not None:
                    self._memory.move_to_end(page)
            if data is not None:
                with self.stats.lock:
                    self.stats.cache_hits += 1
                return data
            length = self._page_length(page)
            if self.store is not None and self.store.has(page):
                data = self.store.get(page, length)
                self._remember(page, data)
                with self.stats.lock:
                    self.stats.cache_hits += 1
                return data
            if self._is_unwritten(page):
                with self.stats.lock:
                    self.stats.zero_pages += 1
                return bytes(length)
            # Cold read: fetch this page plus read-ahead up to the next cached page.
            wanted = [page]
            for nxt in range(page + 1, min(page + self.readahead_pages, self.pages)):
                if self.has_page(nxt):
                    break
                wanted.append(nxt)
            self._ensure(wanted)
        raise OSError(f"page {page} could not be read")

    def prefetch_ranges(self, ranges, progress=None) -> int:
        """Fetch every page overlapping the given (offset, length) ranges, using parallel requests.

        Pages go to the disk cache, so prefetching more than fits in memory is fine. Returns the
        number of pages downloaded.
        """
        wanted = set()
        for offset, length in ranges:
            if length <= 0:
                continue
            wanted.update(range(offset // self.page, (offset + length - 1) // self.page + 1))
        return self._ensure(wanted, parallel=True, progress=progress)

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
            page, offset = divmod(self._pos, self.page)
            piece = self.get_page(page)[offset : offset + n]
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
