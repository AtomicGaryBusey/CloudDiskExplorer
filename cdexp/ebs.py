"""Amazon EBS snapshots as seekable, read-only disks, through the EBS direct APIs.

`ListSnapshotBlocks` names every block of a snapshot that holds data (512 KiB blocks, each with a short-lived
token), the counterpart of Azure's Get Page Ranges; `GetSnapshotBlock` reads one block by index and token and
returns its SHA-256, which is checked. Blocks a snapshot does not list read as zeros and are never fetched.
Everything else (the page cache on disk, parallel prefetch, the audit log, statistics) is RemoteDisk's: one
page is one EBS block.

A source is `ebs://SNAPSHOT-ID?region=REGION&profile=PROFILE`. Credentials come from boto3's usual chain (the
named profile, `aws login`, SSO, the environment); Cloud Disk Explorer never stores them, and block tokens stay
in memory.
"""

from __future__ import annotations

import base64
import contextvars
import json
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import bulkhash, fetchlimit, sourcereads
from .blob import DEFAULT_WORKERS, MEMORY, Pages, PageStore, RemoteDisk, RemoteError, Stats, _Own, note_source

SCHEME = "ebs://"
GiB = 1 << 30


def parse(source: str) -> tuple[str, str | None, str | None]:
    """(snapshot ID, region, profile) of an ebs:// source."""
    parts = urlsplit(source)
    snapshot = parts.netloc or parts.path.strip("/")
    if not snapshot.startswith("snap-"):
        raise RemoteError(f"not an EBS snapshot source: {source}")
    query = parse_qs(parts.query)
    return snapshot, (query.get("region") or [None])[0], (query.get("profile") or [None])[0]


def make_source(snapshot: str, region: str | None, profile: str | None) -> str:
    query = "&".join(f"{k}={v}" for k, v in (("region", region), ("profile", profile)) if v)
    return f"{SCHEME}{snapshot}" + (f"?{query}" if query else "")


# the `Reason` EBS gives (its API model's own values) when what refused is the snapshot's key, not EBS itself
_KEY_REASONS = ("DEPENDENCY_ACCESS_DENIED", "DEPENDENCY_RESOURCE_NOT_FOUND", "INVALID_CUSTOMER_KEY")


def key_refusal(exc: BaseException) -> str | None:
    """What to do next, when an EBS direct API error says the snapshot's KMS key could not be used; None for any other
    error (one with no Reason included: a sign-in without ebs:ListSnapshotBlocks looks like that)."""
    response = getattr(exc, "response", None)
    reason = response.get("Reason") if isinstance(response, dict) else None
    if reason not in _KEY_REASONS:
        return None
    return (f"EBS could not use the snapshot's KMS key ({reason}). The key has to be enabled, and its owner has to let "
            f"this sign-in decrypt with it (kms:Decrypt). Or read a copy under a key you can use: a sign-in that can use "
            f"the present key opens the snapshot with `cdexp aws open`, then runs `cdexp aws preserve NAME --kms-key "
            f"KEY`, and shares the copy if it is in another account. Copying needs the present key too")


def client(service: str, region: str | None, profile: str | None):
    try:
        import boto3
        from botocore.config import Config
    except ImportError:
        raise RemoteError('AWS support needs boto3: pip install -e ".[aws]" in the checkout') from None
    session = boto3.Session(profile_name=profile, region_name=region)
    return session.client(service, config=Config(retries={"max_attempts": 6, "mode": "adaptive"},
                                                  max_pool_connections=DEFAULT_WORKERS * 2))


# [sends of the block being asked for, its length], while it is asked for
_sends: contextvars.ContextVar[list | None] = contextvars.ContextVar("cdexp_ebs_sends", default=None)


_UNCOUNTED = "this AWS client does not tell of each request that it sends"


def _sent_again(**_) -> None:
    """botocore is about to send a GetSnapshotBlock. The first send was counted before botocore was asked; it makes a failed
    one again by itself, and each of those can bring a whole block too. (fetchlimit.Reached is no Exception, so botocore
    neither keeps it nor tries once more.)"""
    sends = _sends.get()
    if sends is not None:
        sends[0] += 1
        if sends[0] > 1:
            fetchlimit.take(sends[1])


class EbsSnapshotDisk(RemoteDisk):
    """An EBS snapshot read block by block (see the module docstring)."""

    _counted = False        # whether the client tells of each request before it sends it

    def __init__(self, source: str, cache_dir: Path | None = None, workers: int = DEFAULT_WORKERS,
                 memory_pages: int | None = None, ebs_client=None):
        # RemoteDisk.__init__ is not called: there is no URL to HEAD. Set up the same attributes.
        import io

        io.RawIOBase.__init__(self)
        self.url = source
        self.snapshot, self.region, self.profile = parse(source)
        self.client = ebs_client or client("ebs", self.region, self.profile)
        self._counted = (events := getattr(getattr(self.client, "meta", None), "events", None)) is not None
        if self._counted:
            events.register("before-send.ebs.GetSnapshotBlock", _sent_again, unique_id="cdexp-fetch-limit")
        self.workers = workers
        self.stats = Stats()
        self._local = threading.local()
        self._pos = 0
        self._inflight: dict[int, threading.Event] = {}
        self._inflight_lock = threading.Lock()
        self._tokens: dict[int, str] = {}
        self._tokens_lock = threading.Lock()
        self._tokens_expire = 0.0
        self.store = self.audit = self.cache_path = None
        self._pending_log: list[str] = []

        blocks, block_size, volume_gib = self._list_blocks()
        self.page = block_size
        self._memory = _Own(MEMORY if memory_pages is None else Pages(memory_pages * block_size))
        self.readahead_pages = 1
        self.max_run = 1  # one GetSnapshotBlock per page, so runs fetch in parallel
        self.size = volume_gib * GiB
        self.pages = (self.size + self.page - 1) // self.page
        self.blob_type = "EbsSnapshot"
        self.etag = self.snapshot
        self.last_modified = ""
        self.allocated = self._ranges(blocks)
        self.identity = f"ebs-{self.snapshot}"
        note_source(self.identity)
        if cache_dir is not None:
            directory = Path(cache_dir) / self.identity
            directory.mkdir(parents=True, exist_ok=True)
            meta = directory / "source.json"
            if not meta.exists():
                meta.write_text(json.dumps({"snapshot": self.snapshot, "region": self.region, "size": self.size,
                                            "block_size": self.page, "blocks": len(blocks)}, indent=2),
                                encoding="utf-8")
            self.store = PageStore(directory, self.size, self.page)
            self.audit = open(directory / "audit.jsonl", "a", buffering=1, encoding="utf-8")
            from . import build

            # each session's first line names the build that made the requests after it (no "method": not one)
            self.audit.write(json.dumps({"t": time.time(), "event": "session", **build.stamp()}) + "\n")
            self.audit.writelines(self._pending_log)
            self._pending_log.clear()
            self.cache_path = directory
        self._tags = sourcereads.tags_of(self.cache_path)

    # -- the EBS direct APIs --------------------------------------------------------------------

    def _call(self, operation: str, **kwargs):
        start = time.perf_counter()
        status = "ok"
        try:
            return getattr(self.client, operation)(SnapshotId=self.snapshot, **kwargs)
        except Exception as exc:
            status = type(exc).__name__
            hint = key_refusal(exc)
            raise RemoteError(f"EBS {operation} on {self.snapshot} failed: {exc}"
                              + (f". {hint}" if hint else "")) from None
        except fetchlimit.Reached:
            status = "stopped at the fetch limit"
            raise
        finally:
            entry = {"t": time.time(), "method": operation, "status": status,
                     "seconds": round(time.perf_counter() - start, 4)}
            if "BlockIndex" in kwargs:
                entry["block"] = kwargs["BlockIndex"]
            line = json.dumps(entry) + "\n"
            if self.audit is None:
                self._pending_log.append(line)
            else:
                self.audit.write(line)

    def _ask_block(self, index: int, token: str) -> dict:
        """GetSnapshotBlock, with every send of it counted (fetchlimit.py) before it goes out."""
        if not self._counted:
            fetchlimit.cannot_count(_UNCOUNTED)
        fetchlimit.take(self.page)
        mark = _sends.set(sends := [0, self.page])
        reply = None
        try:
            reply = self._call("get_snapshot_block", BlockIndex=index, BlockToken=token)
        finally:
            _sends.reset(mark)
            sourcereads.failed_try(max(0, sends[0] - (reply is not None)))      # botocore tries again by itself
        if not sends[0]:            # answered, and no send was told of: a botocore that has no such event any more
            fetchlimit.cannot_count(_UNCOUNTED)
        return reply

    def _list_blocks(self) -> tuple[list[int], int, int]:
        """Every listed block's index (tokens kept in memory), the block size and the volume size in GiB."""
        blocks: list[int] = []
        tokens: dict[int, str] = {}
        expire = time.time() + 3600
        block_size = volume_gib = None
        kwargs: dict = {"MaxResults": 10000}
        while True:
            reply = self._call("list_snapshot_blocks", **kwargs)
            sourcereads.answered(0, self.version, time.time())
            block_size = reply.get("BlockSize", block_size)
            volume_gib = reply.get("VolumeSize", volume_gib)
            if reply.get("ExpiryTime"):
                expire = min(expire, reply["ExpiryTime"].timestamp())
            for block in reply.get("Blocks", []):
                blocks.append(block["BlockIndex"])
                tokens[block["BlockIndex"]] = block["BlockToken"]
            if not reply.get("NextToken"):
                break
            kwargs["NextToken"] = reply["NextToken"]
        with self._tokens_lock:
            self._tokens = tokens
            self._tokens_expire = expire - 300  # refresh five minutes early
        return sorted(blocks), block_size or 512 * 1024, volume_gib or 1

    def _ranges(self, blocks: list[int]) -> list[tuple[int, int]]:
        ranges: list[tuple[int, int]] = []
        for index in blocks:
            start, end = index * self.page, min((index + 1) * self.page, self.size)
            if ranges and ranges[-1][1] == start:
                ranges[-1] = (ranges[-1][0], end)
            else:
                ranges.append((start, end))
        return ranges

    def _token(self, index: int) -> str:
        with self._tokens_lock:
            fresh = time.time() < self._tokens_expire
            token = self._tokens.get(index)
        if not fresh:
            self._list_blocks()
            with self._tokens_lock:
                token = self._tokens.get(index)
        if token is None:
            raise RemoteError(f"block {index} of {self.snapshot} has no token")
        return token

    def _check_block(self, index: int, reply: dict, data: bytes) -> None:
        """A listed (written) block enters the cache only whole and checked: AWS's SHA-256 of it present and equal,
        its declared length the bytes received and a whole block. Before (the post-quantum evidence review,
        2026-12-11) a reply with no checksum, or another algorithm, was cached unchecked, and a short or long one
        padded with zeros or cut, silently. Unlisted blocks are not fetched: they read as zeros, as EBS says."""
        algorithm, checksum = reply.get("ChecksumAlgorithm"), reply.get("Checksum")
        if algorithm != "SHA256" or not checksum:
            raise RemoteError(f"block {index} of {self.snapshot} came with no SHA-256 to check it by "
                              f"(checksum algorithm {algorithm!r}): not read")
        if base64.b64encode(bulkhash.sha256(data).digest()).decode() != checksum:
            raise RemoteError(f"block {index} of {self.snapshot} failed its SHA-256 check")
        declared = reply.get("DataLength")
        if declared is not None and declared != len(data):
            raise RemoteError(f"block {index} of {self.snapshot}: {len(data)} bytes received, {declared} declared")
        if len(data) not in (self.page, self._page_length(index)):
            raise RemoteError(f"block {index} of {self.snapshot}: {len(data)} bytes, not a whole block of "
                              f"{self.page}")

    def _fetch_run(self, first: int, count: int) -> None:
        for index in range(first, first + count):
            token, latest = self._token(index), sourcereads.latest()
            reply = self._ask_block(index, token)
            try:
                data = reply["BlockData"].read()
                self._check_block(index, reply, data)
            except Exception:
                sourcereads.failed_try()
                raise
            sourcereads.answered(len(data), self.version, time.time())
            self._tags.fetched(index, 1, latest)
            data = data[:self._page_length(index)]       # a last block past the disk's end (EBS sizes are whole GiB)
            with self.stats.lock:
                self.stats.requests += 1
                self.stats.bytes += len(data)
            self._keep(index, data)
            self._remember(index, data)
            self._answered = index

    longest_question = None         # how long botocore tries is its own configuration's matter

    def _ask_again(self) -> None:
        index = self._answered
        if not isinstance(index, int):          # none given yet: the first of those it lists
            index = min(self._tokens, default=None)
        if index is None:                       # a snapshot with nothing written: its list is all there is to ask
            self._list_blocks()
            return
        token = self._token(index)
        reply = self._ask_block(index, token)
        self._check_block(index, reply, reply["BlockData"].read())
