"""Preserve a disk as evidence: a server-side copy into a storage container the investigator controls.

`cdexp azure preserve NAME --to ACCOUNT/CONTAINER[/BLOB]` asks Azure Storage to copy the source (a snapshot or a
blob opened with `azure open`, or any SAS URL saved under NAME) into the destination with Copy Blob: the bytes go
from Azure to Azure, never through this computer. Then it checks the copy and records what was done:

- the copy finished (status, bytes, the copy ID and completion time Azure reports);
- its written ranges are those of the source (page blobs; merged runs compared);
- sampled ranges (the first and last MiB and up to 16 written ranges) hash the same in both;
- cdexp finds the same volumes (partition table, file systems, sizes) in both;
- with --sha256, the SHA-256 of the whole copy (unwritten ranges hashed as zeros without being downloaded); with
  --compare, of the source too, and the two must match.

The chain-of-custody record (JSON) is saved locally (mode 0600) and uploaded beside the copy as BLOB.custody.json;
the copy carries cdexp metadata (source, time, SHA-256 when computed). Optionally the container is put under a
legal hold or an unlocked time-based retention policy. cdexp never locks a policy: locking cannot be undone, and
is left to the investigator.

Authentication is the signed-in Azure AD identity (`az login`): a storage token for the data plane (it needs
Storage Blob Data Contributor on the destination, which also allows the short read-only SAS used to verify), `az` for the management plane (legal hold, retention). No storage account key is used, and the source SAS
URL is never put on a command line.

The AWS and Google Cloud counterparts, `aws preserve` and `gcp preserve`, live in `cli.aws_preserve` (CopySnapshot
in the same account, an optional governance-mode lock) and `cli.gcp_preserve` (a temporary disk and a snapshot in
an evidence project). They reuse `verify`, `digests_by_reading` and `save_custody`; their records stay local.
"""

from __future__ import annotations

import json
import os
import random
import secrets
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit

import requests

from . import bulkhash
from .blob import MAX_LIST, Oversized, ask, http_session, range_refused

API_VERSION = "2023-11-03"
SAMPLE = 1 << 20
SAMPLES = 16


class PreserveError(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def blob_url(account: str, container: str, blob: str) -> str:
    return f"https://{account}.blob.core.windows.net/{quote(container)}/{quote(blob)}"


def storage_token() -> str:
    """An Azure AD token for Azure Storage, from `az` (it arrives on az's output, never on a command line)."""
    from .azure import az

    token = az("account", "get-access-token", "--resource", "https://storage.azure.com/", "--query", "accessToken")
    if not isinstance(token, str) or not token:
        raise PreserveError("az returned no storage token; sign in with `az login`")
    return token


class Storage:
    """The few Blob service calls preserve needs, with a bearer token."""

    def __init__(self, token: str):
        self.session = http_session()
        self.token = token

    def call(self, method: str, url: str, headers: dict | None = None, data: bytes | None = None,
             expect=(200, 201, 202), allow=()):
        sent = {"Authorization": f"Bearer {self.token}", "x-ms-version": API_VERSION, "x-ms-date": _http_date()}
        sent.update(headers or {})
        for attempt in range(4):
            try:
                response = ask(self.session, method, url, MAX_LIST, expect, headers=sent, data=data, timeout=60)
            except Oversized as exc:
                raise PreserveError(f"{method} {_plain(url)}: {exc}") from None
            except requests.RequestException as exc:
                if attempt == 3:
                    raise PreserveError(f"{method} {_plain(url)}: {type(exc).__name__}") from None
                time.sleep(2 ** attempt)
                continue
            if response.status_code in expect or response.status_code in allow:
                return response
            if response.status_code >= 500 and attempt < 3:
                time.sleep(2 ** attempt)
                continue
            code = response.headers.get("x-ms-error-code", "")
            hint = ""
            if code in ("AuthorizationPermissionMismatch", "AuthorizationFailure"):
                hint = " (your sign-in needs Storage Blob Data Contributor on the destination)"
            elif code == "CannotVerifyCopySource":
                hint = " (Azure could not read the source: has its SAS expired? `cdexp azure renew` renews it)"
            raise PreserveError(f"{method} {_plain(url)}: HTTP {response.status_code} {code}{hint}")
        raise PreserveError(f"{method} {_plain(url)} failed")

    def container_exists(self, account: str, container: str) -> bool:
        url = f"https://{account}.blob.core.windows.net/{quote(container)}?restype=container"
        return self.call("HEAD", url, expect=(200,), allow=(404,)).status_code == 200

    def create_container(self, account: str, container: str) -> None:
        self.call("PUT", f"https://{account}.blob.core.windows.net/{quote(container)}?restype=container",
                  expect=(201,))

    def properties(self, url: str) -> dict | None:
        response = self.call("HEAD", url, expect=(200,), allow=(404,))
        if response.status_code == 404:
            return None
        return {k.lower(): v for k, v in response.headers.items()}

    def start_copy(self, url: str, source: str, metadata: dict) -> dict:
        headers = {"x-ms-copy-source": source, "If-None-Match": "*"}   # never overwrite an existing blob
        headers.update({f"x-ms-meta-{k}": meta_value(v) for k, v in metadata.items()})
        response = self.call("PUT", url, headers=headers, expect=(202,))
        return {"copy_id": response.headers.get("x-ms-copy-id"), "status": response.headers.get("x-ms-copy-status")}

    def put_block_blob(self, url: str, data: bytes, content_type: str) -> None:
        self.call("PUT", url, headers={"x-ms-blob-type": "BlockBlob", "Content-Type": content_type,
                                       "If-None-Match": "*"}, data=data, expect=(201,))


def _http_date() -> str:
    from email.utils import formatdate

    return formatdate(usegmt=True)


def _plain(url: str) -> str:
    """A URL without its query (a SAS is never shown)."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}{parts.path}"


def _merged(ranges) -> list[tuple[int, int]]:
    out: list[list[int]] = []
    for start, end in sorted(ranges or []):
        if out and start <= out[-1][1]:
            out[-1][1] = max(out[-1][1], end)
        else:
            out.append([start, end])
    return [(a, b) for a, b in out]


def _read(disk, offset: int, length: int) -> bytes:
    disk.seek(offset)
    return disk.read(length)


class _Digests:
    """SHA-256 and SHA-384 fed together: one read gives both (SHA-384 beside SHA-256, never in its place)."""

    def __init__(self):
        self.sha256, self.sha384 = bulkhash.sha256(), bulkhash.sha384()

    def update(self, data: bytes) -> None:
        self.sha256.update(data)
        self.sha384.update(data)

    def result(self) -> dict:
        return {"sha256": self.sha256.hexdigest(), "sha384": self.sha384.hexdigest()}


def sha256_of(disk, log=None, label: str = "copy", chunk: int = 8 << 20, workers: int = 8) -> str:
    """SHA-256 of a whole remote disk (digests_of)."""
    return digests_of(disk, log, label, chunk, workers)["sha256"]


def digests_of(disk, log=None, label: str = "copy", chunk: int = 8 << 20, workers: int = 8) -> dict:
    """{"sha256", "sha384"} of a whole remote disk, read straight from its URL in parallel ranged GETs (not through cdexp's
    page cache, which would keep a second copy of the disk on this computer). Ranges a page blob reports as
    unwritten are hashed as zeros without a request."""
    from concurrent.futures import ThreadPoolExecutor

    allocated = getattr(disk, "allocated", None)
    written = _merged(allocated) if allocated is not None else [(0, disk.size)]
    pieces: list[tuple[int, int, bool]] = []   # offset, length, fetch
    position = 0
    for start, end in written + [(disk.size, disk.size)]:
        while position < start:
            n = min(chunk, start - position)
            pieces.append((position, n, False))
            position += n
        while position < end:
            n = min(chunk, end - position)
            pieces.append((position, n, True))
            position += n
    local = threading.local()

    def fetch(piece):
        offset, length, wanted = piece
        if not wanted:
            return bytes(length)
        session = getattr(local, "session", None)
        if session is None:
            session = local.session = http_session()
        for attempt in range(4):
            try:
                headers = {"Range": f"bytes={offset}-{offset + length - 1}", "x-ms-version": API_VERSION}
                if getattr(disk, "etag_header", None):   # the version opened, or HTTP 412: no hash of a mix
                    headers["If-Match"] = disk.etag_header
                response = ask(session, "GET", disk.url, length, (206,), headers=headers, timeout=120)
                problem = f"HTTP {response.status_code}, {len(response.content)} bytes"
                if response.status_code == 206:
                    refused = range_refused(response, offset, offset + length - 1)
                    if not refused and len(response.content) == length:
                        return response.content
                    problem = refused or problem
            except Oversized as exc:
                raise PreserveError(f"reading the {label} at {offset}: {exc}") from None
            except requests.RequestException as exc:
                problem = type(exc).__name__
            if attempt == 3:
                raise PreserveError(f"reading the {label} at {offset}: {problem}")
            time.sleep(2 ** attempt)

    digest, done, last_log = _Digests(), 0, time.monotonic()
    started = last_log
    with ThreadPoolExecutor(workers) as pool:
        for i in range(0, len(pieces), workers * 4):   # a bounded window keeps memory to about 32 chunks
            for data in pool.map(fetch, pieces[i:i + workers * 4]):
                digest.update(data)
                done += len(data)
            if log and time.monotonic() - last_log > 10:
                rate = done / max(1e-6, time.monotonic() - started) / 1e6
                log(f"  hashing the {label}: {done * 100 // max(1, disk.size)}% ({rate:.1f} MB/s, zeros included)")
                last_log = time.monotonic()
    return digest.result()


def sha256_by_reading(disk, log=None, label: str = "copy", chunk: int = 8 << 20) -> str:
    """SHA-256 of a whole disk read through its own reader (digests_by_reading)."""
    return digests_by_reading(disk, log, label, chunk)["sha256"]


def digests_by_reading(disk, log=None, label: str = "copy", chunk: int = 8 << 20) -> dict:
    """{"sha256", "sha384"} of a whole disk read through its own reader (an EBS snapshot through the EBS direct APIs, a Google
    Cloud snapshot through its reader VM), for disks that are not a plain HTTPS blob. Ranges the disk reports as
    unwritten (EBS blocks a snapshot does not list) are hashed as zeros without being read."""
    allocated = getattr(disk, "allocated", None)
    written = _merged(allocated) if allocated is not None else [(0, disk.size)]
    digest, done, position = _Digests(), 0, 0
    started = last_log = time.monotonic()
    zeros = bytes(chunk)
    for start, end in written + [(disk.size, disk.size)]:
        while position < start:
            n = min(chunk, start - position)
            digest.update(zeros[:n])
            position += n
            done += n
        while position < end:
            n = min(chunk, end - position)
            data = _read(disk, position, n)
            if len(data) != n:
                raise PreserveError(f"reading the {label} at {position}: {len(data)} of {n} bytes")
            digest.update(data)
            position += n
            done += n
            if log and time.monotonic() - last_log > 10:
                rate = done / max(1e-6, time.monotonic() - started) / 1e6
                log(f"  hashing the {label}: {done * 100 // max(1, disk.size)}% ({rate:.1f} MB/s, zeros included)")
                last_log = time.monotonic()
    return digest.result()


def verify(source, copy, log, sha256: bool, compare_full: bool, hash_with=None) -> dict:
    """compare(), then with --sha256 the copy's SHA-256 and SHA-384 (one read), with --compare the source's too
    (both must match). hash_with gives {"sha256", "sha384"} (digests_of, digests_by_reading)."""
    hash_with = hash_with or digests_of
    verification = compare(source, copy, log)
    if sha256 or compare_full:
        log("hashing the copy")
        copied = hash_with(copy, log, "copy")
        verification["sha256"], verification["sha384"] = copied["sha256"], copied["sha384"]
        if compare_full:
            log("hashing the source")
            read = hash_with(source, log, "source")
            verification["source_sha256"], verification["source_sha384"] = read["sha256"], read["sha384"]
            verification["full_match"] = read == copied
            verification["ok"] = verification["ok"] and verification["full_match"]
    return verification


def meta_value(value) -> str:
    """A blob metadata value as an HTTP header carries it: ASCII. A disk's saved name can be any Unicode, which a
    header cannot hold, so the copy failed before it began (the engineering review's D-208): non-ASCII, control
    characters and "%" are percent-encoded as UTF-8, everything else kept as it is, so an ASCII name reads unchanged."""
    from urllib.parse import quote

    return quote(str(value), safe="".join(chr(c) for c in range(0x20, 0x7F) if chr(c) != "%"))


def save_custody(record: dict, custody_dir: Path, filename: str) -> Path:
    """The chain-of-custody record as JSON, readable by its owner only, in a new file: a record already there (an
    earlier run's, say one that did not verify) is never replaced, and a symlink in its place is never followed.
    The name is `filename`, or when that is taken, `filename` with the time (and a counter) before `.json`."""
    text = json.dumps(record, indent=2) + "\n"
    from . import private

    private.mkdir(custody_dir)
    stem = filename[:-len(".json")] if filename.endswith(".json") else filename
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    names = [filename] + [f"{stem}.{stamp}{f'-{n}' if n else ''}.json" for n in range(100)]
    for name in names:
        local = custody_dir / name
        try:
            fd = private.open_new(local, os.O_WRONLY | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0))
        except FileExistsError:
            continue
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        return local
    raise PreserveError(f"could not save the chain-of-custody record in {custody_dir}: {len(names)} names taken")


SAMPLE_ALIGN = 4096


def sample_windows(ranges: list, seed: int, count: int) -> list[tuple[int, int]]:
    """`count` windows of up to SAMPLE bytes drawn by `seed` from anywhere in `ranges` ([(start, end)], merged): each
    a byte drawn evenly over all their bytes, its window starting there (aligned down to SAMPLE_ALIGN, never before
    its range) and ending at most at its range's end. The same ranges and seed give the same windows."""
    total = sum(b - a for a, b in ranges)
    if total <= 0 or count <= 0:
        return []
    rng = random.Random(seed)
    out = []
    for _ in range(count):
        at = rng.randrange(total)
        for a, b in ranges:
            if at < b - a:
                offset = max(a, (a + at) // SAMPLE_ALIGN * SAMPLE_ALIGN)
                out.append((offset, min(SAMPLE, b - offset)))
                break
            at -= b - a
    return out


def compare(source, copy, log, samples: int = SAMPLES) -> dict:
    """What can be checked cheaply: sizes, written ranges, sampled hashes, the volumes cdexp finds."""
    from .disk import volumes

    result: dict = {"size_matches": source.size == copy.size}
    src_ranges = _merged(getattr(source, "allocated", None)) if getattr(source, "allocated", None) is not None else None
    dst_ranges = _merged(getattr(copy, "allocated", None)) if getattr(copy, "allocated", None) is not None else None
    if src_ranges is not None and dst_ranges is not None:
        result["written_ranges"] = {"source": len(src_ranges), "copy": len(dst_ranges),
                                    "source_bytes": sum(b - a for a, b in src_ranges),
                                    "copy_bytes": sum(b - a for a, b in dst_ranges),
                                    "match": src_ranges == dst_ranges}
    picks = [(0, min(SAMPLE, source.size))]
    if source.size > SAMPLE:
        picks.append((source.size - SAMPLE, SAMPLE))
    # Unpredictable picks: with a seed anyone could work out (the size, as before), whoever can write to the copy
    # could change it only where no sample looks. And drawn from anywhere in the written bytes: drawn from each
    # written range's first MiB only (as before), a disk written in one range was sampled at its first and last MiB
    # whatever the seed (the post-quantum evidence review, 2026-12-11). The seed, the frame and the offsets go into
    # the result (the custody record), so the check can be repeated exactly (sample_windows).
    seed = secrets.randbits(64)
    eligible = src_ranges if src_ranges else [(0, source.size)]
    picks = sorted(set(picks + sample_windows(eligible, seed, samples)))
    mismatched = []
    for offset, length in picks:
        a = bulkhash.sha256(_read(source, offset, length)).hexdigest()
        b = bulkhash.sha256(_read(copy, offset, length)).hexdigest()
        if a != b:
            mismatched.append(offset)
    result["samples"] = {"count": len(picks), "bytes": sum(n for _, n in picks), "mismatched_offsets": mismatched,
                         "seed": seed, "offsets": [offset for offset, _ in picks],
                         "frame": {"from": "written ranges" if src_ranges else "the whole disk",
                                   "ranges": len(eligible), "eligible_bytes": sum(b - a for a, b in eligible),
                                   "window": SAMPLE, "drawn": samples, "align": SAMPLE_ALIGN,
                                   "plus": "the first and last MiB",
                                   "claim": "sampled ranges equal; not the whole disk (that is --sha256 or "
                                            "--compare's full hash)"}}
    log(f"  {len(picks)} sampled ranges: {'all match' if not mismatched else f'{len(mismatched)} differ'}")

    def layout(disk):
        return [{"label": v.label, "offset": v.offset, "size": v.size, "fs": v.fs_type} for v in volumes(disk)]

    try:
        src_layout, dst_layout = layout(source), layout(copy)
        result["volumes"] = {"source": src_layout, "match": src_layout == dst_layout}
    except Exception as exc:   # a layout cdexp cannot read is a note, not a failed preservation
        result["volumes"] = {"error": f"{type(exc).__name__}: {exc}"}
    result["ok"] = (result["size_matches"] and not mismatched
                    and result.get("written_ranges", {}).get("match", True)
                    and result.get("volumes", {}).get("match", True))
    return result


def wait_for_copy(store: Storage, url: str, log, poll: float = 5.0, timeout: float | None = None) -> dict:
    started, last = time.monotonic(), ""
    while True:
        props = store.properties(url)
        if props is None:
            raise PreserveError("the destination blob disappeared while copying")
        status = props.get("x-ms-copy-status", "")
        progress = props.get("x-ms-copy-progress", "")
        if not status:
            raise PreserveError("the destination blob is not a copy (Azure reports no copy status for it): it was "
                                "uploaded or written some other way")
        if status == "success":
            return props
        if status in ("failed", "aborted"):
            raise PreserveError(f"the copy {status}: {props.get('x-ms-copy-status-description', '')}")
        if progress != last:
            done, _, total = progress.partition("/")
            if done and total and total != "0":
                log(f"  copying: {int(done) * 100 // int(total)}% ({int(done) >> 20} of {int(total) >> 20} MiB)")
            last = progress
        if timeout is not None and time.monotonic() - started > timeout:
            raise PreserveError("the copy is still running; rerun with --resume to wait for it and verify")
        time.sleep(poll)


def examiner() -> str:
    from .azure import AzureError, az

    try:
        return az("account", "show", "--query", "user.name") or "unknown"
    except AzureError:
        return "unknown"


def preserve(name: str, source_url: str, source_info: dict, account: str, container: str, blob: str, *, log,
             create_container: bool = False, resume: bool = False, sha256: bool = False, compare_full: bool = False,
             legal_hold: str | None = None, retention_days: int | None = None, subscription: str | None = None,
             custody_dir: Path, read_url=None, tool_version: str = "",
             command: str = "") -> dict:
    """Copy, verify and record. `read_url(account, container, blob)` returns a short read-only SAS for the copy."""
    from .blob import RemoteDisk, redact

    from .build import libraries

    record: dict = {"tool": "Cloud Disk Explorer", "version": tool_version, "libraries": libraries(), "command": command,
                    "examiner": examiner(), "host": socket.gethostname(), "started": _now(),
                    "source": {"name": name, "url": redact(source_url), **source_info}}
    store = Storage(storage_token())
    if not store.container_exists(account, container):
        if not create_container:
            raise PreserveError(f"no container {container!r} in {account} (or no access to it); --create-container "
                                f"makes it")
        log(f"creating container {account}/{container}")
        store.create_container(account, container)
    url = blob_url(account, container, blob)
    record["destination"] = {"account": account, "container": container, "blob": blob, "url": url}
    log(f"reading the source ({redact(source_url)})")
    source = RemoteDisk(source_url)   # not through the page cache: hashing would keep a whole second copy
    record["source"].update(size=source.size, etag=source.etag, last_modified=source.last_modified,
                            blob_type=source.blob_type)
    existing = store.properties(url)
    if existing is not None and not resume:
        raise PreserveError(f"{account}/{container}/{blob} already exists; choose another name, or --resume --compare "
                            f"to wait for and verify a copy started earlier")
    if existing is not None and not compare_full:
        # Anyone allowed to write the container can put a lookalike there, and the default checks are sampled: only
        # reading both sides in full shows the blob is a copy of this source (as `aws`/`gcp preserve --resume`).
        raise PreserveError(f"{account}/{container}/{blob} was started by an earlier run (or put there some other "
                            f"way): resume with --compare, which hashes the source and the copy and compares them")
    if existing is None:
        metadata = {"cdexpsource": name, "cdexppreserved": record["started"]}
        log(f"starting the server-side copy to {account}/{container}/{blob}")
        started = store.start_copy(url, source_url, metadata)
        record["destination"]["copy_id"] = started["copy_id"]
    else:
        log("waiting for the copy started earlier")
        record["destination"]["copy_id"] = existing.get("x-ms-copy-id")
        record["destination"]["resumed"] = "the copy was started by an earlier run; this run waited for it and verified"
    props = wait_for_copy(store, url, log)
    record["destination"].update(copy_status=props.get("x-ms-copy-status"),
                                 copy_completed=props.get("x-ms-copy-completion-time"),
                                 copy_source=_plain(props.get("x-ms-copy-source", "")) or None,
                                 size=int(props.get("content-length", 0)), etag=props.get("etag", "").strip('"'),
                                 blob_type=props.get("x-ms-blob-type"))
    if existing is not None:
        # Azure's record of what the earlier copy read. A renewed SAS for the same snapshot can have another URL, so
        # a difference is recorded and shown, and --compare decides.
        matches = record["destination"]["copy_source"] == _plain(source_url)
        record["destination"]["copy_source_matches"] = matches
        if not matches:
            log(f"note: Azure says the copy was made from {record['destination']['copy_source']}, not "
                f"{_plain(source_url)}; --compare checks the content")
    log("copy finished; verifying")
    copy = RemoteDisk(read_url(account, container, blob))
    verification = verify(source, copy, log, sha256, compare_full)
    record["verification"] = verification
    if verification.get("sha256"):
        meta = {"x-ms-meta-cdexpsource": meta_value(name), "x-ms-meta-cdexppreserved": meta_value(record["started"]),
                "x-ms-meta-cdexpsha256": verification["sha256"]}
        # A failure here is recorded, never at the cost of the custody record: on a resumed --compare run it came
        # after the full hash and before the record was saved, which was then lost (the engineering review's D-208)
        try:
            store.call("PUT", url + "?comp=metadata", headers=meta, expect=(200,))
        except Exception as exc:
            record["destination"]["metadata_error"] = (f"the blob's metadata (its SHA-256) was not set: "
                                                       f"{str(exc)[:300]}")
            log(f"warning: {record['destination']['metadata_error']}")
    if verification["ok"]:
        record["protection"] = protect(account, container, legal_hold, retention_days, subscription, log)
    elif legal_hold or retention_days:
        record["protection"] = {"skipped": "the copy did not verify"}
    record["finished"] = _now()
    local = save_custody(record, custody_dir, f"{account}_{container}_{blob.replace('/', '_')}.custody.json")
    # The first run's record keeps BLOB.custody.json (uploads never overwrite); a resumed run's goes beside it.
    suffix = f".custody.{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json" if existing is not None \
        else ".custody.json"
    store.put_block_blob(url + suffix, local.read_bytes(), "application/json")
    record["custody_file"] = str(local)
    log(f"chain-of-custody record: {local} and {account}/{container}/{blob}{suffix}")
    if not verification["ok"]:
        raise PreserveError(f"the copy does not verify (see {local})")
    return record


def protect(account: str, container: str, legal_hold: str | None, retention_days: int | None,
            subscription: str | None, log) -> dict:
    """A legal hold and/or an unlocked time-based retention policy on the container (management plane)."""
    from .azure import az

    done: dict = {}
    sub = {"subscription": subscription} if subscription else {}
    if legal_hold:
        az("storage", "container", "legal-hold", "set", "--account-name", account, "--container-name", container,
           "--tags", legal_hold, **sub)
        done["legal_hold"] = legal_hold
        log(f"legal hold {legal_hold!r} set on {account}/{container}")
    if retention_days:
        az("storage", "container", "immutability-policy", "create", "--account-name", account,
           "--container-name", container, "--period", str(retention_days), **sub)
        done["retention_days"] = retention_days
        done["retention_state"] = "unlocked (lock it yourself in the portal or with az when ready; locking is final)"
        log(f"time-based retention of {retention_days} days (unlocked) on {account}/{container}")
    return done
