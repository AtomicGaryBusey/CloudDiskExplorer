"""check-image --sample: the checksums of a chosen share of an image's chunks, and no more.

A sample verifies nothing about the image as a whole: no stored hash of the media is computed, and the chunks not
chosen are not read. Every result says so, and `verified` is False.

What can be sampled: chunks that carry a checksum of their own. EnCase E01 and Ex01: each stored chunk's Adler-32 (a
compressed one's, in its zlib framing); an Ex01 chunk stored without one, or filled from a pattern in its table, has
none. AFF4: chunks with a block hash stored for them (hash-based imaging). AFF stores hashes of the whole media only.

Choice: the eligible chunks are cut into as many equal stretches as there are chunks to read, and SHA-256 of the seed
and the stretch's number picks one in each. So the sample spreads over the whole image, the same seed and share give
the same chunks on any machine and Python, and a seed made with `secrets` cannot be known by whoever wrote the image.

Resume: chunk checks can go on where they stopped; a whole-image hash cannot (hashlib's state cannot be saved), so
there is none here. Progress is one JSON file in the cache, named from the image's source and holding the image's
identity (size, stored hashes, chunk tables, segment files); a changed image is not continued. It cannot see a byte
rewritten in place with the file's size and time put back, and chunks checked in an earlier run are not read again.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import secrets
import struct
import time
from decimal import Decimal, InvalidOperation, ROUND_CEILING
from pathlib import Path

from . import private
from .bounded import Capped

FORMAT = 1
MAX_FINDINGS = 1000          # damaged chunks listed (and kept in the progress file); every one is counted
SAVE_SECONDS = 5             # progress saved, and said, at least this often
BATCH = 1024                 # chunks fetched ahead at once (remote images)
MAX_SEED = 2 ** 63
NO_HASH = object()           # a chosen AFF4 chunk for which no block hash is stored


class SampleError(SystemExit):
    """Why a sample cannot be taken or continued."""


def parse_share(value) -> str:
    """A share in percent, above 0 and at most 100 ("5", "0.5", "5%"), in one written form; ValueError otherwise."""
    text = str(value).strip().removesuffix("%").strip()
    try:
        share = Decimal(text)
    except InvalidOperation:
        raise ValueError(f"not a percentage: {str(value)[:40]!r}") from None
    if isinstance(value, bool) or not share.is_finite() or not 0 < share <= 100:
        raise ValueError(f"a percentage above 0 and at most 100, not {str(value)[:40]!r}")
    return format(share.normalize(), "f")


def count_for(share: str, eligible: int) -> int:
    return int((Decimal(eligible) * Decimal(share) / 100).to_integral_value(ROUND_CEILING))


def pick(seed: int, j: int, count: int, eligible: int) -> int:
    """The `j`th of `count` chunks out of `eligible`: one in its own stretch, so ascending and never twice."""
    low, high = j * eligible // count, (j + 1) * eligible // count
    return low + int.from_bytes(hashlib.sha256(f"{seed}:{j}".encode()).digest()[:16], "big") % (high - low)


def progress_path(cache, source: str) -> Path:
    """Where the progress for `source` is kept: named from the source, its credentials (a SAS, a signature) left out, so
    a renewed one finds it again and a changed image at the same place is noticed."""
    from .blob import content_query, redact

    name = str(source)
    if name.startswith(("http://", "https://")):
        name = redact(name) + "?" + content_query(name)
    elif os.path.exists(name):
        name = os.path.abspath(name)
    return Path(cache) / "check-image" / f"{hashlib.sha256(name.encode('utf-8', 'surrogatepass')).hexdigest()[:32]}.json"


# -- the image's chunks -----------------------------------------------------------------------------------


def _file_identity(fh, name: str) -> str | None:
    """What changes when this file does, or None where nothing shows it."""
    from .blob import STRONG

    version = getattr(fh, "version", None)
    if version is not None:                       # a remote source: only a strong ETag ties reads to one version
        return str(fh.identity) if version == STRONG else None
    if getattr(fh, "identity", None):
        return str(fh.identity)
    try:
        stat = os.fstat(fh.fileno())
    except (OSError, AttributeError, ValueError):
        if not str(name).startswith("inner:"):        # a file inside a local image changes when that image does
            return None
        from .inner import split_outer

        outer, name = split_outer(str(name))
        if not os.path.exists(outer):
            return None
        stat = os.stat(outer)
        return f"{stat.st_size}|{stat.st_mtime_ns}|{name}"
    return f"{stat.st_size}|{stat.st_mtime_ns}"


class EwfChunks:
    """An E01's or Ex01's chunks."""

    def __init__(self, image):
        self.image, self.evidence = image, image.evidence
        self.total = len(image.chunks)
        unchecked = [i for i, c in enumerate(image.chunks)
                     if getattr(c, "pattern", None) is not None
                     or not (c.compressed or getattr(c, "checksummed", True))]
        if unchecked:
            skip = set(unchecked)
            self.eligible = [i for i in range(self.total) if i not in skip]
        else:
            self.eligible = range(self.total)
        self.why_none = "no chunk of this image has a checksum of its own"
        stored = [n for n in ("md5", "sha1") if getattr(self.evidence, n)]
        self.stored = " and ".join(n.upper() for n in stored) or "none stored"

    def check(self, chunk: int):
        from .ewf import EwfReadError

        try:
            self.image.chunk_data(chunk)          # reads it and checks its checksum
        except EwfReadError as exc:
            size = self.image.chunk_size
            return {"offset": chunk * size, "length": min(size, self.image.size - chunk * size),
                    "what": f"damaged chunk: {exc}", "finding": True}
        return None

    def prefetch(self, chunks, progress) -> None:
        fetch = getattr(self.image, "prefetch_ranges", None)
        if fetch is not None:
            size = self.image.chunk_size
            fetch([(i * size, size) for i in chunks], progress)

    def identity(self) -> dict | None:
        files = [_file_identity(fh, name) for fh, name in zip(self.image.segments, self.image.names)]
        if None in files:
            return None
        table = hashlib.sha256()
        for c in self.image.chunks:
            table.update(struct.pack("<IQQ??", c.segment, c.offset, c.end, c.compressed,
                                     getattr(c, "checksummed", True)))
        return {"size": self.image.size, "stored hashes": [self.evidence.md5, self.evidence.sha1],
                "set GUID": self.evidence.media.guid, "chunk tables": table.hexdigest(), "files": files}

    def metadata_findings(self) -> list[dict]:
        """What the image's own records say, at no cost: sectors not read at acquisition, repaired tables."""
        sector = self.evidence.media.bytes_per_sector
        rows = [{"offset": first * sector, "length": count * sector, "finding": True,
                 "what": f"sectors {first}-{first + count - 1} could not be read when the image was made "
                         "(stored as zeros)"} for first, count in self.evidence.errors]
        if self.evidence.table_repairs:
            rows.append({"offset": 0, "length": 0, "finding": True,
                         "what": f"{self.evidence.table_repairs} chunk table(s) failed their checksum; their table2 "
                                 "copy was used"})
        return rows

    @property
    def metadata_damage(self) -> bool:
        return bool(self.evidence.table_repairs)


class Aff4Chunks:
    """An AFF4 image's chunks that have block hashes stored (the streams of it that use hash-based imaging)."""

    metadata_damage = False

    def __init__(self, image):
        from .aff4 import _ImageStream

        self.image = image
        self.total, self.streams, ends, end = 0, [], [], 0
        hashes = []
        for stream in [s for s in image._all_streams() if isinstance(s, _ImageStream)]:
            chunks = -(-stream.size // stream.chunk)
            self.total += chunks
            hashes += [f"{stream.urn} {k} {v}" for k, v in sorted(stream.hashes.items())]
            algos = stream.block_hash_algos()
            if algos:
                self.streams.append((stream, algos))
                end += chunks
                ends.append(end)
        self.ends, self.eligible, self.hashes = ends, range(end), hashes
        self.why_none = ("this AFF4 image stores no hash for each chunk (AFF4's hash-based imaging), so there is nothing "
                         "to sample: run check-image without --sample")
        self.stored = "the streams' hashes" if hashes else "none stored for a stream"

    def check(self, unit: int):
        import bisect

        from .aff4 import Aff4ReadError

        at = bisect.bisect_right(self.ends, unit)
        stream, algos = self.streams[at]
        n = unit - (self.ends[at - 1] if at else 0)
        row = {"offset": None, "length": min(stream.chunk, stream.size - n * stream.chunk), "finding": True}
        try:
            data = stream.chunk_data(n)
            stored = {algo: stream.stored_block_hash(n, algo, pattern) for algo, pattern in algos.items()}
        except Aff4ReadError as exc:
            return {**row, "what": f"damaged chunk: {exc}"}
        wrong = [algo.upper() for algo, value in stored.items()
                 if value is not None and hashlib.new(algo, data, usedforsecurity=False).digest() != value]
        if wrong:
            return {**row, "what": f"chunk {n} of stream {stream.urn}: its stored {', '.join(wrong)} block hash "
                                   f"differs from its data"}
        return NO_HASH if all(value is None for value in stored.values()) else None

    def prefetch(self, chunks, progress) -> None:
        pass

    def identity(self) -> dict | None:
        containers = {id(c): c for c in self.image.where.values()}.values()
        files, members = [], hashlib.sha256()
        for c in sorted(containers, key=lambda c: c.name):
            files.append(_file_identity(c.fh, c.name))
            for name, info in sorted(c.members.items()):
                members.update(f"{name}\0{info.CRC}\0{info.file_size}\n".encode("utf-8", "surrogatepass"))
        if not files or None in files:
            return None
        return {"size": self.image.size, "stored hashes": self.hashes, "members": members.hexdigest(), "files": files}

    def metadata_findings(self) -> list[dict]:
        return []


def chunks_of(image):
    if getattr(image, "aff_evidence", None) is not None:
        raise SampleError("check-image --sample: cdexp checks an AFF image only whole (its stored hashes are of the whole "
                          "media): run without --sample")
    if getattr(image, "aff4_evidence", None) is not None:
        return Aff4Chunks(image)
    if hasattr(image, "master_stored"):
        raise SampleError("check-image --sample: a DMG has a checksum for each partition, none for a chunk: run without "
                          "--sample")
    if getattr(image, "evidence", None) is None or not hasattr(image, "chunk_data"):
        raise SampleError("check-image checks EnCase (E01), AFF and AFF4 images, and DMGs; this source is not one")
    return EwfChunks(image)


# -- progress ---------------------------------------------------------------------------------------------


def _load(path: Path) -> dict | None:
    """The saved progress, None where there is none; refused where it is not what this writes."""
    try:
        state = json.loads(private.read_text(path))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError) as exc:
        state = exc
    try:
        if not (state["cdexp"] == FORMAT and isinstance(state["image"], dict) and isinstance(state["share"], str)
                and all(type(state[k]) is int and state[k] >= 0
                        for k in ("seed", "count", "next", "checked", "no_hash", "damaged"))
                and state["next"] <= state["count"] and isinstance(state["started"], str)
                and all(isinstance(r, dict) and isinstance(r["what"], str) and type(r["length"]) is int
                        and (r["offset"] is None or type(r["offset"]) is int) for r in state["findings"])):
            raise ValueError
    except (TypeError, KeyError, ValueError):
        raise SampleError(f"check-image: the progress file {path} cannot be read: not continued. Run without --resume "
                          f"to start again") from None
    return state


def run(image, log, progress: Path | None, share: str, seed: int | None = None, resume: bool = False):
    """(findings, summary) of a sample of `image`'s chunk checksums, kept in the file `progress` until it is done."""
    began = last_said = time.monotonic()
    units = chunks_of(image)
    eligible = len(units.eligible)
    if not eligible:
        raise SampleError(f"check-image --sample: {units.why_none}")
    identity = units.identity() if progress is not None else None
    if resume and identity is None:
        raise SampleError("check-image --resume: nothing shows whether this source has changed (a remote source with no "
                          "strong ETag, or a file that cannot be asked), so no progress is kept for it: run without "
                          "--resume")
    state = _load(progress) if resume else None
    notes = []
    if state is not None:
        if state["image"] != identity:
            differs = ", ".join(k for k in identity if state["image"].get(k) != identity[k]) or "its identity"
            raise SampleError(f"check-image: the image is not the one the progress was kept for ({differs} differ): not "
                              f"continued. Run without --resume to start again")
        if state["share"] != share or (seed is not None and seed != state["seed"]):
            raise SampleError(f"check-image: the progress kept is of --sample {state['share']} --seed {state['seed']}; "
                              f"give the same, or run without --resume to start again")
        if state["count"] != count_for(share, eligible):
            raise SampleError("check-image: the progress kept counts other chunks than this image has: not continued. "
                              "Run without --resume to start again")
        seed = state["seed"]
    else:
        if resume:
            notes.append("no progress was kept for this image: started from the beginning")
        state = {"cdexp": FORMAT, "image": identity, "share": share, "count": count_for(share, eligible),
                 "seed": secrets.randbits(48) if seed is None else seed, "next": 0, "checked": 0, "no_hash": 0,
                 "damaged": 0, "findings": [],
                 "started": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")}
        seed = state["seed"]
    count, earlier = state["count"], state["next"]
    damaged = Capped(MAX_FINDINGS)
    damaged.items = list(state["findings"])[:MAX_FINDINGS]
    keep = identity is not None

    def save() -> None:
        nonlocal keep
        if not keep:
            return
        state["findings"] = damaged.items
        try:
            private.mkdir(progress.parent)
            private.write_text(progress, json.dumps(state))
        except OSError as exc:
            keep = False
            log(f"progress cannot be saved ({exc}): an interrupted run will start again")

    save()      # before the first chunk: a run stopped at once still keeps its seed
    log(f"sampling {count} of {eligible} chunks (seed {seed})"
        + (f"; continuing: {earlier} already checked" if earlier else "")
        + (f"; an interrupted run continues with --sample {share} --resume" if keep else ""))

    def fetching(_done, _of):
        nonlocal last_said
        if time.monotonic() - last_said >= SAVE_SECONDS:       # and so a GUI job's cancel, as in the full check
            log(f"checking chunk {state['next']} of {count} in the sample, fetching the next ones")
            last_said = time.monotonic()

    saved = time.monotonic()
    try:
        while state["next"] < count:
            j = state["next"]
            if j == earlier or j % BATCH == 0:
                units.prefetch([units.eligible[pick(seed, i, count, eligible)]
                                for i in range(j, min(count, j - j % BATCH + BATCH))], fetching)
            now = time.monotonic()
            if now - saved >= SAVE_SECONDS:
                save()
                saved = now
            if now - last_said >= SAVE_SECONDS:
                log(f"checking chunk {j} of {count} in the sample ({100 * j // count}%)")
                last_said = now
            found = units.check(units.eligible[pick(seed, j, count, eligible)])
            if found is NO_HASH:
                state["no_hash"] += 1
            else:
                state["checked"] += 1
                if found is not None:
                    state["damaged"] += 1
                    damaged.add(found)
            state["next"] = j + 1
    except BaseException:
        save()
        raise
    if progress is not None:
        try:
            os.unlink(progress)        # done: the next run is a new sample
        except OSError:
            pass

    rows = [dict(r) for r in damaged.items]
    unlisted = state["damaged"] - len(rows)
    if unlisted > 0:
        rows.append({"offset": None, "length": 0, "finding": True,
                     "what": f"{unlisted} more damaged chunk(s), not listed (the first {MAX_FINDINGS} are)"})
    rows += units.metadata_findings()
    rows.sort(key=lambda r: (r["offset"] is None, r["offset"] or 0))
    bad = bool(state["damaged"]) or units.metadata_damage
    checked = state["checked"]
    result = (f"A SAMPLE, NOT A VERIFICATION: {checked} of {eligible} chunk checksums read, "
              f"{state['damaged']} damaged; {eligible - checked} not checked; no whole-image hash was computed or "
              f"compared, so this image is NOT verified")
    summary = {"result": result, "image": image.describe(), "sample": f"{share}% of the chunks with a checksum of "
                                                                     f"their own",
               "seed": seed, "chunks chosen by": "one in each of as many equal stretches of the image, picked by "
                                                 "SHA-256 of the seed",
               "chunks in the image": units.total, "chunks with a checksum of their own": eligible,
               "chunks in the sample": count, "chunks checked": checked,
               "chosen chunks with no stored hash": state["no_hash"] or None,
               "checked in an earlier run": f"{earlier} of the sample (the run of {state['started']}); not read again"
                                            if earlier else None,
               "damaged chunks": state["damaged"], "damage found": bad,
               "whole-image hash": f"NOT verified ({units.stored}): run without --sample",
               "notes": "; ".join(notes) or None,
               "seconds": round(time.monotonic() - began, 1), "verified": False}
    return rows, summary
