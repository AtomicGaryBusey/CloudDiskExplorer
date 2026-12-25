"""Seekable views of compressed data, and the archive helpers that read through them.

`Decompressed` makes a compressed stream (gzip, bzip2, xz, a raw deflate or LZMA stream inside a zip or 7z
archive) readable at any offset. It decompresses forward from the nearest known state: for zlib streams
(gzip, deflate) a copy of the decompressor is kept every 16 MiB of output on the first pass, so a later read
restarts close by; bzip2 and LZMA decompressors cannot be copied, so a read behind the current position starts
again from the beginning. Compressed input is fetched ahead in large batches when the archive is remote.
A large .bz2 or .xz file is read by its blocks instead (IndexedBzip2, IndexedXz), and a .zst of several frames by
its frames (IndexedZstd): a read decodes only its own.
"""

from __future__ import annotations

import bz2
from collections import OrderedDict
import contextlib
import io
import os
import lzma
import threading
import zlib

from .. import seeking
from ..account import handed
from ..blob import FAILED_REQUESTS
from ..unread import unanswered

_progress = threading.local()   # this thread's hook for long decompressions (progress_hook)
PROGRESS_EVERY = 1 << 30        # output bytes between calls of the hook

CHECKPOINT = 16 << 20   # output bytes between kept zlib states
CHUNK = 256 << 10       # compressed bytes fed at a time
AHEAD = 32 << 20        # compressed bytes fetched ahead from a remote archive


class ArchiveError(Exception):
    pass


@contextlib.contextmanager
def progress_hook(callback):
    """Call `callback(bytes decompressed)` every PROGRESS_EVERY bytes while this thread decompresses a stream of unknown
    size to the end (a .gz/.bz2/.xz file is decompressed once to learn its size): the index build reports progress,
    and the GUI's index job can stop there when it is cancelled (a decompression bomb costs time, not memory)."""
    previous = getattr(_progress, "callback", None)
    _progress.callback = callback
    try:
        yield
    finally:
        _progress.callback = previous


def root_of(fh):
    """The disk object under a chain of SubFile windows, and the offset of `fh` in it."""
    from ..disk import SubFile

    offset = 0
    while isinstance(fh, SubFile):
        offset += fh.offset
        fh = fh.parent
    return fh, offset


class Prefetcher:
    """Fetches compressed input ahead in large batches when the disk under `fh` is remote."""

    def __init__(self, fh):
        root, self.base = root_of(fh)
        self.prefetch = getattr(root, "prefetch_ranges", None)
        self.until = 0

    def need(self, offset: int, end: int | None) -> None:
        if self.prefetch is None or offset < self.until:
            return
        stop = offset + AHEAD if end is None else min(end, offset + AHEAD)
        if stop > offset:
            try:
                with FAILED_REQUESTS.apart(once=True):
                    self.prefetch([(self.base + offset, stop - offset)])
            except Exception:
                pass  # a plain read follows anyway, and is the one that counts
            self.until = stop


# -- decompressor adapters: decompress(data, max) -> bytes, plus eof / needs_input / unused_data ---------

class _Zlib:
    copyable = True

    def __init__(self, wbits: int, zdict: bytes | None = None, obj=None):
        self.wbits = wbits
        self.obj = obj or (zlib.decompressobj(wbits, zdict=zdict) if zdict else zlib.decompressobj(wbits))
        self.tail = b""
        self.needs_input = True

    def decompress(self, data: bytes, limit: int) -> bytes:
        try:
            out = self.obj.decompress(self.tail + data, limit)
        except zlib.error as exc:
            raise ArchiveError(f"corrupt compressed data: {exc}") from None
        self.tail = self.obj.unconsumed_tail
        self.needs_input = not self.tail and len(out) < limit
        return out

    @property
    def eof(self):
        return self.obj.eof

    @property
    def unused_data(self):
        return self.obj.unused_data

    def copy(self):
        clone = _Zlib(self.wbits, obj=self.obj.copy())
        clone.tail, clone.needs_input = self.tail, self.needs_input
        return clone


def _reason(exc: Exception) -> str:
    """Why data was not decompressed. Two of the zstd library's reasons are not damage, and are not called so."""
    text = str(exc)
    if "Dictionary mismatch" in text:
        return "the Zstandard data was compressed with a dictionary, which the archive does not hold (zstd -D)"
    if "requires too much memory" in text:
        return ("the Zstandard data needs a window of over 128 MiB of memory, more than cdexp gives it (zstd --long=28 "
                "or more; `zstd -d --long=31` decompresses it)")
    return f"corrupt compressed data: {text}"


class _Std:
    """bz2 and lzma decompressor objects (they buffer input themselves; they cannot be copied), and Python 3.14's
    Zstandard one, whose ZstdError derives from Exception alone (`errors`: it escaped as itself, not ArchiveError,
    found by the Linux ARM64 session on 3.14, 2026-12-03)."""
    copyable = False

    def __init__(self, obj, errors: tuple = ()):
        self.obj = obj
        self.errors = (OSError, EOFError, lzma.LZMAError, ValueError, *errors)

    def decompress(self, data: bytes, limit: int) -> bytes:
        try:
            return self.obj.decompress(data, limit)
        except self.errors as exc:
            raise ArchiveError(_reason(exc)) from None

    @property
    def eof(self):
        return self.obj.eof

    @property
    def needs_input(self):
        return self.obj.needs_input

    @property
    def unused_data(self):
        return self.obj.unused_data


class _Copy:
    """Stored data (7z's Copy coder) as a decompressor, so filters can follow it."""
    copyable = False

    def __init__(self):
        self.buffer = b""
        self.eof = False
        self.unused_data = b""

    def decompress(self, data: bytes, limit: int) -> bytes:
        self.buffer += data
        out, self.buffer = self.buffer[:limit], self.buffer[limit:]
        return out

    @property
    def needs_input(self):
        return not self.buffer


class Filtered:
    """`inner`'s output run through liblzma's branch converters (BCJ for x86, ARM, ...) or Delta.

    liblzma applies those filters only in front of LZMA or LZMA2, so the output is passed through as LZMA2
    "uncompressed" chunks. Where the output ends (the inner stream's end, or `size` bytes for LZMA1, which has no
    end marker here), the LZMA2 end marker lets the filters give up the last bytes they hold back."""
    copyable = False

    def __init__(self, inner, filters: list, size: int | None = None):
        self.inner, self.size = inner, size
        self.outer = lzma.LZMADecompressor(lzma.FORMAT_RAW,
                                           filters=filters + [{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}])
        self.total = 0
        self.first = True
        self.ended = False

    def decompress(self, data: bytes, limit: int) -> bytes:
        feed = b""
        if self.outer.needs_input and not self.ended:
            raw = self.inner.decompress(data, max(limit, 1 << 16))
            if self.size is not None:
                raw = raw[:max(0, self.size - self.total)]
            self.total += len(raw)
            chunks = []
            for i in range(0, len(raw), 1 << 16):
                piece = raw[i:i + (1 << 16)]
                chunks.append(bytes([1 if self.first else 2]) + (len(piece) - 1).to_bytes(2, "big") + piece)
                self.first = False
            if self.inner.eof or (self.size is not None and self.total >= self.size):
                chunks.append(b"\0")
                self.ended = True
            feed = b"".join(chunks)
        try:
            return self.outer.decompress(feed, limit)
        except (lzma.LZMAError, EOFError) as exc:
            raise ArchiveError(f"corrupt filtered data: {exc}") from None

    @property
    def needs_input(self):
        return self.outer.needs_input and not self.ended and self.inner.needs_input

    @property
    def eof(self):
        return self.outer.eof

    @property
    def unused_data(self):
        return b""


def deflate():
    return _Zlib(-15)


def gzip_member():
    return _Zlib(31)  # gzip header and trailer, with the CRC-32 and size checked


def bzip2():
    return _Std(bz2.BZ2Decompressor())


def xz():
    return _Std(lzma.LZMADecompressor(lzma.FORMAT_XZ))


def lzma_raw(filters):
    return lambda: _Std(lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=filters))


def lzma1_filter(props: bytes) -> dict:
    """The LZMA1 filter from its 5 property bytes (lc/lp/pb, dictionary size)."""
    if len(props) < 5:
        raise ArchiveError("short LZMA properties")
    d = props[0]
    lc, rest = d % 9, d // 9
    lp, pb = rest % 5, rest // 5
    return {"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb,
            "dict_size": max(4096, int.from_bytes(props[1:5], "little"))}


def lzma2_filter(props: bytes) -> dict:
    p = props[0] if props else 0
    if p > 40:
        raise ArchiveError(f"bad LZMA2 dictionary property {p}")
    size = 0xFFFFFFFF if p == 40 else (2 | (p & 1)) << (p // 2 + 11)
    return {"id": lzma.FILTER_LZMA2, "dict_size": max(4096, size)}


class _Zstd:
    """A Zstandard frame: Python 3.14's compression.zstd when present, else the `zstandard` package. Input is fed
    4 KiB at a time, so a frame that expands enormously cannot fill memory before the output is taken."""
    copyable = False

    def __init__(self):
        try:
            from compression import zstd   # Python 3.14

            self.std = _Std(zstd.ZstdDecompressor(), errors=(zstd.ZstdError,))
            return
        except ImportError:
            self.std = None
        try:
            import zstandard
        except ImportError:
            raise ArchiveError("Zstandard data needs Python 3.14, or the zstandard package "
                               "(pip install -e \".[zstd]\" in the checkout)") from None
        self.obj = zstandard.ZstdDecompressor().decompressobj()
        self.pending = b""
        self.buffer = b""

    def decompress(self, data: bytes, limit: int) -> bytes:
        if self.std is not None:
            return self.std.decompress(data, limit)
        self.pending += data
        try:
            while len(self.buffer) < limit and self.pending and not self.obj.eof:
                piece, self.pending = self.pending[:4096], self.pending[4096:]
                self.buffer += self.obj.decompress(piece)
        except Exception as exc:   # zstandard.ZstdError
            raise ArchiveError(_reason(exc)) from None
        out, self.buffer = self.buffer[:limit], self.buffer[limit:]
        return out

    @property
    def eof(self):
        if self.std is not None:
            return self.std.eof
        return self.obj.eof and not self.buffer

    @property
    def needs_input(self):
        if self.std is not None:
            return self.std.needs_input
        return not self.buffer and not self.pending and not self.obj.eof

    @property
    def unused_data(self):
        if self.std is not None:
            return self.std.unused_data
        return self.obj.unused_data + self.pending


def zstd():
    return _Zstd()


# Members that may follow one another (concatenated gzip, bzip2 and xz streams): their first bytes.
NEXT_MEMBER = {"gzip": b"\x1f\x8b", "bzip2": b"BZh", "xz": b"\xfd7zXZ\x00", "zstd": b"\x28\xb5\x2f\xfd"}


def zstd_skippable(head: bytes) -> bool:
    """Whether `head` starts a Zstandard skippable frame (magic 0x184D2A50 to 0x184D2A5F): pzstd puts one before
    every frame, the seekable format one after the last."""
    return len(head) >= 4 and head[1:4] == b"\x2a\x4d\x18" and head[0] & 0xF0 == 0x50


def past_skippable(fh, at: int, end: int | None = None) -> int:
    """The offset after the skippable frames at `at` (`at` itself if there are none, or if they run past `end`).
    No count limits them: each moves on at least 8 bytes, so the file's size does, and a limit let a crafted file
    hide every frame after 65,536 empty ones behind a message blaming damage (found by the Windows ARM64 session,
    2026-12-03). Read through a 1 MiB window, so a long run costs little."""
    start, base, data = at, at, b""
    while True:
        if at + 8 > base + len(data) or at < base:
            fh.seek(at)
            data, base = fh.read(1 << 20), at
        head = data[at - base:at - base + 8]
        if len(head) < 8 or not zstd_skippable(head):
            break
        at += 8 + int.from_bytes(head[4:8], "little")
    if end is not None and at > end:
        return start
    return at
FACTORIES = {"gzip": gzip_member, "bzip2": bzip2, "xz": xz, "zstd": zstd}


class _State:
    __slots__ = ("out", "inp", "dec", "done")

    def __init__(self, out, inp, dec):
        self.out, self.inp, self.dec, self.done = out, inp, dec, False


class Decompressed(io.RawIOBase):
    """A seekable, read-only view of compressed data that starts at `start` in `fh`.

    `packed` limits the compressed input (None: to the end of `fh`). `size` is the decompressed size when known;
    otherwise it is found by decompressing to the end the first time it is asked for. `multi` names a format whose
    streams may be concatenated ("gzip", "bzip2", "xz"): decompression then goes on into the next one.

    `partial`: compressed data that ends before its own end mark is read as far as it goes, and `cut` is then True
    (known once a read reached that point, or `size` was asked for); without it that is an error. Whoever sets it must
    say so of what is read: this is not the whole of what was compressed. Damaged data is an error either way.
    """

    def __init__(self, fh, start: int, packed: int | None, factory, size: int | None = None, multi: str | None = None,
                 partial: bool = False):
        self.fh, self.start = fh, start
        if packed is None:
            fh.seek(0, io.SEEK_END)
            packed = fh.tell() - start
        self.end = start + packed
        self.factory, self.multi = factory, multi
        self._size = size
        self.pos = 0
        self._points: list[tuple[int, int, object]] = [(0, start, None)]   # (output offset, input offset, state)
        self._live: _State | None = None
        self._ahead = Prefetcher(fh)
        self._starts = {start}   # input offsets where a stream begins
        self.trailing = 0   # bytes after the last stream that are not another stream
        self.weak_password = False   # decrypted with a password checked only weakly (ZipCrypto)
        self.partial, self.cut = partial, False

    # -- io.RawIOBase -------------------------------------------------------------------------------------

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size if whence == io.SEEK_END else None, offset, whence)
        return self.pos

    @property
    def members(self) -> int:
        """Concatenated streams seen so far."""
        return len(self._starts)

    @property
    def size(self) -> int:
        if self._size is None:
            state = self._state_at(None)
            callback, reported = getattr(_progress, "callback", None), 0
            while not state.done:
                self._produce(state, 1 << 20)
                if callback is not None and state.out - reported >= PROGRESS_EVERY:
                    reported = state.out
                    callback(state.out)
            self._size = state.out
        return self._size

    def read(self, n=-1):
        if n is None or n < 0:
            n = max(0, self.size - self.pos)
        if self._size is not None:
            n = max(0, min(n, self._size - self.pos))
        if n == 0:
            return b""
        parts, got = [], 0
        try:
            state = self._state_at(self.pos)
            while got < n and not state.done:
                data = self._produce(state, n - got)
                if data:
                    parts.append(data)
                    got += len(data)
        except ArchiveError as exc:
            if self.weak_password and str(exc).startswith("corrupt compressed data"):
                # ZipCrypto checks a password against one byte: 1 wrong password in 256 gets this far
                raise ArchiveError(f"wrong password, or damaged ({exc})") from None
            raise
        self.pos += got
        return b"".join(parts)

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)

    # -- decompression -------------------------------------------------------------------------------------

    def _state_at(self, target: int | None) -> _State:
        """A decompressor positioned at output offset `target` (None: the furthest one known)."""
        live = self._live
        if target is None:
            target = max(self._points[-1][0], live.out if live else 0)
        best = max((p for p in self._points if p[0] <= target), key=lambda p: p[0])
        if live is None or live.out > target or (best[0] > live.out and best[2] is not None):
            out, inp, saved = best
            dec = saved.copy() if saved is not None else self.factory()
            live = self._live = _State(out, inp, dec)
        while live.out < target and not live.done:
            self._produce(live, min(target - live.out, 1 << 20))
        return live

    def _produce(self, state: _State, limit: int) -> bytes:
        try:
            return self._step(state, limit)
        except OSError as exc:
            if unanswered(exc) is not None:     # the decompressor may be past what was given out: begun again from the
                self._live = None               # last checkpoint, or the next read takes sound data for damaged
            raise

    def _step(self, state: _State, limit: int) -> bytes:
        dec = state.dec
        data = b""
        if dec.needs_input:
            if state.inp >= self.end:
                if not dec.eof:
                    if self.partial:
                        return self._last_bytes(state, limit)
                    raise ArchiveError(f"compressed data ends early (at output offset {state.out})")
                state.done = True
                return b""
            self._ahead.need(state.inp, self.end)
            self.fh.seek(state.inp)
            data = self.fh.read(min(CHUNK, self.end - state.inp))
            if not data:
                if self.partial:
                    return self._last_bytes(state, limit)
                raise ArchiveError(f"compressed data cut short at input offset {state.inp}")
            state.inp += len(data)
        out = dec.decompress(data, limit)
        state.out += len(out)
        if dec.eof:
            self._next_member(state)
        elif dec.copyable and state.out >= self._points[-1][0] + CHECKPOINT:
            self._points.append((state.out, state.inp, dec.copy()))
        return out

    def _last_bytes(self, state: _State, limit: int) -> bytes:
        """What the decompressor still holds where the compressed data is cut; then the end."""
        out = state.dec.decompress(b"", limit)
        state.out += len(out)
        if not out:
            self._cut_here(state)
        return out

    def _cut_here(self, state: _State) -> None:
        state.done, self.cut = True, self.cut or True      # (a zip member's says how much is there: kept)
        if self._size is None:
            self._size = state.out

    def _past_zeros(self, at: int) -> int:
        """The offset of the first byte from `at` on that is not zero, or the end."""
        while at < self.end:
            self.fh.seek(at)
            piece = self.fh.read(min(CHUNK, self.end - at))
            kept = len(piece.lstrip(b"\0"))
            at += len(piece) - kept
            if kept or not piece:
                break
        return at

    def _next_member(self, state: _State) -> None:
        """After the end of one stream: the next concatenated one, or the end."""
        rest = state.dec.unused_data
        state.inp -= len(rest)   # the input not used by the stream that ended
        if self.multi:
            self.fh.seek(state.inp)
            head = self.fh.read(16) if state.inp < self.end else b""
            if self.multi == "zstd" and zstd_skippable(head):   # passed over, as zstd passes over them
                skipped = past_skippable(self.fh, state.inp, self.end)
                if skipped > state.inp:
                    state.inp = skipped
                    self.fh.seek(state.inp)
                    head = self.fh.read(16) if state.inp < self.end else b""
                    if not head:
                        state.done = True
                        if self._size is None:
                            self._size = state.out
                        return
                elif self.partial:          # one that runs past the end
                    self._cut_here(state)
                    return
            if self.multi == "xz":   # stream padding: zero bytes, a multiple of four
                after = self._past_zeros(state.inp) if head[:1] == b"\0" else state.inp
                if after > state.inp and (after - state.inp) % 4 == 0:
                    self.fh.seek(after)
                    following = self.fh.read(16) if after < self.end else b""
                    if not following or following.startswith(NEXT_MEMBER["xz"]):
                        state.inp, head = after, following
            if head.startswith(NEXT_MEMBER[self.multi]):
                state.dec = self.factory()
                self._starts.add(state.inp)
                return
            if self.partial and head and NEXT_MEMBER[self.multi].startswith(head):
                self._cut_here(state)       # the first bytes of another stream, and no more
                return
            self.trailing = self.end - state.inp
        state.done = True
        if self._size is None:
            self._size = state.out


# -- gzip with a saved index (indexed_gzip, optional) -------------------------------------------------------
#
# Python's zlib cannot save its state, and resuming a deflate stream needs the bit position of a block, which it
# does not report; so the in-memory checkpoints above are lost when the archive is reopened, and a member late in
# a large .tar.gz means decompressing everything before it again. indexed_gzip (Paul McCarthy, zlib licence; the
# zran algorithm of zlib's examples) keeps seek points with their 32 KiB windows and can save them: the index is
# written beside the disk's other cached data after the first full pass, and read back on reopening.

GZIP_INDEX_MIN = 32 << 20     # smaller archives decompress quickly enough without one
GZIP_SPACING = 16 << 20


def indexed_gzip_available() -> bool:
    try:
        import indexed_gzip  # noqa: F401
    except ImportError:
        return False
    return True


def _gzip_errors() -> tuple:
    """What indexed_gzip raises for data that is cut short or damaged (a failed read of the disk is a plain OSError)."""
    from indexed_gzip.indexed_gzip import CrcError, ZranError

    return ZranError, CrcError, ValueError      # ValueError: no whole index could be built


def _index_dir(fh):
    """Where the disk under `fh` keeps cached data: its cache directory, or for a local file the one the CLI uses.
    None for anything else: a name that is not a local file's path (a file inside an image, say, is named by its
    last component) must not pick up the index of whatever file of that name is in the current directory."""
    root, offset = root_of(fh)
    directory = getattr(root, "cache_path", None)
    raw = getattr(root, "raw", root)   # open(path, "rb") wraps the file in a buffer
    path = raw.name if isinstance(raw, io.FileIO) else None   # a local file (blob.LocalDisk): its path
    if directory is None and isinstance(path, str) and os.path.exists(path):
        import hashlib
        from pathlib import Path

        from .. import cli

        st = os.stat(path)   # the CLI's rule for a local image's cache folder (cli._local_identity)
        key = hashlib.sha256(f"{os.path.abspath(path)}|{st.st_size}|{st.st_mtime_ns}".encode()).hexdigest()[:24]
        directory = Path(cli.CACHE) / f"local-{key}"
    return directory, offset


class IndexedGzip(io.RawIOBase):
    """A gzip stream (one or several members) read through indexed_gzip, its index saved and reused."""

    failed = False      # indexed_gzip gave up (the file is cut short, or damaged): read by the ordinary decompressor
    _cut = None

    def __init__(self, fh):
        import indexed_gzip

        self.fh = fh
        fh.seek(0, io.SEEK_END)
        self.packed = fh.tell()
        fh.seek(0)
        self.gz = indexed_gzip.IndexedGzipFile(fileobj=fh, spacing=GZIP_SPACING, drop_handles=False)
        directory, offset = _index_dir(fh)
        self.index_path = (directory / f"gzip-index-{offset}-{self.packed}.idx") if directory is not None else None
        self.reused = False
        if self.index_path is not None and self.index_path.exists():
            try:
                self.gz.import_index(str(self.index_path))
                self.reused = True
            except Exception:   # an index from another version, or damaged: build a new one
                self.gz = indexed_gzip.IndexedGzipFile(fileobj=fh, spacing=GZIP_SPACING, drop_handles=False)
        self._size = None
        self._plain = None      # the ordinary decompressor, for what indexed_gzip does not report
        self.pos = 0
        self._saved_points = self._points() if self.reused else 0

    @property
    def size(self) -> int:
        if self._size is None:
            try:
                self.gz.build_full_index()
                self._size = self.gz.seek(0, io.SEEK_END)
            except _gzip_errors():
                self.failed = True      # the other reads a cut file as far as it goes, and says where one is damaged
                self._size = self._decompressed().size
            except Exception as exc:
                raise ArchiveError(f"corrupt compressed data: {exc}") from None
            else:
                self._save()
        return self._size

    @property
    def cut(self) -> bool:
        """Whether the file is cut short. indexed_gzip ends there without a word when the last block's data runs out,
        so the size at the file's end is compared with the one it found; where they differ (several members, bytes
        after the last one, a cut file), the ordinary decompressor goes through it."""
        if self._cut is None:
            size = self.size
            self.fh.seek(max(0, self.packed - 4))
            whole = not self.failed and self.fh.read(4) == (size & 0xFFFFFFFF).to_bytes(4, "little")
            if not whole:
                self._decompressed().size
            self._cut = not whole and self._decompressed().cut
            if self._cut:
                self.failed, self._size = True, self._decompressed().size
        return self._cut

    def listed(self) -> None:
        """The tar listing is done: complete the index (the little after the tar's end) and save it."""
        if not self._points():
            self._size = None       # known from a read that reached the end, which makes no seek points in a small file
        self.size
        self._save()

    def _points(self) -> int:
        try:
            return int(self.gz.raw.npoints)   # the BufferedReader's raw file holds the index
        except Exception:
            return 0

    def _save(self, at_least: int = 1) -> None:
        """Save the index when it has grown by `at_least` seek points since it was last saved or read in: a
        partial index is valid (reading past it extends it), so progress is kept as it is made."""
        if self.index_path is None or self._points() - self._saved_points < at_least:
            return
        try:
            self.index_path.parent.mkdir(parents=True, exist_ok=True)
            self.gz.export_index(str(self.index_path))
            self._saved_points = self._points()
        except Exception:
            pass   # an index that cannot be saved costs only time

    def _decompressed(self):
        if self._plain is None:
            self._plain = Decompressed(self.fh, 0, None, FACTORIES["gzip"], multi="gzip", partial=True)
        return self._plain

    @property
    def members(self) -> int:
        stream = self._decompressed()
        stream.size   # counted as the stream is decompressed: to the end, so all of them
        return stream.members

    @property
    def trailing(self) -> int:
        stream = self._decompressed()
        stream.size   # decompressing to the end finds bytes after the last member
        return stream.trailing

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size if whence == io.SEEK_END else None, offset, whence)
        return self.pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = max(0, self.size - self.pos)
        if n == 0:
            return b""
        if not self.failed:
            try:
                self.gz.seek(self.pos)
                data = self.gz.read(n)
            except _gzip_errors():
                self.failed = True
            except Exception as exc:
                raise ArchiveError(f"corrupt compressed data: {exc}") from None
        if self.failed:
            plain = self._decompressed()
            plain.seek(self.pos)
            data = plain.read(n)
            self.pos += len(data)
            return data
        self.pos += len(data)
        # the end of the stream, reached by this read: the index now covers all of it. A read that found nothing,
        # from past the end (a seek beyond it), says nothing of where it is: it set a size too large (the
        # engineering review's D-525)
        if 0 < len(data) < n and self._size is None:
            self._size = self.pos
        self._save(at_least=1 if len(data) < n else 8)   # every 8 new points (128 MiB), and at the end
        return data

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)


# -- bzip2 with a block index ---------------------------------------------------------------------------------
#
# Python's bz2 cannot save its state, so a member late in a .tar.bz2 meant decompressing everything before it,
# again for every member read (40 pictures out of a 233 MB archive: 259 s; NIST publishes its carving images only
# so). But a bzip2 stream is a row of blocks that decode on their own: each starts with the 48-bit number
# 0x314159265359 at whatever bit the last one ended, holds at most 900 kB, and carries its own CRC, which libbz2
# checks. So the blocks' bit offsets and decoded sizes are found once (the same work as one full pass, on several
# threads) and saved beside the disk's other cached data; a read then decodes only the blocks it covers.
# Not checked this way: a stream's combined CRC (it is computed from the blocks' CRCs, each of which is checked).

BZIP2_INDEX_MIN = 8 << 20       # smaller files decompress quickly enough without one
BLOCK_MAGIC, END_MAGIC = 0x314159265359, 0x177245385090
BZIP2_BLOCKS_MAX = 1 << 22      # magics taken from one file (a block of zeros is 40 bytes: a crafted file could hold
                                # hundreds of millions; past this the file is refused, with the reason)
BZIP2_BATCH = 64                # blocks sized at once, between calls of the progress hook
BZIP2_HOOK_DECODES = 1024       # decodes between calls of the progress hook, whatever they yielded
BZIP2_FAILS_FREE = 64           # decodes a file may waste, plus one for every 16 magics it holds
BZIP2_TRIES = 16                # ends tried for one block when a magic turns out not to be its end
BZIP2_SPAN_MAX = 2 << 20        # bytes of compressed data one block can span (900 kB that does not compress: 0.92 MB)
BZIP2_KEEP = 4                  # decoded blocks kept (one decodes to 900 kB as a rule, 46 MB at the format's most)


def _magic_offsets(data: bytes, base_bit: int, magic: int) -> list[int]:
    """The bit offsets (plus `base_bit`) in `data` where the 48-bit `magic` stands, at any of the 8 bit positions."""
    found = []
    for shift in range(8):
        value = magic << (8 - shift) if shift else magic << 8        # 56 bits: the magic `shift` bits into 7 bytes
        whole = value.to_bytes(7, "big")
        middle = whole[1:6] if shift else whole[:6]                   # the bytes the magic fills completely
        mask_first, mask_last = (0xFF >> shift), (0xFF << (8 - shift)) & 0xFF
        at = data.find(middle)
        while at >= 0:
            start = at - 1 if shift else at
            if shift == 0:
                found.append(base_bit + start * 8)
            elif start >= 0 and at + 5 < len(data) and data[start] & mask_first == whole[0] & mask_first \
                    and data[at + 5] & mask_last == whole[6] & mask_last:
                found.append(base_bit + start * 8 + shift)
            at = data.find(middle, at + 1)
    return found


# 2: built with each stream's CRC checked against its blocks' (an index of version 1 was not: built again)
BZIP2_INDEX_VERSION = 2


class IndexedBzip2(io.RawIOBase):
    """A bzip2 file (one stream or several) read by its blocks: (bit offset, decoded offset) of each, found once and
    saved. Reads decode only the blocks they cover."""

    def __init__(self, fh):
        import threading

        self.fh = fh
        self.lock = threading.Lock()
        fh.seek(0, io.SEEK_END)
        self.packed = fh.tell()
        directory, offset = _index_dir(fh)
        self.index_path = (directory / f"bzip2-index-{offset}-{self.packed}.json") if directory is not None else None
        self.blocks: list[tuple[int, int, int, int]] | None = None    # (bit start, bit end, level, decoded offset)
        self._size = None
        self._members, self._trailing = 1, 0
        self._plain = None      # the one-pass reader, when the file could not be indexed
        self.reused = False
        self.pos = 0
        self._decoded: OrderedDict[int, bytes] = OrderedDict()
        self._load()

    # -- the index ----------------------------------------------------------------------------------------------

    def _load(self) -> None:
        import json

        if self.index_path is None or not self.index_path.exists():
            return
        try:
            saved = json.loads(self.index_path.read_text(encoding="utf-8"))
            if saved.get("version") != BZIP2_INDEX_VERSION or saved.get("packed") != self.packed:
                return
            blocks = [tuple(int(v) for v in b) for b in saved["blocks"]]
            if any(len(b) != 4 for b in blocks) or len(blocks) > BZIP2_BLOCKS_MAX:
                return
            self.blocks, self._size = blocks, int(saved["size"])
            self._offsets = [b[3] for b in blocks]
            self._members, self._trailing = int(saved["members"]), int(saved["trailing"])
            self.reused = True
        except (OSError, ValueError, KeyError, TypeError):
            self.blocks = None          # an index from another version, or damaged: built again

    def _save(self) -> None:
        import json

        if self.index_path is None or self.blocks is None:
            return
        try:
            self.index_path.parent.mkdir(parents=True, exist_ok=True)
            self.index_path.write_text(json.dumps({"version": BZIP2_INDEX_VERSION, "packed": self.packed, "size": self._size,
                                                   "members": self._members, "trailing": self._trailing,
                                                   "blocks": self.blocks}), encoding="utf-8")
        except OSError:
            pass                        # an index that cannot be saved costs only time

    def _bytes(self, start: int, count: int) -> bytes:
        with self.lock:
            self.fh.seek(start)
            return self.fh.read(count)

    def _word(self, bit: int) -> int | None:
        """The 32 bits at bit offset `bit` (a block's CRC after its magic, a stream's after its end magic); None
        past the file's end."""
        raw = self._bytes(bit // 8, 5)
        if len(raw) * 8 < bit % 8 + 32:
            return None
        return (int.from_bytes(raw, "big") >> (len(raw) * 8 - bit % 8 - 32)) & 0xFFFFFFFF

    def _block(self, start: int, end: int, level: int) -> bytes | None:
        """The data of the block whose bits are [start, end), decoded as a stream of its own; None when those bits
        are not one whole block (`end` was not a block's end)."""
        first, last = start // 8, -(-end // 8)
        if last - first > BZIP2_SPAN_MAX:       # more than a block can span: not one block, and not decoded to see
            return None
        raw = self._bytes(first, last - first)
        bits = (end - start)
        value = int.from_bytes(raw, "big") >> (len(raw) * 8 - (start % 8) - bits)
        value &= (1 << bits) - 1
        padded = -(-bits // 8)
        body = (value << (padded * 8 - bits)).to_bytes(padded, "big")
        engine = bz2.BZ2Decompressor()
        parts = []
        try:
            piece = engine.decompress(b"BZh" + bytes([0x30 + level]) + body)
            while piece:                # the block's output comes a buffer at a time: asked for until none is left
                parts.append(piece)
                piece = engine.decompress(b"")
        except (OSError, EOFError, ValueError):
            return None
        return b"".join(parts) or None  # nothing out: the bits ended inside the block

    def _build(self) -> None:
        """Find every block: the magics' offsets from one scan of the compressed bytes, then each block decoded for
        its size (several at once). A magic that is not a block's start (those 48 bits can occur in a block's data)
        makes its block fail to decode, and the walk then tries the next magic as that block's end instead."""
        from concurrent.futures import ThreadPoolExecutor

        starts, ends = [], []
        step, overlap = 8 << 20, 8
        at = 0
        while at < self.packed:
            piece = self._bytes(max(0, at - overlap), step + overlap)
            base = max(0, at - overlap) * 8
            starts.extend(_magic_offsets(piece, base, BLOCK_MAGIC))
            ends.extend(_magic_offsets(piece, base, END_MAGIC))
            at += step
        starts, ends = sorted(set(starts)), sorted(set(ends))
        marks = sorted({*starts, *ends})
        if len(marks) > BZIP2_BLOCKS_MAX:
            raise ArchiveError("more bzip2 blocks than cdexp indexes")
        is_start, is_end = set(starts), set(ends)
        after = {m: marks[i + 1] if i + 1 < len(marks) else None for i, m in enumerate(marks)}
        blocks: list[tuple[int, int, int, int]] = []

        def size_of(job):
            start, end, level = job
            data = self._block(start, end, level)
            return None if data is None else len(data)

        bit, total, members = 0, 0, 0
        workers = min(8, os.cpu_count() or 1)
        # The work is bounded, not only the number of magics: a crafted file can make a block fail to decode at
        # every magic after it. A block is tried at no more than BZIP2_TRIES ends, within the span a block can have,
        # and the failed tries of the whole file are limited; past either, the index is given up (the file is then
        # read as before, in one pass, under its own checks). The caller's progress hook is called between batches
        # on this thread, so an index job that is cancelled stops here too (a commit security review, 2026-12-03).
        # Every decode that yields no block counts against one budget: a failed try, and a batch entry thrown away
        # because an earlier block's end moved. The hook is called on work done (decodes), not only on output, so a
        # file whose decodes all fail can be cancelled too.
        callback, reported, decodes, hooked = getattr(_progress, "callback", None), 0, 0, 0
        failed, allowed = 0, BZIP2_FAILS_FREE + len(marks) // 16
        with ThreadPoolExecutor(max_workers=workers) as pool:
            while bit + 32 <= self.packed * 8:
                head = self._bytes(bit // 8, 4)
                if bit % 8 or head[:3] != b"BZh" or not 0x31 <= head[3] <= 0x39:
                    break                               # not a stream: what is left is trailing data
                level = head[3] - 0x30
                bit += 32
                members += 1
                cursor = bit
                combined = 0                            # the stream's CRC: its blocks' CRCs, each rotated in
                while cursor in is_start:
                    run, at = [], cursor                # the next blocks, each taken to end at the next magic
                    while at in is_start and after[at] is not None and len(run) < BZIP2_BATCH:
                        run.append((at, after[at], level))
                        at = after[at]
                    if not run:
                        raise ArchiveError("corrupt compressed data: a bzip2 stream is cut short")
                    used = 0
                    decodes += len(run)
                    for (start, end, _), size in zip(run, list(pool.map(handed(size_of), run))):
                        if start != cursor:
                            break                       # an earlier block took a later magic as its end
                        used += 1
                        tries = 0
                        while size is None:             # `end` was inside the block: the magic after it, then
                            end = after.get(end)
                            tries += 1
                            failed += 1
                            decodes += 1
                            if end is None:
                                raise ArchiveError("corrupt compressed data: a bzip2 block does not decode")
                            if tries > BZIP2_TRIES or end - start > BZIP2_SPAN_MAX * 8 or failed > allowed:
                                raise ArchiveError("a bzip2 block does not decode at the magics that follow it: "
                                                   "not indexed")
                            size = size_of((start, end, level))
                        blocks.append((start, end, level, total))
                        total += size
                        cursor = end
                        combined = (((combined << 1) | (combined >> 31)) ^ (self._word(start + 48) or 0)) & 0xFFFFFFFF
                    failed += len(run) - used           # decoded for nothing: the same budget
                    if failed > allowed:
                        raise ArchiveError("a bzip2 file whose blocks do not decode where its magics stand: "
                                           "not indexed")
                    if len(blocks) > BZIP2_BLOCKS_MAX:
                        raise ArchiveError("more bzip2 blocks than cdexp indexes")
                    if callback is not None and (total - reported >= PROGRESS_EVERY
                                                 or decodes - hooked >= BZIP2_HOOK_DECODES):
                        reported, hooked = total, decodes
                        callback(total)                 # may raise: a cancelled job stops here
                if cursor not in is_end:
                    raise ArchiveError("corrupt compressed data: a bzip2 stream is cut short or has no end")
                # Each block's own CRC was checked as it was decoded; the stream's says the blocks are these, in
                # this order. bzip2 refuses a stream whose CRC is wrong (a block taken out, put in twice, or moved,
                # whole), so the index does too: such a file goes to the one-pass reader, which says so.
                if self._word(cursor + 48) != combined:
                    raise ArchiveError("corrupt compressed data: a bzip2 stream's CRC is not its blocks'")
                bit = -(-(cursor + 48 + 32) // 8) * 8   # the end magic, the stream's CRC, to the next whole byte
        if members == 0:
            raise ArchiveError("corrupt compressed data: not a bzip2 stream")
        self.blocks, self._size = blocks, total
        self._offsets = [b[3] for b in blocks]
        self._members, self._trailing = members, max(0, self.packed - bit // 8)
        self._save()

    def _index(self) -> list | None:
        """The block table, built on first need. A file that cannot be indexed (damaged, cut short, or made to cost
        too much) is read by the one-pass reader instead, which says what is wrong with it as it always did: None."""
        if self.blocks is None and self._plain is None:
            try:
                self._build()
            except ArchiveError:
                self._plain = Decompressed(self.fh, 0, None, FACTORIES["bzip2"], multi="bzip2", partial=True)
        return self.blocks

    @property
    def cut(self) -> bool:
        return self._plain is not None and self._plain.cut

    @property
    def size(self) -> int:
        if self._index() is None:
            return self._plain.size
        return self._size

    @property
    def members(self) -> int:
        if self._index() is None:
            self._plain.size
            return self._plain.members
        return self._members

    @property
    def trailing(self) -> int:
        if self._index() is None:
            self._plain.size
            return self._plain.trailing
        return self._trailing

    def listed(self) -> None:
        self._index()

    # -- reading ------------------------------------------------------------------------------------------------

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size if whence == io.SEEK_END else None, offset, whence)
        return self.pos

    def _data(self, number: int) -> bytes:
        data = self._decoded.get(number)
        if data is not None:
            self._decoded.move_to_end(number)
            return data
        start, end, level, _ = self.blocks[number]
        data = self._block(start, end, level)
        if data is None:
            raise ArchiveError("corrupt compressed data: a bzip2 block no longer decodes")
        self._decoded[number] = data
        while len(self._decoded) > BZIP2_KEEP:
            self._decoded.popitem(last=False)
        return data

    def read(self, n=-1):
        from bisect import bisect_right

        blocks = self._index()
        if blocks is None:
            self._plain.seek(self.pos)
            data = self._plain.read(n)
            self.pos += len(data)
            return data
        if n is None or n < 0:
            n = max(0, self._size - self.pos)
        out = []
        want = min(n, max(0, self._size - self.pos))
        while want > 0:
            number = bisect_right(self._offsets, self.pos) - 1
            data = self._data(number)
            inside = self.pos - blocks[number][3]
            piece = data[inside:inside + want]
            if not piece:
                break
            out.append(piece)
            self.pos += len(piece)
            want -= len(piece)
        return b"".join(out)

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)


# -- xz read by its blocks ----------------------------------------------------------------------------------
#
# An xz stream ends with an index: each block's unpadded size (its header, data and check) and decompressed size.
# Read backward from the file's end, it places every block without decompressing anything. A block is decoded by
# itself as a stream of one block: the stream's own header, the block's bytes, and an index and footer made for
# that one block, which liblzma then holds the block to (its sizes and its check), so an index that lies about a
# block is an error once that block is read to its end. xz 5.4 and later compress in blocks by default (3 times
# the dictionary: 24 MiB at the default level), as does `xz -T`; a file of one block per stream gains nothing.

XZ_INDEX_MIN = 8 << 20          # smaller files decompress quickly enough without one
XZ_RECORDS_MAX = 1 << 20        # blocks taken from one file's indexes
XZ_INDEX_BYTES_MAX = 32 << 20   # bytes of one stream's index read (a record is 2 to 18 bytes)
XZ_KEEP = 2                     # blocks kept open, each with its decoder (up to the dictionary's size of memory)
XZ_MAGIC = b"\xfd7zXZ\x00"


def _xz_number(data: bytes, at: int) -> tuple[int, int]:
    """An xz multibyte integer at `at`: (value, the offset after it). ValueError if it is cut short, longer than
    nine bytes, or not in its shortest form (liblzma refuses those too)."""
    value = 0
    for i in range(9):
        if at + i >= len(data):
            raise ValueError("an xz index is cut short")
        byte = data[at + i]
        if i and byte == 0:
            raise ValueError("an xz index number is not in its shortest form")
        value |= (byte & 0x7F) << (7 * i)
        if not byte & 0x80:
            return value, at + i + 1
    raise ValueError("an xz index number is too long")


def _xz_encode(value: int) -> bytes:
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _xz_tail(header: bytes, unpadded: int, size: int) -> bytes:
    """The index and footer of a stream of one block, with `header`'s flags."""
    import struct

    flags = header[6:8]
    index = b"\x00\x01" + _xz_encode(unpadded) + _xz_encode(size)
    index += b"\x00" * (-len(index) % 4)
    index += struct.pack("<I", zlib.crc32(index))
    backward = struct.pack("<I", len(index) // 4 - 1)
    return index + struct.pack("<I", zlib.crc32(backward + flags)) + backward + flags + b"YZ"


class _Spliced(io.RawIOBase):
    """`prefix`, then `length` bytes of `parent` from `start`, then `suffix`, read as one file. A remote parent's
    prefetch is passed on for the middle part."""

    def __init__(self, prefix: bytes, parent, start: int, length: int, suffix: bytes):
        self.prefix, self.parent, self.start, self.length, self.suffix = prefix, parent, start, length, suffix
        self.total = len(prefix) + length + len(suffix)
        self.pos = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.total, offset, whence)
        return self.pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.total - self.pos
        n = max(0, min(n, self.total - self.pos))
        out, middle = [], len(self.prefix)
        while n > 0:
            if self.pos < middle:
                piece = self.prefix[self.pos:self.pos + n]
            elif self.pos < middle + self.length:
                self.parent.seek(self.start + self.pos - middle)
                piece = self.parent.read(min(n, middle + self.length - self.pos))
                if not piece:
                    break
            else:
                at = self.pos - middle - self.length
                piece = self.suffix[at:at + n]
            out.append(piece)
            self.pos += len(piece)
            n -= len(piece)
        return b"".join(out)

    def prefetch_ranges(self, ranges) -> None:
        root, base = root_of(self.parent)
        prefetch = getattr(root, "prefetch_ranges", None)
        if prefetch is None:
            return
        middle, wanted = len(self.prefix), []
        for offset, count in ranges:
            lo, hi = max(offset, middle), min(offset + count, middle + self.length)
            if hi > lo:
                wanted.append((base + self.start + lo - middle, hi - lo))
        if wanted:
            prefetch(wanted)


class IndexedXz(io.RawIOBase):
    """An xz file (one stream or several, with stream padding) read by its blocks, placed by the streams' own
    indexes. A file whose indexes cannot be read that way (cut short, damaged, data after the last stream) is read
    by the one-pass reader instead, which says what is wrong with it as it always did."""

    def __init__(self, fh):
        self.fh = fh
        fh.seek(0, io.SEEK_END)
        self.packed = fh.tell()
        self.blocks: list[tuple] | None = None    # (start, padded, unpadded, size, offset, stream header)
        self._offsets: list[int] = []
        self._streams: list[int] = []
        self._size = 0
        self._plain = None
        self._open: OrderedDict[int, Decompressed] = OrderedDict()
        self.pos = 0

    def _read(self, at: int, count: int) -> bytes:
        self.fh.seek(at)
        data = self.fh.read(count)
        if len(data) != count:
            raise ValueError("an xz file is shorter than its indexes say")
        return data

    def _build(self) -> None:
        import struct

        streams, blocks, at = [], [], self.packed
        while at > 0:
            while at > 0:                                   # stream padding: zero bytes, a multiple of four
                piece = self._read(max(0, at - (64 << 10)), min(at, 64 << 10))
                kept = len(piece.rstrip(b"\x00"))
                at -= len(piece) - kept
                if kept:
                    break
            if at % 4 or at < 12 + 12:
                raise ValueError("not a whole xz stream at the end")
            footer = self._read(at - 12, 12)
            if footer[10:] != b"YZ" or struct.unpack("<I", footer[:4])[0] != zlib.crc32(footer[4:10]):
                raise ValueError("no xz stream footer at the end")
            size = (struct.unpack("<I", footer[4:8])[0] + 1) * 4
            flags = footer[8:10]
            index_at = at - 12 - size
            if size > XZ_INDEX_BYTES_MAX or index_at < 12:
                raise ValueError("an xz index out of bounds")
            index = self._read(index_at, size)
            if index[0] != 0 or struct.unpack("<I", index[-4:])[0] != zlib.crc32(index[:-4]):
                raise ValueError("an xz index fails its check")
            count, pos = _xz_number(index, 1)
            if count + len(blocks) > XZ_RECORDS_MAX:
                raise ValueError("more xz blocks than cdexp indexes")
            records = []
            for _ in range(count):
                unpadded, pos = _xz_number(index, pos)
                plain, pos = _xz_number(index, pos)
                if unpadded < 5:
                    raise ValueError("an xz index record too small for a block")
                records.append((unpadded, plain))
            if pos > len(index) - 4 or index[pos:-4].strip(b"\x00") or (len(index) - 4 - pos) > 3:
                raise ValueError("an xz index's padding is not zeros")
            start = index_at - sum(-(-u // 4) * 4 for u, _ in records)
            header_at = start - 12
            if header_at < 0:
                raise ValueError("an xz stream's blocks start before the file")
            header = self._read(header_at, 12)
            if header[:6] != XZ_MAGIC or header[6:8] != flags or \
                    struct.unpack("<I", header[8:12])[0] != zlib.crc32(header[6:8]):
                raise ValueError("an xz stream header does not match its footer")
            placed = []
            for unpadded, plain in records:
                padded = -(-unpadded // 4) * 4
                placed.append((start, padded, unpadded, plain, header))
                start += padded
            blocks[:0] = placed
            streams.insert(0, header_at)
            at = header_at
        if not streams:
            raise ValueError("no xz stream")
        table, total = [], 0
        for start, padded, unpadded, plain, header in blocks:
            if plain:
                table.append((start, padded, unpadded, plain, total, header))
                total += plain
            else:
                # taken at its word, a block the index calls empty would hide what it holds (a commit security
                # review, 2026-12-03): decoded once; liblzma holds it to the index's sizes at its end
                one = _Spliced(header, self.fh, start, padded, _xz_tail(header, unpadded, 0))
                try:
                    if Decompressed(one, 0, None, FACTORIES["xz"]).read(1):
                        raise ValueError("an xz block the index calls empty holds data")
                except ArchiveError as exc:
                    raise ValueError(str(exc)) from None
        self.blocks, self._streams, self._size = table, streams, total
        self._offsets = [b[4] for b in table]

    def _index(self) -> list | None:
        if self.blocks is None and self._plain is None:
            try:
                self._build()
            except ValueError:
                self.blocks = None
                self._plain = Decompressed(self.fh, 0, None, FACTORIES["xz"], multi="xz", partial=True)
        return self.blocks

    @property
    def cut(self) -> bool:
        return self._plain is not None and self._plain.cut

    @property
    def size(self) -> int:
        return self._plain.size if self._index() is None else self._size

    @property
    def members(self) -> int:
        if self._index() is None:
            self._plain.size
            return self._plain.members
        return len(self._streams)

    @property
    def trailing(self) -> int:
        if self._index() is None:
            self._plain.size
            return self._plain.trailing
        return 0

    @property
    def _starts(self):
        """The offsets where a stream begins (the archive check reads their flags: one made with --check=none)."""
        return self._plain._starts if self._index() is None else set(self._streams)

    def listed(self) -> None:
        self._index()

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size if whence == io.SEEK_END else None, offset, whence)
        return self.pos

    def _block(self, number: int) -> Decompressed:
        dec = self._open.get(number)
        if dec is not None:
            self._open.move_to_end(number)
            return dec
        start, padded, unpadded, plain, _, header = self.blocks[number]
        one = _Spliced(header, self.fh, start, padded, _xz_tail(header, unpadded, plain))
        dec = self._open[number] = Decompressed(one, 0, None, FACTORIES["xz"])
        while len(self._open) > XZ_KEEP:
            self._open.popitem(last=False)
        return dec

    def read(self, n=-1):
        from bisect import bisect_right

        blocks = self._index()
        if blocks is None:
            self._plain.seek(self.pos)
            data = self._plain.read(n)
            self.pos += len(data)
            return data
        if n is None or n < 0:
            n = max(0, self._size - self.pos)
        out, want = [], min(n, max(0, self._size - self.pos))
        while want > 0:
            number = bisect_right(self._offsets, self.pos) - 1
            _, _, _, plain, offset, _ = blocks[number]
            dec = self._block(number)
            dec.seek(self.pos - offset)
            piece = dec.read(min(want, offset + plain - self.pos))
            if not piece:
                raise ArchiveError("corrupt compressed data: an xz block ends before the size its index gives")
            out.append(piece)
            self.pos += len(piece)
            want -= len(piece)
            if self.pos == offset + plain and dec.read(1):
                # read to the size the index gives: the block must end there, its check and sizes then hold
                raise ArchiveError("corrupt compressed data: an xz block holds more than its index says")
        return b"".join(out)

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)


# -- Zstandard read by its frames ---------------------------------------------------------------------------
#
# A Zstandard file may hold many frames (pzstd writes one per job, the seekable format one per few MiB, and
# `cat a.zst b.zst` two); a frame is decoded by itself. Frames are found by walking their block headers without
# decompressing, and each frame's size is the one its header gives, or found once by decoding it. A frame read to
# that size is read on to its end, so its checksum is checked and a header that lies is an error, never misplaced
# data. A frame whose header gives no data is decoded once to show that it holds none. A file of one frame (what
# `zstd` writes, -T included) gains nothing and is read in one pass, as before. Skippable frames are passed over,
# as zstd passes over them.

ZSTD_INDEX_MIN = 8 << 20          # smaller files decompress quickly enough without one
ZSTD_FRAMES_MAX = 1 << 20         # frames taken from one file
ZSTD_BLOCKS_MAX = 1 << 22         # block headers walked in one file (a block of zeros is 4 bytes: a crafted file could
                                  # hold hundreds of millions, each one step of the walk)
ZSTD_BLOCK_MAX = 128 << 10        # the format's largest block
ZSTD_KEEP = 2                     # frames kept open, each with its decoder
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


class IndexedZstd(io.RawIOBase):
    """A Zstandard file of several frames, read by its frames. A file that cannot be walked so (cut short, damaged,
    a frame needing a dictionary, data after the last frame) or holds one frame is read by the one-pass reader."""

    def __init__(self, fh):
        self.fh = fh
        fh.seek(0, io.SEEK_END)
        self.packed = fh.tell()
        self.frames: list[tuple[int, int, int, int]] | None = None   # (start, length, size, decoded offset)
        self._offsets: list[int] = []
        self._size = 0
        self._plain = None
        self._open: OrderedDict[int, Decompressed] = OrderedDict()
        self.pos = 0
        self._window = (0, b"")

    def _read(self, at: int, count: int) -> bytes:
        """`count` bytes at `at`, through a 1 MiB window (the walk reads a few bytes per block)."""
        base, data = self._window
        if not (base <= at and at + count <= base + len(data)):
            self.fh.seek(at)
            data = self.fh.read(max(count, 1 << 20))
            base = at
            self._window = (base, data)
        piece = data[at - base:at - base + count]
        if len(piece) != count:
            raise ValueError("a Zstandard frame is cut short")
        return piece

    def _frame_end(self, at: int) -> tuple[int, int | None, int]:
        """(the offset after the frame at `at`, the size its header gives or None, the blocks walked)."""
        head = self._read(at + 4, 1)[0]
        content_flag, single, checksum, dictionary = head >> 6, head >> 5 & 1, head >> 2 & 1, head & 3
        if head & 0x08:
            raise ValueError("a Zstandard frame header with its reserved bit set")
        pos = at + 5 + (0 if single else 1)
        dict_size = (0, 1, 2, 4)[dictionary]
        if dict_size and int.from_bytes(self._read(pos, dict_size), "little"):
            raise ValueError("a Zstandard frame that needs a dictionary")
        pos += dict_size
        size_bytes = (1 if single else 0, 2, 4, 8)[content_flag]
        size = None
        if size_bytes:
            size = int.from_bytes(self._read(pos, size_bytes), "little") + (256 if size_bytes == 2 else 0)
            pos += size_bytes
        walked = 0
        while True:
            header = int.from_bytes(self._read(pos, 3), "little")
            last, kind, length = header & 1, header >> 1 & 3, header >> 3
            if kind == 3 or length > ZSTD_BLOCK_MAX:
                raise ValueError("a Zstandard block header out of bounds")
            pos += 3 + (1 if kind == 1 else length)
            walked += 1
            if last:
                break
            if walked > ZSTD_BLOCKS_MAX:
                raise ValueError("more Zstandard blocks than cdexp walks")
        return pos + 4 * checksum, size, walked

    def _build(self) -> None:
        frames, at, walked = [], 0, 0
        while at < self.packed:
            magic = self._read(at, 4)
            if magic == ZSTD_MAGIC:
                end, size, steps = self._frame_end(at)
                walked += steps
                if walked > ZSTD_BLOCKS_MAX or len(frames) >= ZSTD_FRAMES_MAX:
                    raise ValueError("more Zstandard frames or blocks than cdexp walks")
                if end > self.packed:
                    raise ValueError("a Zstandard frame is cut short")
                frames.append([at, end - at, size])
                at = end
            elif zstd_skippable(magic):
                at += 8 + int.from_bytes(self._read(at + 4, 4), "little")
                walked += 1
                if walked > ZSTD_BLOCKS_MAX:
                    raise ValueError("more Zstandard frames or blocks than cdexp walks")
            else:
                raise ValueError("data after the last Zstandard frame")
        if at != self.packed or len(frames) < 2:
            raise ValueError("one Zstandard frame: nothing to index")
        callback = getattr(_progress, "callback", None)
        for frame in frames:
            if frame[2] is None:      # the header does not give it: decoded once to learn it
                frame[2] = Decompressed(_Spliced(b"", self.fh, frame[0], frame[1], b""), 0, None,
                                        FACTORIES["zstd"]).size
                if callback is not None:
                    callback(frame[2])
        table, total = [], 0
        for start, length, size in frames:
            if size:
                table.append((start, length, size, total))
                total += size
            else:
                # taken at its word, a frame declared empty would hide what it holds (a commit security review,
                # 2026-12-03): decoded once
                try:
                    if Decompressed(_Spliced(b"", self.fh, start, length, b""), 0, None, FACTORIES["zstd"]).read(1):
                        raise ValueError("a Zstandard frame declared empty holds data")
                except ArchiveError as exc:
                    raise ValueError(str(exc)) from None
        self.frames, self._size = table, total
        self._starts_at = {start for start, _, _ in frames}
        self._offsets = [f[3] for f in table]

    def _index(self) -> list | None:
        if self.frames is None and self._plain is None:
            try:
                self._build()
            except ValueError:
                self.frames = None
                self._plain = Decompressed(self.fh, 0, None, FACTORIES["zstd"], multi="zstd", partial=True)
        return self.frames

    @property
    def cut(self) -> bool:
        return self._plain is not None and self._plain.cut

    @property
    def size(self) -> int:
        return self._plain.size if self._index() is None else self._size

    @property
    def members(self) -> int:
        if self._index() is None:
            self._plain.size
            return self._plain.members
        return len(self._starts_at)

    @property
    def trailing(self) -> int:
        if self._index() is None:
            self._plain.size
            return self._plain.trailing
        return 0

    @property
    def _starts(self):
        """The offsets where a frame begins (the archive check reads their flags: one without a checksum)."""
        return self._plain._starts if self._index() is None else set(self._starts_at)

    def listed(self) -> None:
        self._index()

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = seeking.position(self.pos, self.size if whence == io.SEEK_END else None, offset, whence)
        return self.pos

    def _frame(self, number: int) -> Decompressed:
        dec = self._open.get(number)
        if dec is not None:
            self._open.move_to_end(number)
            return dec
        start, length, _, _ = self.frames[number]
        dec = self._open[number] = Decompressed(_Spliced(b"", self.fh, start, length, b""), 0, None,
                                                FACTORIES["zstd"])
        while len(self._open) > ZSTD_KEEP:
            self._open.popitem(last=False)
        return dec

    def read(self, n=-1):
        from bisect import bisect_right

        frames = self._index()
        if frames is None:
            self._plain.seek(self.pos)
            data = self._plain.read(n)
            self.pos += len(data)
            return data
        if n is None or n < 0:
            n = max(0, self._size - self.pos)
        out, want = [], min(n, max(0, self._size - self.pos))
        while want > 0:
            number = bisect_right(self._offsets, self.pos) - 1
            _, _, size, offset = frames[number]
            dec = self._frame(number)
            dec.seek(self.pos - offset)
            piece = dec.read(min(want, offset + size - self.pos))
            if not piece:
                raise ArchiveError("corrupt compressed data: a Zstandard frame ends before the size its header gives")
            out.append(piece)
            self.pos += len(piece)
            want -= len(piece)
            if self.pos == offset + size and dec.read(1):
                # read on to the frame's end, so its content checksum is checked too (stopping at the size the header
                # gives left the checksum unread: a commit security review, 2026-12-03)
                raise ArchiveError("corrupt compressed data: a Zstandard frame holds more than its header says")
        return b"".join(out)

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)
