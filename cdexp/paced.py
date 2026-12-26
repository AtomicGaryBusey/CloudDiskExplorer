"""Connections whose answers have a floor to their pace and a limit to their length (blob.http_session, gcptls.session).

requests' read timeout is only between two bytes, and http.client reads an answer's first line, headers, interim answers (100)
and the lengths between chunks itself: a server that sent a byte of any of them now and then held a request for as long as it
liked (the commit security review of 2026-12-25). Every byte of an answer is read from the socket through `_Paced`, so the
limits hold for all of it.
"""

from __future__ import annotations

import contextlib
import contextvars
import http.client
import io
import time

from requests.adapters import HTTPAdapter
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

# The floor is far below any line a disk can be examined over: 2 KiB a second for each request. It counts from an answer's
# first byte; how long that may take is the read timeout's.
SLOW_WINDOW, SLOW_BYTES = 30.0, 64 << 10
OVERHEAD = 1 << 20      # what an answer may have besides its body: headers, and the lengths between chunks

_LIMITS: contextvars.ContextVar = contextvars.ContextVar("cdexp_answer_limits", default=(None, None))


@contextlib.contextmanager
def limits(most: int, until: float | None):
    """For the answers to requests made in this block: `most` bytes of body each, all by `until` (time.monotonic())."""
    token = _LIMITS.set((most + most // 4 + OVERHEAD, until))
    try:
        yield
    finally:
        _LIMITS.reset(token)


class _Paced(io.RawIOBase):
    def __init__(self, source):
        self._source, (self._most, self._until) = source, _LIMITS.get()
        self._total = self._had = 0
        self._since: float | None = None

    def readable(self) -> bool:
        return True

    def fileno(self) -> int:
        return self._source.fileno()

    def readinto(self, buffer) -> int | None:
        got, now = self._source.readinto(buffer), time.monotonic()
        self._total += got or 0
        if self._until is not None and now > self._until:
            raise TimeoutError("the answer was not whole in the time there was for it")
        if self._since is None:
            self._since = now
        elif now - self._since > SLOW_WINDOW:
            if got and self._total - self._had < SLOW_BYTES:
                raise TimeoutError("the answer came too slowly")
            self._since, self._had = now, self._total
        if self._most is not None and self._total > self._most:
            raise http.client.HTTPException("the answer was longer than what was asked for")
        return got

    def close(self) -> None:
        if not self.closed:
            self._source.close()
        super().close()


class _Answer(http.client.HTTPResponse):
    def __init__(self, sock, *args, **kwargs):
        super().__init__(sock, *args, **kwargs)
        self.fp = io.BufferedReader(_Paced(self.fp.detach()))


class _Plain(HTTPConnectionPool):
    class ConnectionCls(HTTPConnectionPool.ConnectionCls):
        response_class = _Answer


class _Secure(HTTPSConnectionPool):
    class ConnectionCls(HTTPSConnectionPool.ConnectionCls):
        response_class = _Answer


class Adapter(HTTPAdapter):
    """requests' own, with these connections (through a proxy too)."""

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {"http": _Plain, "https": _Secure}

    def proxy_manager_for(self, proxy, **kwargs):
        manager = super().proxy_manager_for(proxy, **kwargs)
        if manager.pool_classes_by_scheme["http"] is HTTPConnectionPool:      # not a SOCKS proxy's own
            manager.pool_classes_by_scheme = {"http": _Plain, "https": _Secure}
        return manager
