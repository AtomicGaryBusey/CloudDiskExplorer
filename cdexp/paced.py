"""Connections whose answers have a floor to their pace and a limit to their length (blob.http_session, gcptls.session).

requests' read timeout is only between two bytes, and http.client reads an answer's first line, headers, interim answers (100)
and the lengths between chunks itself: a server that sent a byte of any of them now and then held a request for as long as it
liked (the commit security review of 2026-12-25). Every byte of an answer is read from the socket through `_Paced`, so the
limits hold for all of it.

They also know where they lead: a redirect may not take a request from a server on the internet to one on the examiner's own
computer or network (blob._ask), and which address a name stands for is only sure once the connection is made.
"""

from __future__ import annotations

import contextlib
import contextvars
import http.client
import io
import ipaddress
import socket
import time

from requests.adapters import HTTPAdapter
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

# The floor is far below any line a disk can be examined over: 2 KiB a second for each request. It counts from an answer's
# first byte; how long that may take is the read timeout's.
SLOW_WINDOW, SLOW_BYTES = 30.0, 64 << 10
OVERHEAD = 1 << 20      # what an answer may have besides its body: headers, and the lengths between chunks

SELF, LINK, PRIVATE, PUBLIC = range(4)      # how near an address is: this computer, its link, a private network, the internet


class Elsewhere(Exception):
    """A redirect leads nearer than it may. (Not an OSError: urllib3 would take it for a connection to try again.)"""


class _Limits:
    def __init__(self, most: int | None = None, until: float | None = None):
        self.most, self.until = most, until
        self.floor = SELF               # the nearest that a connection may lead
        self.reached: int | None = None     # where the last one led; None through a proxy


_LIMITS: contextvars.ContextVar = contextvars.ContextVar("cdexp_answer_limits")


# Azure's own service for each of its virtual machines (DHCP, DNS, the agent's settings): an address of the internet by its
# number, and one that only the machine itself reaches
AZURE_HOST = ipaddress.ip_address("168.63.129.16")


def nearness(address: str) -> int | None:
    """SELF to PUBLIC of an IP address as text, in every form that a system's own look-up takes (2130706433, 127.1, 0x7f.1);
    None for what is not one."""
    try:
        # (a zone belongs to an IPv6 address: "8.8.8.8%x.example" is a name)
        ip = ipaddress.ip_address(address.partition("%")[0] if ":" in address else address)
    except ValueError:
        try:
            ip = ipaddress.ip_address(socket.inet_aton(address)) if address and not address.split()[1:] else None
        except (OSError, ValueError):       # (ValueError: letters that are not ASCII)
            ip = None
        if ip is None:
            return None
    if ip.version == 6:
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip in ipaddress.ip_network("64:ff9b::/96"):        # NAT64: the last 32 bits are an IPv4 address
            ip = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
    if ip.is_loopback or ip.is_unspecified:
        return SELF
    if ip.is_link_local or ip == AZURE_HOST:
        return LINK
    return PUBLIC if ip.is_global else PRIVATE


def is_self(host: str) -> bool:
    """Whether a name is this computer's by rule (localhost), whatever a look-up says."""
    host = host.rstrip(".").lower()
    return host == "localhost" or host.endswith(".localhost")


def nearest(host: str, port: int | None = None) -> int | None:
    """The nearest of the addresses that a URL's host stands for here; None when this computer cannot look it up."""
    if is_self(host):
        return SELF
    near = nearness(host)
    if near is not None:
        return near
    try:
        found = {nearness(entry[4][0]) for entry in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
    except (OSError, UnicodeError):
        return None
    return min((SELF if each is None else each for each in found), default=None)


def _peer(sock) -> int:
    """How near the other end of a connection is. An address of the internet can be this computer's own, or its network's."""
    there, here = sock.getpeername()[0], sock.getsockname()[0]
    near = nearness(there)
    if near is None or there == here:
        return SELF
    if near == PUBLIC and ":" in there:
        network = ipaddress.ip_network(f"{here.partition('%')[0]}/64", strict=False)
        if ipaddress.ip_address(there.partition("%")[0]) in network:
            return PRIVATE
    return near


@contextlib.contextmanager
def limits(most: int, until: float | None):
    """Gives a _Limits for the answers to requests made in this block: `most` bytes of body each, all by `until` (time.monotonic())."""
    here = _Limits(most + most // 4 + OVERHEAD, until)
    token = _LIMITS.set(here)
    try:
        yield here
    finally:
        _LIMITS.reset(token)


class _Paced(io.RawIOBase):
    def __init__(self, source):
        here = _LIMITS.get(None) or _Limits()
        self._source, self._most, self._until = source, here.most, here.until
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


class _Placed:
    """Of a connection: it is made, and used, only where the limits let it lead."""

    def _new_conn(self):
        made = super()._new_conn()
        try:
            self._reached(_LIMITS.get(None), made)
        except BaseException:
            made.close()
            raise
        return made

    def putrequest(self, *args, **kwargs):
        if self.sock is not None:       # one kept from an earlier request
            self._reached(_LIMITS.get(None), self.sock)
        return super().putrequest(*args, **kwargs)

    def _reached(self, here, sock) -> None:
        """The name was looked up before (blob._next_place), and can stand for another address a moment later."""
        if here is None or self.proxy is not None:      # the address is the proxy's; what it connects to is not known here
            return
        near = _peer(sock)
        if near < here.floor:
            raise Elsewhere
        here.reached = near


class _Plain(HTTPConnectionPool):
    class ConnectionCls(_Placed, HTTPConnectionPool.ConnectionCls):
        response_class = _Answer


class _Secure(HTTPSConnectionPool):
    class ConnectionCls(_Placed, HTTPSConnectionPool.ConnectionCls):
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
