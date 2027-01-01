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

The size comes from a HEAD request. A presigned S3 URL names its HTTP method in the signature, so one made for GET
refuses HEAD (403); when HEAD is refused the size comes from a one-byte ranged GET (its Content-Range) instead.
(A signed Cloud Storage URL made for GET answers HEAD too.)
"""

from __future__ import annotations

import contextlib
import contextvars
import errno
import functools
import hashlib
import io
import itertools
import re
import json
import mmap
import os
import stat
import sys
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote, urlencode, urljoin, urlsplit

import requests
import requests.adapters
from defusedxml import ElementTree

from . import account, crterror, fetchlimit, macprivacy, paced, proclock, seeking, sourcereads, sparse, unread, winpath

X_MS_VERSION = "2021-08-06"
PAGE = 64 << 10
READAHEAD = 1 << 20
MAX_REQUEST = 4 << 20
DEFAULT_WORKERS = 16
RETRIES = 5
STORE_WAIT = 10.0       # seconds a page store waits for another process's write to the same cache
# Answers worth another try, as Azure's own SDKs retry them: a timeout, throttling, and a server or gateway that failed
# for now. A Retry-After in seconds is waited for (up to MAX_RETRY_AFTER) instead of the usual back-off.
RETRY_STATUS = (408, 429, 500, 502, 503, 504)
MAX_RETRY_AFTER = 60
# After such an answer the back-off grows faster than after a broken connection (0.5, 2, 8, 30 s: about 40 s in
# all), as a server that answers with errors (archive.org's 500s in agents' runs) often recovers within a minute,
# while a host that does not answer at all should not hold every read that long.
STATUS_WAITS = (0.5, 2, 8, 30)
# The User-Agent every request carries: CDEXP_USER_AGENT when set, else cdexp's name and version. requests' own
# ("python-requests/2.x") is refused by some servers (dfirmadness.com answers 406, round 12 of the MCP server's).
USER_AGENT_ENV = "CDEXP_USER_AGENT"


_JOB_FAILURES: contextvars.ContextVar = contextvars.ContextVar("cdexp_job_failures", default=None)
MAX_FAILURES_KEPT = 100     # each failed request named, up to this many per job (the count goes on)
# A long job's read that still fails, retryably, after RETRIES attempts waits these many seconds and tries RETRIES
# times again, before it is given up (about 4 minutes in all): a passing outage of the network or the server no longer
# costs a job that has run for an hour the files it was reading then (the cdexp MCP server's round r1110: fat-orphans
# and udf-history lost after 13 minutes, evtx 4 logs, prefetch 5 files). Requests outside a patient job (a listing, a
# file opened by hand) fail as before, at once. So does a file after the first few in a row that the source, though it
# answers, does not give (account.Account.patient): 25 such files would be three hours of waits.
PATIENT_WAITS = (15, 30, 60, 120)
# One request's timeouts, in seconds: to connect, and between bytes of the answer. A source that takes the connection
# and never answers costs this much an attempt (a test shortens it: tests/test_outage_real.py).
TIMEOUT = (10, 30)
MAX_CACHED_PAGES = 1 << 32      # a larger source's pages are not kept (256 TiB at 64 KiB: the largest disk of any cloud has 64)
MAX_PAGE_BLOB = 64 << 40        # the largest disk that Azure has: the written ranges of a larger one are not asked for
MAX_RANGES = 2 << 20            # written ranges kept; with more, all of the disk is read
MAX_LIST = 16 << 20         # an answer of page ranges (Azure gives at most 10,000 in one: under 1 MiB)
MAX_ERROR = 64 << 10        # an error's body, read only so that its connection can be used again
# A raw download (the GUI's /raw route) is patient too, but within this many seconds from its read's first attempt:
# a client waits for each read of the body, and the cdexp MCP server's waits 600 s. A wait that would end past it
# is not begun, and within a round no attempt, back-off or Retry-After sleep goes past it either: a read is given up
# by the budget plus one request's timeout at most. The budget is each read's (each piece of the body), which is what
# a client's own timeout is about.
RAW_PATIENCE = 240
# Requests made ahead that fail one after the other, none answered in between: the rest is not fetched ahead then. One that
# fails alone (a bad place, a passing error) costs nothing but itself.
MAX_AHEAD_FAILED = 3


def _wait(attempt: int) -> float:
    """The longest wait after a failed try, the first being 0 (a server's own Retry-After can be longer)."""
    return max(0.5 * 2**attempt, STATUS_WAITS[min(attempt, len(STATUS_WAITS) - 1)])


def _round() -> float:
    """The longest a round of RETRIES tries can take, in seconds: every try to its timeouts, and the waits between them."""
    return RETRIES * sum(TIMEOUT) + sum(_wait(n) for n in range(RETRIES - 1))


class _Failures:
    """Requests that failed after every retry. `count` is this process's; a job that runs in `counted()` also gets
    its own list (the requests made by its thread and the prefetch threads it started), each with a digest naming the
    source file and the byte range asked for (the cdexp MCP server's round r1109: the process's count put one job's failures in another's
    result)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.count = 0

    def add(self, source: str | None = None, byte_range: tuple[int, int] | None = None) -> None:
        mine = _JOB_FAILURES.get()
        if mine is not None and mine.get("apart"):
            return
        with self.lock:
            self.count += 1
            if mine is not None:
                mine["count"] += 1
                if len(mine["requests"]) < MAX_FAILURES_KEPT:
                    # Result data, which goes into reports: "the disk's source", as row notes say since r1104, never
                    # the host or file name (a share link's last path segment can be its token). `file` tells the
                    # files of a set apart: a one-way digest of where(), the same for every request to that file.
                    file = hashlib.sha256(source.encode()).hexdigest()[:12] if source else None
                    mine["requests"].append({"source": SOURCE, "file": file,
                                             "offset": byte_range[0] if byte_range else None,
                                             "length": byte_range[1] - byte_range[0] + 1 if byte_range else None})

    @contextlib.contextmanager
    def apart(self, once: bool = False, question: bool = False):
        """For requests whose failure loses nothing (a read made ahead of the one that counts, a question whether the
        source is there): counted nowhere, and never waited out. `once`: nor tried again, as what needs those bytes asks
        for them itself, with every try (each made ahead the same way cost a source that is gone twice the time).
        `question`: whether the source is there, for the words said of its tries."""
        around = _JOB_FAILURES.get()
        token = _JOB_FAILURES.set({"apart": True, "recovered": 0, "once": once, "question": question,
                                   "for_patient": around is not None and around.get("patient", around.get("for_patient"))})
        try:
            with sourcereads.still_counted(), account.use(None):
                yield
        finally:
            _JOB_FAILURES.reset(token)

    @contextlib.contextmanager
    def counted(self, patient: bool = False, waiting=None, budget: float | None = None):
        """The failures of the requests made in this block, from this thread or the threads it hands reads to:
        {"count": N, "requests": [{"source", "offset", "length"}, ...], "recovered": N, "not_waited": N}. With `patient`,
        a request that fails retryably waits out PATIENT_WAITS before it is given up; `recovered` counts the ones that
        then succeeded, and `not_waited` the ones given up without those waits (account.Account.patient).
        `waiting(text or None)` is told of each wait and of its end; with `budget`, no wait is begun that would end more than
        that many seconds after the read's first attempt. The job's cancel ends the tries and the waits (account.Asker)."""
        mine = {"count": 0, "requests": [], "recovered": 0, "not_waited": 0, "patient": patient,
                "waiting": waiting, "budget": budget}
        token = _JOB_FAILURES.set(mine)
        try:
            yield mine
        finally:
            _JOB_FAILURES.reset(token)


FAILED_REQUESTS = _Failures()
_probing = threading.local()
ABSENT = (404, 410)   # "not there" to a probe. Not 400, 401 or 403: a refusal could hide a part that is there (a
                      # presigned URL is signed for one name only), so it is counted and the set's end is in doubt


@contextlib.contextmanager
def probing():
    """A request that asks whether a file exists (the next part of a split set, the next segment of an E01): its
    "not there" (ABSENT) is the answer, not a failed read, and is not counted. Every request made by this thread in
    the block is a probe. Other failures (a server's 5xx, a lost connection) are counted as before: they could hide a
    part that is there. Before, opening a remote 8-part dd (the Hacking Case) or a 15-segment E01 warned of a failed
    read every time: the 404 of the part after the last."""
    before = getattr(_probing, "on", False)
    _probing.on = True
    try:
        yield
    finally:
        _probing.on = before
PREFETCH_BATCH = 1 << 16   # pages per prefetch pass (4 GiB at 64 KiB), so a huge range never becomes one huge set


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
    """A request to the blob failed. The message never contains a SAS token, nor the source's host or file name: it
    reaches row data (a file an analysis could not read says why in its row, which goes into reports), so it says "the
    disk's source"; `source` holds where() of the URL for the CLI's own error line (the cdexp MCP server's eval round
    r1104: exif rows named the archive.org host and the image's segment file)."""

    status: int | None = None   # the HTTP status, when the server answered
    source: str | None = None   # where(): scheme, host and file name, for a message to the person running cdexp
    retry: bool = False         # the source did not answer, or answered a server error each time: try again


SOURCE = "the disk's source"


def user_agent() -> str:
    """The User-Agent header cdexp sends: CDEXP_USER_AGENT, else "cdexp/VERSION". ValueError for a value a header
    cannot hold (a line break or other control character)."""
    from . import __version__

    value = os.environ.get(USER_AGENT_ENV, "").strip() or f"cdexp/{__version__}"
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise RemoteError(f"{USER_AGENT_ENV} holds a control character: a header cannot carry it")
    return value


_TLS = None
_TLS_LOCK = __import__("threading").Lock()


def tls_context():
    """One SSL context for the process, its CA bundle loaded once. Without one, every new connection had urllib3
    read requests' CA bundle (certifi's) again: about 0.3 s of CPU a connection with python.org's x64 build
    (OpenSSL 3.0), 90% of the connection's cost, measured by the Windows x86 session 2026-12-03; with 16 reader
    threads each opening its own, seconds before the first byte. Verification is unchanged: certificates and
    host names are checked against the same bundle requests uses (certifi's), loaded once. An SSLContext may be
    shared between threads."""
    global _TLS
    with _TLS_LOCK:
        if _TLS is None:
            import ssl

            from requests.utils import DEFAULT_CA_BUNDLE_PATH

            _TLS = ssl.create_default_context(cafile=DEFAULT_CA_BUNDLE_PATH)    # what requests verifies against
        return _TLS


class _SharedTLS(paced.Adapter):
    def cert_verify(self, conn, url, verify, cert):
        """requests names its CA bundle on every connection, and urllib3 then loads the file into the context each
        time: with verification as the default, the shared context already holds that bundle. A bundle named by
        the examiner (REQUESTS_CA_BUNDLE, verify=PATH) is passed on as before."""
        super().cert_verify(conn, url, verify, cert)
        if verify is True and url.lower().startswith("https"):
            conn.ca_certs = None
            conn.ca_cert_dir = None

    def init_poolmanager(self, *args, **kwargs):
        kwargs.setdefault("ssl_context", tls_context())
        return super().init_poolmanager(*args, **kwargs)

    def proxy_manager_for(self, proxy, **kwargs):
        kwargs.setdefault("ssl_context", tls_context())
        return super().proxy_manager_for(proxy, **kwargs)


def http_session() -> requests.Session:
    """A requests.Session sending cdexp's User-Agent (one per thread: a Session is not thread-safe), whose HTTPS
    connections share the process's SSL context (tls_context)."""
    session = requests.Session()
    session.headers["User-Agent"] = user_agent()
    session.mount("https://", _SharedTLS())
    session.mount("http://", paced.Adapter())
    return session


class Oversized(requests.exceptions.InvalidSchema):
    """An answer longer than what was asked for, or of another range: a server that does not do what it says. Not asked
    again."""


class NotFollowed(Oversized):
    """A redirect to a place it may not lead to. `place` is apart from the text, which can go into a report."""

    def __init__(self, text: str, place: str | None = None):
        super().__init__(text)
        self.place = place


_TOO_NEAR = ("it redirects to an address nearer to this computer than its own: this computer, or its own network. If the disk is "
             "there, open it by that address")


MAX_REDIRECTS = 10
# What of a request goes to another server that a redirect names: what is asked for, and nothing that says who asks.
_FOR_ANY_SERVER = re.compile(r"range|accept-encoding|if-[a-z-]+|x-ms-[a-z-]+", re.IGNORECASE)


def _next_place(response, floor: int, proxied) -> str:
    """The URL that a redirect leads to; NotFollowed for one that may not be asked. `proxied(url)`: whether a proxy would be."""
    try:
        target = response.leads_to.encode("latin-1").decode("utf-8")        # http.client reads headers as Latin-1
        target = urljoin(response.url, requests.utils.requote_uri(target))
        now = urlsplit(target)
        host, port = now.hostname, now.port
    except (ValueError, requests.exceptions.InvalidURL):
        raise NotFollowed("it redirects to a place that is not a URL") from None
    if now.scheme not in ("http", "https") or not host or ("%" in host and ":" not in host):
        raise NotFollowed("it redirects to a place that is not a web address")
    if now.scheme == "http" and urlsplit(response.url).scheme == "https":
        raise NotFollowed("it redirects from https to http, where anyone on the way could change what is read", where(target))
    if floor > paced.SELF:
        near = paced.nearest(host, port)
        if near is not None and near < floor:
            raise NotFollowed(_TOO_NEAR, where(target))
        if near is None and host != urlsplit(response.url).hostname and proxied(target):    # (with none, connecting fails)
            raise NotFollowed("it redirects to a server whose address this computer cannot look up: it could be one of the "
                              "proxy's own network. If the disk is there, open it by that address", where(target))
        if now.scheme == "http" and proxied(target) and paced.nearness(host) is None:
            # the proxy looks the name up again, and whose name it is can answer it otherwise. With https the server has to
            # prove the name before it is asked anything
            raise NotFollowed("it redirects to a server's name over http, through a proxy: that could lead into the proxy's own "
                              "network, and nothing would show it. If the disk is there, open it by that address", where(target))
    return target


def drop_body(response, *args, **kwargs) -> None:
    """A redirect's body is nobody's, and requests reads all of it, unpacked, before it goes where that points."""
    response.leads_to = response.headers.pop("Location", None) if response.is_redirect else None
    if response.leads_to is not None:       # (without the header requests does nothing about it: _follow does)
        response.close()
        response._content, response._content_consumed = b"", True


def ask(session, method: str, url: str, most: int, wanted=(200,), until: float | None = None, **options) -> requests.Response:
    """The answer to one request, its body (`content`) read here: at most `most` bytes of one whose status is in `wanted`, as
    they are stored (nothing is unpacked: a small answer could become any size, and a blob's own Content-Encoding is a
    property of it, not of the transfer). requests reads a whole body before its status or length can be looked at, so a
    server decided how much memory a read of 1 MiB took (the Daybreak review, 2026-12-25). A longer one is Oversized; one
    that comes too slowly (paced.py), or is not whole by `until` (time.monotonic()), is a Timeout."""
    with paced.limits(most, until) as here:
        return _ask(session, method, url, most, wanted, options, here)


def _follow(session, method, url, options, here) -> requests.Response:
    """The answer to a request, redirects followed by hand (`hops` of it: where they led). A server that the examiner named
    may be anywhere. Where one sends the request on to may be no nearer to this computer than it is itself: a server on
    the internet could have cdexp ask one of the examiner's own network, or a cloud's metadata service (the Daybreak
    review, 2026-12-25). Never from https to http, and no name or password goes to another server."""
    headers = {**(options.pop("headers", None) or {}), "Accept-Encoding": "identity"}
    hops: list[str] = []
    hidden = _unwritten(url)

    def proxied(url: str) -> bool:
        settings = session.merge_environment_settings(url, {}, None, None, None)
        return requests.utils.select_proxy(url, settings["proxies"]) is not None

    try:
        while True:
            here.reached = None
            response = session.request(method, url, headers=headers, stream=True, allow_redirects=False,
                                       hooks={"response": drop_body}, **options)
            response.hops = hops
            if response.leads_to is None or method not in ("GET", "HEAD"):       # what changes something goes nowhere else
                return response
            if len(hops) == MAX_REDIRECTS:
                raise NotFollowed(f"it redirects more than {MAX_REDIRECTS} times")
            reached = here.reached
            if reached is None:         # through a proxy: what the URL says. A name is taken for one of the internet: what it
                host = urlsplit(response.url).hostname or ""        # is looked up as is its owner's word
                reached = paced.SELF if paced.is_self(host) else paced.nearness(host)
            here.floor = max(here.floor, paced.PUBLIC if reached is None else reached)
            before, url = response.url, _next_place(response, here.floor, proxied)
            if hidden:      # where it leads to can hold the secret as well
                never_written(url)
            hops.append(where(url))
            if session.should_strip_auth(before, url):
                headers = {name: value for name, value in headers.items() if _FOR_ANY_SERVER.fullmatch(name)}
            elif "Authorization" in response.request.headers:
                headers = {**headers, "Authorization": response.request.headers["Authorization"]}
            options["auth"] = lambda request: request       # none of the URL's or of .netrc's
    except paced.Elsewhere:
        raise NotFollowed(_TOO_NEAR, hops[-1]) from None        # (the first request goes anywhere)


def _ask(session, method, url, most, wanted, options, here) -> requests.Response:
    import urllib3

    response = _follow(session, method, url, options, here)
    try:
        length = response.headers.get("Content-Length", "")
        length = int(length) if length.isascii() and length.isdigit() else None
        body = bytearray()
        if method == "HEAD" or response.status_code not in wanted and (length is None or length > MAX_ERROR):
            response.close()
        else:
            if response.status_code not in wanted:
                most = MAX_ERROR
            elif length is not None and length > most:
                raise Oversized(f"it answered with {length} bytes where at most {most} were asked for")
            try:
                while part := response.raw.read1(min(1 << 20, most + 1 - len(body)), decode_content=False):
                    body += part
                    if len(body) > most:
                        raise Oversized(f"it sent more than the {most} bytes that were asked for")
            except urllib3.exceptions.ReadTimeoutError as exc:
                raise requests.exceptions.ReadTimeout(exc) from None
            except urllib3.exceptions.SSLError as exc:
                raise requests.exceptions.SSLError(exc) from None
            except urllib3.exceptions.HTTPError as exc:
                raise requests.exceptions.ChunkedEncodingError(exc) from None
        response._content, response._content_consumed = bytes(body), True      # what .content gives from here on
        return response
    except BaseException:
        response.close()            # what was not read must not be taken for the next answer
        raise


def range_refused(response, first: int, last: int) -> str:
    """Why a 206 is not the answer to a request for the bytes `first` to `last`; "" when it is. An answer's bytes were taken
    for those asked for by their number alone."""
    said = response.headers.get("Content-Range", "")
    match = re.fullmatch(r"bytes (\d{1,20})-(\d{1,20})/(\d{1,20}|\*)", said.strip(), re.ASCII | re.IGNORECASE)
    if match is None:
        return f"gave no byte range with its answer to one ({said[:60]!r})" if said else "did not say which bytes it answered with"
    if int(match[1]) != first or int(match[2]) > last:
        return f"answered with the bytes {match[1]}-{match[2]} where {first}-{last} were asked for"
    return ""


def _remote_error(message: str, target: str, status: int | None = None, retry: bool = False) -> RemoteError:
    """To be raised where it is made, never from a variable: the frame would hold the error, and the error the frame and
    its disk, whose files stayed open until the next garbage collection."""
    error = RemoteError(message)
    error.source, error.status, error.retry = target, status, retry
    return error


# a query with a signature or token in it: Azure's sig, a token, AWS's X-Amz-Signature and Signature, Google's
# X-Goog-Signature, OAuth's access_token (the engineering review's D-304: only sig and token were seen)
_BARE_SAS_QUERY = re.compile(r"\?[^\s'\"<>)?]*(?<![a-z0-9])(?:sig|token|signature|x-amz-signature|x-goog-signature"
                             r"|access_token)=[^\s'\"<>)]*", re.I)
_SAS_QUERY = re.compile(r"(https?://[^\s?'\"<>]+)\?[^\s'\"<>)]*")


# user:password@ up to the LAST "@" before the authority ends (a password may hold "@"), as urlsplit splits it
_USERINFO = re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s'\"<>?]*@")      # a password may hold # (D-304)
_ANY_URL = re.compile(r"\bhttps?://[^\s'\"<>)]+")
_QUOTED_PATH = re.compile(r"\burl: \S+")


def scrub(text: str) -> str:
    """Remove query strings (SAS tokens) and user:password@ from any URLs in text, e.g. exception messages."""
    text = _USERINFO.sub(r"\1<redacted>@", _SAS_QUERY.sub(r"\1?<redacted>", str(text)))
    # Libraries also quote bare paths ("url: /disk.vhd?sv=...&sig=..."): drop any query with a signature or token.
    return _BARE_SAS_QUERY.sub("?<redacted>", text)


def where(url: str) -> str:
    """A URL as error messages name it: scheme, host and file name only. Some services put the credential in the
    path (a share link's token), and the person reading the message knows which source it is."""
    if _unwritten(url):
        return recorded(url)
    parts = urlsplit(url)
    host = parts.netloc.rpartition("@")[2]
    segments = [s for s in parts.path.split("/") if s]
    if len(segments) <= 1:
        return f"{parts.scheme}://{host}{parts.path}"
    return f"{parts.scheme}://{host}/…/{segments[-1]}"


# a URL inside a disk source (chain:A+B, inner:URL#N, parts:..., spaces:...): its user:password@ and its whole query,
# up to whitespace or # (an inner selector). A SAS signature holds + and / (base64), so neither can be taken as the
# query's end: a split on + before redacting kept part of one (the engineering review's D-304), and so did guessing
# the end from what follows a + (the commit security review of 7a05232a: sig=AB+/CD). The parts after a signed URL in
# a composite are left out with its query: a source is shown with less, never with a secret.
_SOURCE_URL = re.compile(r"(?P<scheme>\bhttps?://)(?:[^\s/?@]*@)?(?P<rest>[^\s?#]*)(?:\?[^\s#]*)?", re.I)


def redact_source(text: str) -> str:
    """A disk source (one URL, or a composite of names, paths and URLs) with every URL's user:password@ and query
    taken out, before any split on +."""
    return _SOURCE_URL.sub(lambda m: m["scheme"] + m["rest"], text)


def redact(url: str) -> str:
    """Drop the query string (the SAS token) and any user:password@ from a URL for display and logs."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}{parts.path}"


_UNWRITTEN: set[str] = set()     # digests of the URLs that no file may hold, for as long as the process runs


def _digest(url: str) -> str:
    return hashlib.sha256(redact(url).encode("utf-8", "surrogatepass")).hexdigest()


def _one_form(url: str) -> str:
    """The URL with what may be written in more than one way in one form: the host's case, and the port that the scheme has anyway."""
    parts = urlsplit(url)
    host = parts.netloc.rpartition("@")[2].lower().removesuffix({"https": ":443", "http": ":80"}.get(parts.scheme, " "))
    return f"{parts.scheme}://{host}{parts.path}"


def never_written(url: str) -> None:
    """Keep this URL's host and path out of every file from here on (recorded): a disk held in memory only, whose path can be the secret."""
    _UNWRITTEN.add(_digest(_one_form(url)))


_MEMORY_ONLY: contextvars.ContextVar[bool] = contextvars.ContextVar("cdexp_memory_only", default=False)


@contextlib.contextmanager
def in_memory_only(urls):
    """While a disk made of `urls` is opened: if one of them is never_written, so is each further URL that the opening makes of it (the next
    segment of a split image, a disk's parent, an image's descriptor)."""
    token = _MEMORY_ONLY.set(_MEMORY_ONLY.get() or any(_unwritten(url) for url in urls))
    try:
        yield
    finally:
        _MEMORY_ONLY.reset(token)


def as_opened_now(opener):
    """`opener`, which a disk keeps and calls after its opening has ended (a sparse bundle's bands, each when it is first read): what it
    opens then is kept out of files as what is opened now is (in_memory_only)."""
    if not _MEMORY_ONLY.get():
        return opener

    def hidden(url, *args, **kwargs):
        never_written(url)
        return opener(url, *args, **kwargs)
    return hidden


def _unwritten(url: str) -> bool:
    return bool(_UNWRITTEN) and _digest(_one_form(url)) in _UNWRITTEN


def recorded(url: str) -> str:
    """A URL as a file may hold it: redact()'s, or for one that is never_written its digest's beginning, which tells two such disks apart and
    lets somebody who has the URL compare it."""
    return f"URL (held in memory only; SHA-256 of it without its query begins {_digest(url)[:12]})" if _unwritten(url) else redact(url)


# Query parameters that grant access rather than choose what is read: an Azure SAS (and its response-header
# overrides), AWS and Google signed URLs, CloudFront, and a token. They change on renewal, so they are left out of a
# cache's identity; any other parameter (`?id=101`) names the content and is kept.
_CREDENTIAL_PARAMS = {"sv", "ss", "srt", "sp", "se", "st", "spr", "sig", "sr", "si", "sip", "sdd", "ses", "skoid",
                      "sktid", "skt", "ske", "sks", "skv", "saoid", "suoid", "scid", "rscc", "rscd", "rsce",
                      "rscl", "rsct", "token", "signature", "expires", "awsaccesskeyid", "key-pair-id", "policy"}


# A HEAD refused with these is tried again as a one-byte GET: a presigned S3 URL names its method in the signature,
# so HEAD fails (403) where GET works; some servers answer HEAD with 405 or 501.
HEAD_REFUSED = (403, 405, 501)
_CONTENT_RANGE = re.compile(r"bytes\s+\d+-\d+/(\d+)\s*$", re.I)


def _reported_size(response, where: str) -> int:
    """The blob's size from a HEAD (Content-Length) or a ranged GET (the total in Content-Range)."""
    if response.request.method == "GET":
        match = _CONTENT_RANGE.match(response.headers.get("Content-Range", ""))
        if not match:
            raise RemoteError(f"{where} did not report a size (no total in the Content-Range of a ranged GET)")
        return int(match[1])
    if "Content-Length" not in response.headers:
        raise RemoteError(f"{where} did not report a size (no Content-Length in the HEAD response)")
    return int(response.headers["Content-Length"])


def content_query(url: str) -> str:
    """The query parameters of a URL that are not credentials, in a stable order ("" when there are none)."""
    keep = sorted((k, v) for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True)
                  if k.lower() not in _CREDENTIAL_PARAMS and not k.lower().startswith(("x-amz-", "x-goog-")))
    return urlencode(keep)


PUNCH_BACK = 64 << 20       # how far behind a written run absent pages are punched (APFS fills up to about 16 MiB)


STRONG, WEAK, UNVERSIONED = "strong", "weak", "unversioned"
VERSION_SAID = {
    STRONG: "a strong ETag ties every read to one version",
    WEAK: "weakly versioned: the server gives a weak ETag or a modified time only, so a change is noticed where "
          "the server reports one, not proved absent",
    UNVERSIONED: "unversioned: the server gives no ETag and no modified time, so nothing shows whether the source "
                 "changed between reads",
}
# What is said after it, by whether bytes already read are given again (reuse_unversioned)
READS_SAID = {
    False: "every read asks the source again, so what is read is the source as it was at that read, and two reads "
           "may be of different versions",
    True: "bytes read earlier in this session are given again without asking the source (the examiner's setting), "
          "so a change after the first read is not seen; this session's cache is not used again",
}
REUSE_SETTING = "reuse_unversioned_reads"


def reuse_unversioned() -> bool:
    """Whether the bytes of a source that is not strongly versioned, once read, are given again in the same session
    without asking the source: the examiner's choice (the owner's decision, 2026-12-04). Off unless chosen:
    CDEXP_REUSE_UNVERSIONED=1 or 0 (--reuse-unversioned sets 1), else the setting reuse_unversioned_reads of the
    GUI's Settings, which the commands read too. A settings file that cannot be read leaves it off."""
    chosen = os.environ.get("CDEXP_REUSE_UNVERSIONED", "")
    if chosen in ("0", "1"):
        return chosen == "1"
    try:
        from .gui import settings

        return settings.load().get(REUSE_SETTING) is True
    except Exception:
        return False


# source (as shown, credentials removed) -> {(WEAK or UNVERSIONED, reads reused)}: every way this process opened it.
# A source can be open twice at once, read with reuse by one disk and without by the other (the GUI's setting
# changed between the two): one entry a source, the last open's, then said the wrong thing of the other disk's
# bytes (the security review's verdict on the second form of this).
NOT_PINNED: dict = {}
BOTH_WAYS = ("this session opened this source both ways, with reuse and without, and an output does not record "
             "which way each of its bytes was read")


def said(version: str, reuse: bool) -> str:
    """What is said of a source of this version class, read with or without reuse."""
    return VERSION_SAID[version] if version == STRONG else f"{VERSION_SAID[version]}; {READS_SAID[bool(reuse)]}"


def not_pinned_lines() -> list[str]:
    """One line for each source this process opened that is not strongly versioned, for every place its bytes go:
    a command's last messages, `info`, an export's manifest, an output's provenance, the GUI's disk details."""
    out = []
    for source, ways in sorted(NOT_PINNED.items()):
        both = len({reuse for _version, reuse in ways}) > 1
        for version, reuse in sorted(ways):
            out.append(f"{source}: {said(version, reuse)}" + (f"; {BOTH_WAYS}" if both else ""))
    return out


# What the files opened for the disk being opened are versions of (sources_noted), or None: no disk is being opened
_NOTED: contextvars.ContextVar[list | None] = contextvars.ContextVar("cdexp_sources", default=None)


@contextlib.contextmanager
def sources_noted():
    """Notes every file opened in it, each as its version (note_source): where a disk is opened (cli.open_any), which keeps
    the list as `cdexp_sources`. Noted by what opens a file, and not looked for afterwards in the disk's readers: one that
    kept its files in another way, or closed one it had read, was passed over. One in another notes for both."""
    around, noted = _NOTED.get(), []
    token = _NOTED.set(noted)
    try:
        yield noted
    finally:
        _NOTED.reset(token)
        if around is not None:
            around.extend(noted)


def note_source(version) -> None:
    """A file opened for a disk: what tells this version of it from another, None where nothing does, or a function that
    gives either (asked once the version of the disk is wanted). LocalDisk and RemoteDisk say theirs themselves; a reader
    that opens a file in another way calls this."""
    noted = _NOTED.get()
    if noted is not None:
        noted.append(version)


def local_version(path, found: os.stat_result) -> str | None:
    """A local file as it was opened: its path, size and time. A device has no time that says what was written to it."""
    return f"{os.path.abspath(path)}|{found.st_size}|{found.st_mtime_ns}" if stat.S_ISREG(found.st_mode) else None


def source_version(disk) -> str | None:
    """The version of what an opened disk reads from, to compare with another time's: of every file opened for it, a strong
    ETag's (or a snapshot's) or a local file's size and time, as it was when it was opened. None where it cannot be told: a
    source without a strong version marker, or a disk opened in another way than cli.open_any."""
    noted = getattr(disk, "cdexp_sources", None)
    if noted is None:
        noted = [disk.opened_version] if isinstance(disk, (LocalDisk, RemoteDisk)) else []
    said = {one() if callable(one) else one for one in noted}
    if not said or None in said:
        return None
    return hashlib.sha256("\n".join(sorted(said)).encode("utf-8", "surrogateescape")).hexdigest()[:24]


def kept_by_all_sources(disk, source: str, cache_dir) -> None:
    """Where what is made of a disk that reads several files is kept (its list of volumes, its indexes), when one of them is
    at a URL: a folder that every one of them names. The folder of the file opened first said nothing of the others (a
    parent, a qcow2's data file, a set's later parts), so what was made of an earlier version of one of those was used. With
    one that has no strong version marker it is a folder of this session's own, as for such a file alone."""
    noted = getattr(disk, "cdexp_sources", None) or []
    if len(noted) < 2 or isinstance(disk, RemoteDisk) or not readers_under(disk):
        return
    version, base = source_version(disk), getattr(disk, "cache_path", None)
    if version is not None and base is not None:
        disk.cache_path = Path(base) / f"sources-{version}"
    else:
        named = f"{source}|{base}|{version or SESSION}"
        disk.cache_path = Path(cache_dir) / f"sources-{hashlib.sha256(named.encode('utf-8', 'surrogateescape')).hexdigest()[:24]}"
    disk.cache_path.mkdir(parents=True, exist_ok=True)
    if version is None:
        _forget_at_exit(disk.cache_path)


MOST_LOOKED = 10_000        # objects under one disk looked at for them: an E01 set or a split image can have hundreds of files


def readers_under(disk) -> list:
    """As readers_found, without whether these are all."""
    return readers_found(disk)[0]


def readers_found(disk) -> tuple[list, bool]:
    """(readers, whether the look for them went to its end). The remote readers an opened disk reads through (a VHD over a blob, a split image's parts, an inner image's
    parent), found by the attributes the disk classes keep them in. For saying of one disk how its own source was
    read; a disk whose readers are not found this way is spoken for by not_pinned_lines()."""
    found, seen, todo = [], set(), [disk]
    while todo and len(seen) < MOST_LOOKED:
        one = todo.pop()
        if one is None or id(one) in seen:
            continue
        seen.add(id(one))
        if isinstance(one, RemoteDisk):
            found.append(one)
            continue
        for name in ("fh", "_fh", "data", "parent", "disk", "base", "raw", "backing", "parts", "disks", "extents", "members",
                     "children", "segments", "files"):
            value = getattr(one, name, None)
            if isinstance(value, (list, tuple)):
                todo.extend(v for v in value if hasattr(v, "read") or hasattr(v, "fh"))
            elif value is not None and (hasattr(value, "read") or hasattr(value, "fh")):
                todo.append(value)
    return found, not todo


def disk_lines(disk) -> list[str] | None:
    """What to say of this disk's own sources that are not strongly versioned, each as that disk reads it; None
    when no remote reader is found under it (the caller then says what the process as a whole opened)."""
    readers = readers_under(disk)
    if not readers:
        return None
    return sorted({f"{where(r.url)}: {said(r.version, r.reuse)}" for r in readers if r.version != STRONG})


SESSION = os.urandom(8).hex()      # names this process's caches of sources that are not strongly versioned
_SESSION_CACHES: set = set()
_SESSION_DISKS = __import__("weakref").WeakSet()    # the open disks whose cache is a session's own
SESSIONS_LOCK = "sessions.lock"     # of the folder of caches (_sessions)
SESSION_LOCK = "session.lock"       # held by the process whose session's cache this is, for as long as it lives
KEPT = ("audit.jsonl", "source.json")       # what a session's cache keeps when its pages go: what was asked, of what
_SESSION_LOCKS: dict[str, object] = {}
_SWEPT: set = set()


@contextlib.contextmanager
def _sessions(root: Path):
    """Held while a session's folder gets its lock, and while a sweep looks for folders whose lock nobody holds: a sweep could
    otherwise find a lock file just made and not held yet, and empty a live session's folder. Gives whether it is held."""
    root.mkdir(parents=True, exist_ok=True)
    with proclock.alone(root / SESSIONS_LOCK, STORE_WAIT) as held:
        yield held


def _forget_at_exit(directory: Path) -> None:
    """A session's own cache is emptied when the process ends: its pages, and what was built from them (an index),
    are not kept for a later session. The record of what was asked of the source stays (audit.jsonl, source.json).
    A process killed before its exit runs leaves them: the lock it held on SESSION_LOCK goes with it, and a later
    process's sweep_ended_sessions empties the folder then."""
    import atexit

    from .proclock import try_hold

    if not _SESSION_CACHES:
        atexit.register(forget_session_caches)
    _SESSION_CACHES.add(str(directory))
    if str(directory) not in _SESSION_LOCKS:
        try:
            with _sessions(Path(directory).parent) as alone:
                if alone:
                    fh = open(directory / SESSION_LOCK, "a+b")
                    if try_hold(fh):
                        _SESSION_LOCKS[str(directory)] = fh
                    else:
                        fh.close()
        except OSError:
            pass            # no lock: this folder is not swept by another process, and is still emptied at exit


def _empty(directory: Path) -> bool:
    """Remove a session cache's pages and what was built from them, keeping KEPT (and the lock, which its holder
    removes). True when nothing else is left."""
    from .winpath import remove_tree

    left = False
    for entry in list(Path(directory).iterdir()):
        if entry.name in KEPT or entry.name == SESSION_LOCK:
            continue
        if entry.is_dir() and not entry.is_symlink():
            if remove_tree(entry):
                left = True
        else:
            try:
                entry.unlink()
            except OSError:
                left = True
    return not left


def _drop_lock(directory: Path, fh) -> None:
    from .proclock import release

    with contextlib.suppress(OSError):
        release(fh)
    with contextlib.suppress(OSError):
        fh.close()
    with contextlib.suppress(OSError):
        (Path(directory) / SESSION_LOCK).unlink()


def sweep_ended_sessions(cache_dir) -> list[str]:
    """Empty the cache folders, under `cache_dir`, of sessions whose process has ended without emptying its own (it
    was killed): those whose SESSION_LOCK nobody holds. A live session's folder (its lock held, by any process, this
    one included) and a folder with no lock (a strongly versioned source's, kept across sessions; or one left by a
    build before this) are not touched. Each folder emptied keeps KEPT, and its audit.jsonl says when, and by which
    session, its pages were removed. Once per cache folder per process. Returns the folders emptied."""
    root = Path(cache_dir)
    if str(root) in _SWEPT:
        return []
    _SWEPT.add(str(root))
    swept, ended = [], []
    try:
        if not any(entry.is_dir() for entry in root.iterdir()):
            return swept
        with _sessions(root) as alone:
            if alone:
                ended = _ended(root)
    except OSError:
        return swept
    for folder, fh in ended:            # their locks are held here now: the emptying keeps nobody waiting
        try:
            whole = _empty(folder)
            with contextlib.suppress(OSError), open(folder / "audit.jsonl", "a", encoding="utf-8") as audit:
                audit.write(json.dumps({"t": time.time(), "event": "pages removed",
                                        "why": "the session that read them had ended without removing them",
                                        "by_session": SESSION, "whole": whole}) + "\n")
            swept.append(str(folder))
        except OSError:
            pass
        finally:
            _drop_lock(folder, fh)
    return swept


def _ended(root: Path) -> list:
    """The folders of sessions that have ended, each with its lock, taken."""
    from .proclock import try_hold

    found = []
    for folder in [entry for entry in root.iterdir() if entry.is_dir() and not entry.is_symlink()]:
        lock = folder / SESSION_LOCK
        # this process's own folders need no check of their own: their lock is held through another open of the
        # file, and flock (per open file) and Windows' byte-range locks (per handle) both refuse a second holder
        if not lock.is_file() or lock.is_symlink():
            continue
        try:
            fh = open(lock, "r+b")
        except OSError:
            continue
        try:
            if try_hold(fh):
                found.append((folder, fh))
            else:
                fh.close()              # its session is alive
        except OSError:
            fh.close()
    return found


def forget_session_caches() -> None:
    # A disk still open holds its page file open, and Windows deletes no open file: the pages of a session that
    # ended with a disk open stayed in the cache (found by the Windows x64 run of this fix). Their stores are closed
    # first; a read after this goes to the source.
    for disk in list(_SESSION_DISKS):
        store, disk.store = disk.store, None
        with contextlib.suppress(Exception):
            if store is not None:
                store.close()
    kept = set()
    for directory in sorted(_SESSION_CACHES):
        try:
            whole = _empty(Path(directory))
        except OSError:
            whole = True                # gone already
        if not whole:
            kept.add(directory)         # still held by something: tried again at the next call
        elif directory in _SESSION_LOCKS:
            _drop_lock(Path(directory), _SESSION_LOCKS.pop(directory))
    _SESSION_CACHES.clear()
    _SESSION_CACHES.update(kept)


def strict_source() -> bool:
    """Whether sources without a strong version marker are refused (--strict-source, or CDEXP_STRICT_SOURCE=1)."""
    return os.environ.get("CDEXP_STRICT_SOURCE", "") == "1"


def _open_shared(path: Path):
    """`path` open for reading and writing, made if it is not there. As bytes: without O_BINARY, Windows' C runtime
    takes a last byte of 0x1A off a file opened so."""
    return os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600), "r+b", buffering=0)


OLDER_PIECE = 1 << 20       # bytes of an older cache's bitmap gone through at a time


class PageStore:
    """Persistent page cache: a sparse data file (laid out like the disk) plus a map of the pages it holds.

    Any number of cdexp processes, and disks of one process, may share one folder (2026-12-22: each kept a map of its
    own, so on macOS one gave back, as a gap behind its write, pages another had just stored; they then read as zeros
    and still counted as held, in later runs too). The map is one file they all have in memory, every write is made
    under a lock on it, and a page of zeros is believed only where it was stored as one."""

    def __init__(self, directory: Path, size: int, page: int):
        directory.mkdir(parents=True, exist_ok=True)
        self.page = page
        self.zero = bytes(page)
        self.count = (size + page - 1) // page
        self.half = max(1, (self.count + 7) // 8)       # the map: a bit per page held, a bit per page of zeros, a 1
        self.data_path = directory / "chunks.bin"
        self.map_path = directory / f"pages-{page}.map"
        self.lock = threading.Lock()
        self.failed: str | None = None      # why pages were not kept, the first time
        self.data = _open_shared(self.data_path)
        # pages are written at their disk offsets: without this, NTFS allocates the whole remote disk (a 1 TiB disk's
        # backup GPT, read by `info`, would allocate 1 TiB)
        sparse.mark_sparse(self.data)
        try:
            self.guard = _open_shared(self.map_path)            # the lock is held on this file, past its content
            sparse.mark_sparse(self.guard)
        except BaseException:
            self.data.close()
            raise
        try:
            if not proclock.hold(self.guard, STORE_WAIT):
                raise OSError(f"the page cache {directory.name} is held by another cdexp process that does not let it go")
            try:
                if self.guard.seek(0, 2) < 2 * self.half + 1:
                    sparse.set_size(self.guard, 2 * self.half + 1)
                self.map = mmap.mmap(self.guard.fileno(), 2 * self.half + 1)
                if self.map[-1] != 1:       # new, or its first process ended before an older cache was gone through
                    # (only what an older cache held is written: the map of a size that a server claimed is all hole)
                    for at, held in self._older(directory):
                        self.map[at:at + len(held)] = bytes(self._whole(at, held))
                    self.map[-1] = 1        # last: the map is one to believe from here on
            finally:
                proclock.release(self.guard)
        except BaseException:
            self.guard.close()
            self.data.close()
            raise

    def _older(self, directory: Path):
        """The pages an older cache in the folder holds, as (offset, bytes) pieces of the map's first half: a bitmap each
        process rewrote whole (to 0.1.1), or v0.1's of 1 MiB chunks over the same data file. Which of them are zeros was not
        kept, so those are read again (get)."""
        older = directory / f"pages-{self.page}.bitmap"
        legacy = directory / "chunks.bitmap"
        meta = directory / "source.json"
        if older.exists():
            with open(older, "rb") as fh:
                for at in range(0, self.half, OLDER_PIECE):
                    held = bytearray(fh.read(min(OLDER_PIECE, self.half - at)))
                    if not held:
                        break
                    yield at, held
        elif legacy.exists() and meta.exists():
            chunk = json.loads(meta.read_text(encoding="utf-8")).get("chunk")
            if chunk and not chunk % self.page:
                ratio = chunk // self.page
                old = legacy.read_bytes()
                for at, eight in enumerate(old):        # eight chunks: `ratio` bytes of the map
                    held = bytearray(ratio)
                    for bit in range(8):
                        if eight & (1 << bit):
                            for page in range(bit * ratio, min((bit + 1) * ratio, self.count - at * 8 * ratio)):
                                held[page >> 3] |= 1 << (page & 7)
                    held = held[:max(0, self.half - at * ratio)]
                    if eight and held:
                        yield at * ratio, held

    def _whole(self, start: int, held: bytearray) -> bytearray:
        """`held`, the map's bytes from `start` on, without the pages that may have lost their end. One that runs past the end of the data file did: a
        later write would fill it up with zeros. And where ends were cut (sparse.ENDS_CUT), one that ends in a zero byte may
        have ended in 0x1A; its other bytes are right, so nothing else tells it from a whole one."""
        for at, eight in enumerate(held):
            if eight:
                for bit in range(8):
                    if eight & (1 << bit):
                        self.data.seek(((start + at) * 8 + bit + 1) * self.page - 1)
                        last = self.data.read(1)
                        if not last or sparse.ENDS_CUT and last == b"\0":
                            held[at] &= ~(1 << bit)
        return held

    def has(self, page: int) -> bool:
        return self.map is not None and bool(self.map[page >> 3] & (1 << (page & 7)))

    def _mark(self, page: int, half: int, on: bool) -> None:
        at, bit = half + (page >> 3), 1 << (page & 7)
        self.map[at] = self.map[at] | bit if on else self.map[at] & ~bit

    def get(self, page: int, length: int) -> bytes | None:
        """The page, or None where what is held cannot be believed: cut short, or zeros and not stored as zeros (given
        back by an older build that shares the folder, or never written out when the machine stopped)."""
        with self.lock:
            self.data.seek(page * self.page)
            data = self.data.read(length)
        if len(data) < length:
            return None
        if data == self.zero[:length] and not self.map[self.half + (page >> 3)] & (1 << (page & 7)):
            return None
        return data

    def _held(self) -> bool:
        """Whether the lock is taken. An error of the cache's own file system is none of the source's: not taken."""
        try:
            return proclock.hold(self.guard, STORE_WAIT)
        except OSError:
            return False

    def forget(self, page: int) -> None:
        """Drop a page get() would not give, so that it is read from the source again."""
        with self.lock:
            if self._held():
                try:
                    self._mark(page, 0, False)
                finally:
                    proclock.release(self.guard)

    def put_run(self, first: int, data: bytes) -> None:
        """Store pages `first`... Pages of zeros are not written, but left as holes (a mostly empty remote disk would
        otherwise be cached as gigabytes of zeros); the file's size still covers them.

        Pages that the cache's own file system does not take (the disk is full; ext4 and NTFS with 4 KiB blocks end a file at
        16 TiB) are read, only not kept: they are the source's, and the source gave them."""
        with self.lock:
            if not self._held():
                return              # another process stopped while it wrote: the pages are read, only not kept
            try:
                self._put(first, data)
            except OSError as exc:
                self.failed = self.failed or f"{type(exc).__name__}: {exc.strerror or exc}"
            finally:
                proclock.release(self.guard)

    def _put(self, first: int, data: bytes) -> None:
        at = first * self.page
        view = memoryview(data)
        zero = []           # (offset, length) in `data` of the runs of zero pages
        zeros = []          # whether each page is zeros
        for off in range(0, len(data), self.page):
            piece = view[off:off + self.page]
            zeros.append(piece == self.zero[:len(piece)])
            if zeros[-1]:
                if zero and sum(zero[-1]) == off:
                    zero[-1] = (zero[-1][0], zero[-1][1] + len(piece))
                else:
                    zero.append((off, len(piece)))
        written = 0
        for off, length in zero + [(len(data), 0)]:
            if off > written:
                self.data.seek(at + written)
                if (n := self.data.write(view[written:off])) != off - written:
                    # a full disk takes a part and says so at the next write only: such a page read as whole, its rest zeros
                    raise OSError(errno.ENOSPC, f"{n} of {off - written} bytes were written")
            written = off + length
        if self.data.seek(0, 2) < at + len(data):
            sparse.set_size(self.data, at + len(data))      # a run that ends in zeros: its size, so get reads it whole
        if sparse.PUNCHES:
            for off, length in zero:                # APFS filled them behind the writes after them
                sparse.punch_hole(self.data, at + off, length)
            self._punch_behind(first)
        # Mark present only after the data is written.
        for n, is_zero in enumerate(zeros):
            self._mark(first + n, self.half, is_zero)
            self._mark(first + n, 0, True)

    def _punch_behind(self, first: int) -> None:
        """Give back the absent pages before `first`, back to the last present one: APFS fills the bytes behind a
        write with allocated zeros when the data before them is up to about 16 MiB back (and never ahead of it).
        Absent for every process: the map is theirs too, and the lock is held."""
        page = first - 1
        low = max(0, first - (PUNCH_BACK // self.page))
        while page >= low and not self.has(page):
            page -= 1
        if page + 1 < first:
            sparse.punch_hole(self.data, (page + 1) * self.page, (first - page - 1) * self.page)

    def close(self) -> None:
        with self.lock:
            if isinstance(self.map, mmap.mmap):
                held, self.map = self.map, None         # has() may still be asked
                held.close()
            self.guard.close()
            self.data.close()


def _plain_failure(exc: Exception, host: str) -> str | None:
    """A connection failure in words (what requests says is a chain of urllib3 exceptions, with the pool's
    internals); None for anything else, whose own text is kept."""
    text = str(exc)
    if isinstance(exc, requests.Timeout):
        return f"{host} did not answer in time"
    if "NameResolutionError" in text or "Failed to resolve" in text or "nodename nor servname" in text \
            or "Name or service not known" in text or "getaddrinfo failed" in text:
        return f"cannot resolve the host of {host} (check the URL, the network or DNS)"
    if "Connection refused" in text or "ConnectionRefusedError" in text or "WinError 10061" in text:
        return f"{host} refused the connection"
    if "Connection reset" in text or "ConnectionResetError" in text or "Connection aborted" in text:
        return f"{host} reset the connection (it will be tried again; a network or server problem)"
    if isinstance(exc, requests.exceptions.SSLError):
        return f"the TLS connection to {host} failed (a proxy or certificate problem?)"
    return None


_PLANNING = threading.local()


@contextlib.contextmanager
def planning(plan):
    """While this holds in this thread, prefetch_ranges fetches nothing: each remote reader tells `plan` the pages it
    would have fetched (plan.wanted(reader, spans)). Asked of a volume's disk, every layer over the reader (an image
    format, a disk inside a file) maps the ranges to its source's as it does for a read, so the pages are the read's
    own (diff --hash-estimate)."""
    before = getattr(_PLANNING, "plan", None)
    _PLANNING.plan = plan
    try:
        yield plan
    finally:
        _PLANNING.plan = before


def not_mapped() -> int:
    """What a layer returns from prefetch_ranges when it cannot say where in its source the ranges lie: told to a
    plan, which then counts the file as one whose fetch is not known, never as one that fetches nothing."""
    plan = getattr(_PLANNING, "plan", None)
    if plan is not None:
        plan.unmapped = True
    return 0


def _disjoint(ranges):
    """(start, end) ranges sorted and joined where they overlap or touch, as _is_unwritten's binary search needs:
    only sorted, a range inside another ((0, 200000), (70000, 80000)) hid the pages after it, read as unwritten
    zeros. Azure sends disjoint ranges; a server that does not was trusted with the order (the engineering review's
    D-315). None (no map: read everything) as it is."""
    if ranges is None:
        return None
    out: list[list[int]] = []
    for start, end in sorted(ranges):
        if end <= start:
            continue
        if out and start <= out[-1][1]:
            out[-1][1] = max(out[-1][1], end)
        else:
            out.append([start, end])
    return [(start, end) for start, end in out]


class Pages:
    """Pages kept in memory, `limit` bytes of them for all the files that share it, the longest unused dropped first. Until
    2026-12-24 each file had 256 MiB of its own: a scan of an image split into 8 parts held 2.7 GB, and one of 50 would have
    asked for 13."""

    def __init__(self, limit: int):
        self.limit, self.bytes = limit, 0
        self.pages: OrderedDict[tuple[int, int], bytes] = OrderedDict()     # (whose, which)
        self.lock = threading.RLock()       # a file that the garbage collector closes in here drops its own

    def get(self, key):
        with self.lock:
            data = self.pages.get(key)
            if data is not None:
                self.pages.move_to_end(key)
            return data

    def put(self, key, data: bytes) -> None:
        with self.lock:
            self.drop([key])
            size = len(data)
            self.pages[key] = data
            self.bytes += size
            while self.bytes > self.limit and self.pages:
                size = len(self.pages.popitem(last=False)[1])
                self.bytes -= size

    def drop(self, keys) -> None:
        with self.lock:
            for key in keys:
                size = len(self.pages.pop(key, b""))
                self.bytes -= size


class _Own:
    """One file's pages in a Pages, by page number."""

    _numbers = itertools.count(1)

    def __init__(self, shared: Pages):
        self.shared, self.whose = shared, next(self._numbers)

    def get(self, page: int):
        return self.shared.get((self.whose, page))

    def __contains__(self, page: int) -> bool:
        return (self.whose, page) in self.shared.pages

    def __setitem__(self, page: int, data: bytes) -> None:
        self.shared.put((self.whose, page), data)

    def _keys(self) -> list:
        with self.shared.lock:
            return [key for key in self.shared.pages if key[0] == self.whose]

    def __len__(self) -> int:
        return len(self._keys())

    def clear(self) -> None:
        self.shared.drop(self._keys())


MEMORY = Pages(256 << 20)           # of every remote file open in this process, the parts of a split image among them


class RemoteDisk(io.RawIOBase):
    """Seekable, read-only file object over a blob SAS URL (or any HTTP server with Range support)."""

    # defaults for an object made without __init__ (tests' stand-ins) or closed before its HEAD was answered
    version = STRONG
    weak_validator = unmodified_since = None
    source_changed = False      # an answer was of another version than the one opened (sourcereads.of_disk)
    # A reader that sets itself up without this class's __init__ (the AWS snapshot reader: there is no URL to HEAD)
    # reads an immutable source: its bytes are kept and given again. Without this default every such reader failed
    # at its first read (the whole run on the merge of the security fixes, 2026-12-04: 11 tests, all AWS).
    reuse = True
    _memory = None
    _answered = (0, 511)        # the last range the source gave; before any, its first bytes
    _tags = None                # when each page was asked for (sourcereads.Tags); None: not told
    _ahead_failed = False       # the last request was one made ahead, and failed: the next read asks for its own page only

    def __init__(
        self,
        url: str,
        cache_dir: Path | None = None,
        page: int = PAGE,
        readahead: int = READAHEAD,
        max_request: int = MAX_REQUEST,
        workers: int = DEFAULT_WORKERS,
        memory_pages: int | None = None,        # of its own; None: it shares MEMORY
        use_page_ranges: bool = True,
        cache_key: str | None = None,
        auth=None,
    ):
        """`auth`: an object whose session() makes the requests, whose refused(error) says that a failed one shows another
        than the source, and whose sign(method, url, headers) adds credentials to a request and returns a value
        that check(value, response) then uses to authenticate the answer (raising RemoteError); see gcp.ReaderAuth."""
        self.url = url
        self.auth = auth
        if _MEMORY_ONLY.get():
            never_written(url)
        self.etag_header = None   # the validator sent as If-Match once the HEAD has given one
        self.weak_validator = None    # a weak ETag the HEAD gave: each GET's is compared with it
        self.unmodified_since = None  # the HEAD's Last-Modified, sent as If-Unmodified-Since without a strong ETag
        self.version = STRONG         # how far the source's version is pinned: STRONG, WEAK or UNVERSIONED
        self.reuse = True             # whether bytes read are kept and given again (False: every read asks again)
        self.page = page
        self.readahead_pages = max(1, readahead // page)
        self.max_run = max(1, max_request // page)
        self.workers = workers
        self.stats = Stats()
        self._local = threading.local()
        self._pos = 0
        self._memory = _Own(MEMORY if memory_pages is None else Pages(memory_pages * page))
        self._inflight: dict[int, threading.Event] = {}
        self._inflight_lock = threading.Lock()
        self.store = None
        self.audit = None
        self.cache_path = None
        self._pending_log: list[str] = []  # entries logged before the audit file exists

        try:
            try:
                head = self._request("HEAD", None)
            except RemoteError as exc:
                if exc.status not in HEAD_REFUSED:
                    raise
                try:
                    head = self._request("GET", (0, 0))   # a URL signed for GET only (presigned S3)
                except RemoteError as again:
                    if again.status in HEAD_REFUSED:
                        raise exc from None   # refused both ways: the HEAD's answer (an expired SAS) says why
                    raise
        except RemoteError:
            # The cache directory is named after the blob's identity, which needs this HEAD. Keep
            # the failed attempts in a shared log so they are not lost from the audit trail.
            if cache_dir is not None:
                Path(cache_dir).mkdir(parents=True, exist_ok=True)
                with open(Path(cache_dir) / "unopened-requests.jsonl", "a", encoding="utf-8") as log:
                    log.writelines(json.dumps({**json.loads(line), "url": recorded(url)}) + "\n"
                                   for line in self._pending_log)
            raise
        self.size = _reported_size(head, recorded(url))
        self.pages = (self.size + page - 1) // page
        self.etag = head.headers.get("ETag", "").strip('"')
        etag = head.headers.get("ETag", "")
        # Every later read must be of this version: a blob rewritten while it is read would otherwise be cached
        # as a mix of versions under the first one's identity. Only a strong ETag can be sent as If-Match.
        if etag.startswith('"') and etag.endswith('"') and len(etag) > 2:
            self.etag_header = etag
        self.last_modified = head.headers.get("Last-Modified", "")
        self.blob_type = head.headers.get("x-ms-blob-type", "")
        # Without a strong ETag nothing ties a later read, or a later session's, to the bytes read first. What the
        # server does give is used to notice a change: a weak ETag is compared on every GET, and a Last-Modified is
        # sent as If-Unmodified-Since. Neither is proof (a weak ETag may stay through a change, a date has one
        # second's grain), so such a source's cache is never used again by a later session, and the source is said
        # to be weakly versioned or unversioned wherever its bytes go. A reader given `cache_key` and `auth` (the
        # GCP reader VM) names an immutable snapshot and authenticates each answer: strong by its key.
        if self.etag_header is None and not (cache_key and auth is not None):
            if etag.startswith("W/"):
                self.weak_validator = etag
            if self.last_modified:
                self.unmodified_since = self.last_modified
            self.version = WEAK if (self.weak_validator or self.unmodified_since) else UNVERSIONED
            if strict_source():
                raise _remote_error(f"{SOURCE} gives no strong version marker (a strong ETag), so its bytes cannot "
                                    f"be tied to one version ({VERSION_SAID[self.version]}); refused under "
                                    f"--strict-source", where(url))
            # Bytes once read are not given again unless the examiner chose that: a page kept in memory or on disk
            # is the source as it was, and nothing says it still is (the security review's verdict on the first
            # form of this, which kept them for the session)
            self.reuse = reuse_unversioned()
            NOT_PINNED.setdefault(where(url), set()).add((self.version, self.reuse))

        # The cache is named after what is read. `cache_key` names it when the URL does not stay the same
        # (a GCP reader VM reached through a tunnel on a different local port each time). Query parameters that
        # are not credentials choose what is read (`get?id=101`), so they are part of it.
        named = cache_key or redact(url)
        if cache_key is None and content_query(url):
            named += "?" + content_query(url)
        # a source not strongly versioned gets a cache of this session's own (this process's: a command opens its
        # source more than once, and the GUI keeps one open): a later session never finds its pages
        # ... and of its own way of reading: a disk that reuses its reads and one that does not never share pages,
        # and each folder's source.json says how that folder's disk read
        own = "" if self.version == STRONG else f"|{SESSION}|{'reuse' if self.reuse else 'ask'}"
        self.identity = hashlib.sha256(
            f"{named}|{self.size}|{self.etag}|{self.last_modified}{own}".encode()
        ).hexdigest()[:24]
        if cache_dir is not None:
            sweep_ended_sessions(cache_dir)      # once per process: what killed sessions left
            directory = Path(cache_dir) / self.identity
            directory.mkdir(parents=True, exist_ok=True)
            meta = directory / "source.json"
            if not meta.exists():
                meta.write_text(json.dumps({
                    "url": recorded(url), "size": self.size, "etag": self.etag,
                    "last_modified": self.last_modified, "blob_type": self.blob_type,
                    "version": self.version, "reads_reused": self.reuse,
                }, indent=2), encoding="utf-8")
            fits = self.size // page <= MAX_CACHED_PAGES
            if self.reuse and fits:
                self.store = PageStore(directory, self.size, page)
            self.audit = open(directory / "audit.jsonl", "a", buffering=1, encoding="utf-8")
            from . import build

            # each session's first line names the build that made the requests after it (no "method": not one)
            self.audit.write(json.dumps({"t": time.time(), "event": "session", **build.stamp()}) + "\n")
            if self.reuse and not fits:
                self.audit.write(json.dumps({"t": time.time(), "event": "pages not kept", "why": "the size that the server gives "
                                             "is larger than any cloud's disk", "size": self.size}) + "\n")
            self.audit.writelines(self._pending_log)
            self._pending_log.clear()
            self.cache_path = directory
            if self.version != STRONG:
                _forget_at_exit(directory)
                _SESSION_DISKS.add(self)

        self._tags = sourcereads.tags_of(self.cache_path)
        self.allocated: list[tuple[int, int]] | None = None
        if use_page_ranges and self.blob_type == "PageBlob":
            self.allocated = _disjoint(self._load_page_ranges())
        note_source(self.opened_version)

    # -- HTTP -------------------------------------------------------------------------------

    @property
    def opened_version(self) -> str | None:
        """What source_version makes of it: no answer without a strong version marker."""
        return getattr(self, "identity", None) if self.version == STRONG else None

    @property
    def _session(self) -> requests.Session:
        # requests.Session is not thread-safe, so keep one per thread.
        session = getattr(self._local, "session", None)
        if session is None:
            session = self._local.session = http_session() if self.auth is None else self.auth.session()
            session.headers["x-ms-version"] = X_MS_VERSION
        return session

    def _request(self, method: str, byte_range: tuple[int, int] | None, url: str | None = None,
                 headers: dict | None = None) -> requests.Response:
        """One request, retried RETRIES times; in a patient job (FAILED_REQUESTS.counted(patient=True)) a retryable
        failure is then waited out, PATIENT_WAITS, before it is counted and raised. A probe never waits: its answer
        decides where a set ends, and a server that does not answer it is said to be unreachable."""
        mine = _JOB_FAILURES.get()
        waits = (PATIENT_WAITS if mine is not None and mine.get("patient") and not getattr(_probing, "on", False)
                 else ())
        run, asker = account.current(), account.asker()
        left_out = bool(waits) and run is not None and not run.patient(sys._getframe())
        if left_out:
            waits = ()
        began = time.monotonic()
        told = False            # whether a wait was announced: it is taken back however the read ends

        def clear(answered=False):
            if told and mine.get("waiting"):
                mine["waiting"](None)
            if asker is not None:
                asker.over(answered)

        budget = mine.get("budget") if mine is not None else None
        deadline = began + budget if budget is not None else None
        before = None           # what the round before failed with
        later = sum(waits) + len(waits) * _round()      # what the rounds after the first can add
        for round_ in range(len(waits) + 1):
            final = round_ == len(waits)
            try:
                # told of its tries in the first round only: from the second on `waiting` has the word
                response = self._attempts(method, byte_range, url, headers, final, deadline, None if round_ else later)
            except account.Cancelled as cut:
                if cut.unanswered is None and before is not None:
                    cut.unanswered = _remote_error(*before, True)
                if cut.unanswered is not None:          # a read that failed, and is not asked for again: given up
                    FAILED_REQUESTS.add(where(url or self.url), byte_range)
                clear()
                raise
            except RemoteError as exc:
                if mine is not None and mine.get("once") and exc.retry:
                    self._ahead_failed = True
                wait = 0 if final else waits[round_]
                budget = mine.get("budget") if mine is not None else None
                if left_out and exc.retry:
                    with FAILED_REQUESTS.lock:
                        mine["not_waited"] += 1
                late = budget is not None and time.monotonic() - began + wait > budget
                if final or not exc.retry or late:
                    if not final and exc.retry:        # out of time during an outage: given up
                        FAILED_REQUESTS.add(where(url or self.url), byte_range)
                    clear()         # a read given up is not waiting any more (the adversarial review of 2026-11-12:
                    raise           # source_waiting stayed set for the rest of the job)
                if mine.get("waiting"):
                    ends = getattr(mine["waiting"], "ends_in", None)
                    if ends is not None:        # when this wait ends: a refused request is told how long (retry_after)
                        ends(wait)
                    mine["waiting"](f"the disk's source did not answer ({exc}); waiting {wait} s before trying "
                                    f"again ({round_ + 1} of {len(waits)})")
                    told = True
                before = str(exc), exc.source, exc.status
                if asker is None:
                    time.sleep(wait)
                else:
                    asker.over()        # (`waiting` has said it)
                    asker.wait(wait)    # a cancel ends it, and is heard before the next try
                continue
            except BaseException:
                clear()
                raise
            if round_:
                with FAILED_REQUESTS.lock:
                    mine["recovered"] += 1
            if byte_range is not None and url is None:
                self._answered = byte_range
            self._ahead_failed = False
            clear(True)
            return response
        raise AssertionError("unreachable")

    def _attempts(self, method: str, byte_range: tuple[int, int] | None, url: str | None, headers: dict | None,
                  final: bool, deadline: float | None = None, later: float | None = None) -> requests.Response:
        """RETRIES attempts at one request. A retryable failure is counted in FAILED_REQUESTS only when `final`.
        With `deadline` (time.monotonic()), no attempt after the first begins past it, no back-off or Retry-After
        sleep goes past it, and an attempt's read timeout ends at it: a read with a budget could run a whole round
        past it, up to five timeouts and four Retry-After sleeps of 60 s (suspected by the adversarial review of
        2026-11-12, and so by the arithmetic).

        Whoever asked for the work (account.Asker) is heard before every try and during the waits between them, and told
        once a try has failed: what failed, and the longest the rest can take, `later` seconds of the rounds after it
        with it (None: nothing is said)."""
        headers = dict(headers or {})
        if byte_range is not None:
            headers["Range"] = f"bytes={byte_range[0]}-{byte_range[1]}"
        if method == "GET" and self.etag_header:
            headers["If-Match"] = self.etag_header
        elif method == "GET" and self.unmodified_since:
            headers["If-Unmodified-Since"] = self.unmodified_since
        last_error = None
        tried = 0
        mine = _JOB_FAILURES.get()
        most = 1 if mine is not None and mine.get("once") else RETRIES
        target = where(url or self.url)
        query = urlsplit(url or self.url).query
        path = urlsplit(url or self.url).path
        asker = account.asker()

        def failed() -> None:
            """Tell the asker of the try that failed just now."""
            left = most - tried
            if asker is None or later is None:
                return
            if left > 0:
                longest = left * sum(TIMEOUT) + wait + sum(_wait(n) for n in range(tried, most - 1)) + later
                if deadline is not None:
                    longest = min(longest, max(1, deadline - time.monotonic()))
                again = f"again, up to {left} time{'s' if left > 1 else ''} more, for at most about {account.about(longest)}"
                if mine is not None and mine.get("question"):
                    asker.say(f"the disk's source was asked whether it is still there, and that failed ({last_error}); it is "
                              f"asked {again}", "question")
                else:
                    asker.say(f"a request to the disk's source failed ({last_error}); it is made {again}", "request")
            elif mine is not None and mine.get("once"):         # not made again: the read that needs it follows
                longest = _round() + (sum(PATIENT_WAITS) + len(PATIENT_WAITS) * _round() if mine["for_patient"] else 0)
                asker.say(f"a request to the disk's source for what is read next failed ({last_error}); what needs it asks "
                          f"again, for at most about {account.about(longest)} a read", "ahead", ahead=True)

        def unanswered() -> RemoteError | None:
            """What the tries so far failed with, for a read that the cancel ends."""
            return _remote_error(f"giving up on {SOURCE} after {tried} attempt(s): {last_error}", target,
                                 retry=True) if last_error else None

        for attempt in range(most):
            if asker is not None:
                asker.check(unanswered())
            start = time.perf_counter()
            status = None
            wait = 0.5 * 2**attempt
            timeout, until = TIMEOUT, None
            if deadline is not None:
                left = deadline - time.monotonic()
                if attempt and left <= 0:
                    break           # out of time: given up below, as after the last attempt
                timeout = (min(TIMEOUT[0], max(1, left)), min(TIMEOUT[1], max(1, left)))
                until = time.monotonic() + max(1, left)     # the first try has a second, however late it is
            tried = attempt + 1
            hops: list[str] = []
            good = False                # whether this try was answered, or was none (ended by a cancel)
            if method == "GET" and byte_range is not None:
                fetchlimit.take(byte_range[1] - byte_range[0] + 1)      # each try can bring them all
            try:
                proof = self.auth.sign(method, url or self.url, headers) if self.auth is not None else None
                response = self._sent(asker, unanswered, method, url or self.url,
                                      MAX_LIST if byte_range is None else byte_range[1] - byte_range[0] + 1,
                                      (200,) if byte_range is None else (206,), until, headers=headers, timeout=timeout)
                status, hops = response.status_code, response.hops
                if status == 429 or "Retry-After" in response.headers:
                    most = RETRIES          # too many requests: that is no answer about the place, and to be waited for
                if status in RETRY_STATUS and attempt < most - 1:
                    last_error = f"HTTP {status}"
                    wait = STATUS_WAITS[min(attempt, len(STATUS_WAITS) - 1)]
                    after = response.headers.get("Retry-After", "")
                    if after.isdigit():
                        wait = min(int(after), MAX_RETRY_AFTER)
                elif status >= 400:
                    hint = {403: " (the SAS or signed URL may have expired or been revoked)", 404: " (blob not found)",
                            412: " (the blob changed since it was opened: its ETag or its modified time is no longer the "
                                 "one read first)",
                            }.get(status, "")
                    if status == 412:
                        sourcereads.seen_changed(self)
                    # a HEAD that is not allowed, or a part of a set that is not there, is an answer
                    good = status not in RETRY_STATUS and (method == "HEAD" or getattr(_probing, "on", False))
                    if not (status in ABSENT and getattr(_probing, "on", False)) and (
                            final or status not in RETRY_STATUS):
                        FAILED_REQUESTS.add(target, byte_range)
                    if status in RETRY_STATUS:
                        last_error = f"HTTP {status}"
                        failed()
                    raise _remote_error(f"HTTP {status} {response.reason} from {SOURCE}{hint}", target, status,
                                        status in RETRY_STATUS)     # a 5xx, 408 or 429 on the last attempt
                else:
                    if self.auth is not None:
                        self.auth.check(proof, response)
                    if method == "GET" and byte_range is not None and status != 206:
                        FAILED_REQUESTS.add(target, byte_range)
                        raise _remote_error(f"{SOURCE} ignored the Range header (HTTP {status})", target, status)
                    if method == "GET" and byte_range is not None and (why := range_refused(response, *byte_range)):
                        FAILED_REQUESTS.add(target, byte_range)
                        raise _remote_error(f"{SOURCE} {why}", target, status)
                    answered = response.headers.get("ETag")
                    if self.etag_header and method == "GET" and answered and answered != self.etag_header:
                        sourcereads.seen_changed(self)
                        FAILED_REQUESTS.add(target, byte_range)
                        raise _remote_error(f"{SOURCE} changed since it was opened (ETag {answered}, not "
                                            f"{self.etag_header}); open it again to read the new version", target)
                    changed = None
                    if method == "GET" and self.weak_validator and answered and answered != self.weak_validator:
                        changed = f"ETag {answered}, not {self.weak_validator}"
                    modified = response.headers.get("Last-Modified")
                    if method == "GET" and self.unmodified_since and modified and modified != self.unmodified_since:
                        changed = f"modified {modified}, not {self.unmodified_since}"
                    if changed:
                        sourcereads.seen_changed(self)
                        FAILED_REQUESTS.add(target, byte_range)
                        raise _remote_error(f"{SOURCE} changed since it was opened ({changed}); open it again to "
                                            f"read the new version", target)
                    with self.stats.lock:
                        self.stats.requests += 1
                        self.stats.bytes += len(response.content) if method == "GET" else 0
                    sourcereads.answered(len(response.content), self.version, time.time())
                    good = True
                    return response
            except account.Cancelled:
                good = True
                raise
            except Oversized as exc:
                FAILED_REQUESTS.add(target, byte_range)
                place = getattr(exc, "place", None)
                raise _remote_error(f"{SOURCE} did not answer the request: {exc}",
                                    f"{target}, which redirects to {place}" if place else target) from None
            except requests.RequestException as exc:
                if self.auth is not None and (why := self.auth.refused(exc)):    # not the reader: asked no more
                    FAILED_REQUESTS.add(target, byte_range)
                    raise _remote_error(why, target) from None
                last_error = _plain_failure(exc, SOURCE) or scrub(f"{type(exc).__name__}: {exc}")
                # The URL's query and path never reach a message, however a library quoted them (percent-encoded
                # or not): every URL in the text becomes where()'s host and file name, and urllib3's "url: PATH" the
                # same; the exact strings are replaced too.
                last_error = _QUOTED_PATH.sub(f"url: {SOURCE}", _ANY_URL.sub(SOURCE, last_error))
                host = urlsplit(self.url).hostname
                if host:
                    last_error = last_error.replace(host, SOURCE)
                for secret in (query, path if path.count("/") > 1 else ""):
                    if secret:
                        for form in {secret, unquote(secret), requests.utils.requote_uri(secret)}:
                            last_error = last_error.replace(form, "<redacted>")
                if attempt == most - 1:
                    if final:
                        FAILED_REQUESTS.add(target, byte_range)
                    failed()
                    # no answer (a timeout, the connection lost): trying again can clear it
                    raise _remote_error(f"request to {SOURCE} failed: {last_error}", target, retry=True) from None
            finally:
                if not good:
                    sourcereads.failed_try()
                self._log(method, byte_range, status, time.perf_counter() - start, headers, hops)
            if deadline is not None:
                wait = min(wait, max(0, deadline - time.monotonic()))
            failed()
            if asker is None:
                time.sleep(wait)
            else:
                asker.wait(wait)        # (ended by a cancel, which is heard above)
        if final:
            FAILED_REQUESTS.add(target, byte_range)
        raise _remote_error(f"giving up on {SOURCE} after {tried} attempt(s): {last_error}", target,
                            retry=True)     # the server's 5xx or throttling every time

    def _sent(self, asker, unanswered, *request, **options) -> requests.Response:
        """The answer to one request. Where the work can be cancelled the request is made on a thread of its own, and a cancel
        leaves it there: a source that never answers held the job for its timeout, 30 seconds. What it then still gets
        goes nowhere, and this thread gets a session, so a connection, of its own for the next request."""
        session = self._session
        if asker is None or asker.cancel is None:
            return ask(session, *request, **options)
        done, got = threading.Event(), []

        def send():
            try:
                got.append((ask(session, *request, **options), None))
            except BaseException as exc:
                got.append((None, exc))
            finally:
                done.set()

        threading.Thread(target=send, name="cdexp-request", daemon=True).start()
        while not done.wait(account.LOOK):
            try:
                asker.check(unanswered())
            except account.Cancelled:
                self._local.session = None
                raise
        response, error = got.pop()
        if error is None:
            return response
        try:
            raise error
        finally:
            del error               # (its traceback holds this frame, so this disk: open until the next garbage collection)

    def _log(self, method, byte_range, status, seconds, headers, hops=()):
        entry = {"t": time.time(), "method": method, "status": status, "seconds": round(seconds, 4)}
        if byte_range is not None:
            entry["range"] = list(byte_range)
        if "x-ms-range" in headers:
            entry["x-ms-range"] = headers["x-ms-range"]
        if hops:
            entry["redirected_to"] = hops       # each a scheme, host and file name, with no query
        line = json.dumps(entry) + "\n"
        if self.audit is None:
            self._pending_log.append(line)
        else:
            self.audit.write(line)

    def _load_page_ranges(self) -> list[tuple[int, int]] | None:
        """Fetch the allocated-page map, in parallel 1 GiB windows. Cached alongside the pages."""
        # v2: lists saved before NextMarker was followed may be cut short, so they are not reused.
        cached = self.cache_path / "pageranges-v2.json" if self.cache_path else None
        if cached and cached.exists():
            return [tuple(r) for r in json.loads(cached.read_text(encoding="utf-8"))]
        sep = "&" if "?" in self.url else "?"
        url = f"{self.url}{sep}comp=pagelist"
        window = 1 << 30
        if self.size > MAX_PAGE_BLOB:       # a request for each GiB that a server claims to have
            return None
        kept, counting = [0], threading.Lock()

        class Unfollowable(Exception):
            pass

        def fetch(start):
            end = min(start + window, self.size) - 1
            found, marker, markers = [], "", set()
            while True:
                # A long list comes in parts (NextMarker): a range left out would be read as zeros.
                response = self._request("GET", None, url=url + (f"&marker={quote(marker, safe='')}" if marker else ""),
                                         headers={"x-ms-range": f"bytes={start}-{end}"})
                root = ElementTree.fromstring(response.content)
                part = [(int(r.find("Start").text), int(r.find("End").text) + 1) for r in root.iter("PageRange")]
                marker = (root.findtext("NextMarker") or "").strip()
                if marker and (not part or marker in markers or (found and part[0][0] < found[-1][1])):
                    raise Unfollowable   # a continuation that makes no progress
                markers.add(marker)
                found += part
                with counting:
                    kept[0] += len(part)
                    if kept[0] > MAX_RANGES:
                        raise Unfollowable
                if not marker:
                    return found

        try:
            with ThreadPoolExecutor(self.workers) as pool:
                ranges = sorted(r for part in pool.map(fetch, range(0, self.size, window)) for r in part)
        except (requests.RequestException, OSError, ValueError, AttributeError, Unfollowable, ElementTree.ParseError):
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
        return self.reuse and (self._cached(page) or self._is_unwritten(page))

    def _remember(self, page: int, data: bytes) -> None:
        self._memory[page] = data

    def _runs(self, pages) -> list[tuple[int, int]]:
        """Group sorted page numbers into (first, count) runs of consecutive pages, capped in size."""
        runs: list[list[int]] = []
        for page in pages:
            if runs and page == runs[-1][0] + runs[-1][1] and runs[-1][1] < self.max_run:
                runs[-1][1] += 1
            else:
                runs.append([page, 1])
        return [tuple(r) for r in runs]

    def _keep(self, first: int, data: bytes) -> None:
        """Store fetched pages, where they are kept. The first that cannot be is said in the audit log: each such page is asked
        for again at its next read."""
        if self.store is None:
            return
        before = self.store.failed
        self.store.put_run(first, data)
        if before is None and self.store.failed is not None and self.audit is not None:
            self.audit.write(json.dumps({"t": time.time(), "event": "pages not kept", "why": self.store.failed,
                                         "first": first * self.page}) + "\n")

    def _fetch_run(self, first: int, count: int) -> None:
        start = first * self.page
        end = min((first + count) * self.page, self.size)
        latest = sourcereads.latest()
        data = self._request("GET", (start, end - 1)).content
        if len(data) != end - start:
            raise RemoteError(f"short read at {start}: {len(data)} of {end - start} bytes")
        if self._tags is not None:
            self._tags.fetched(first, count, latest)
        self._keep(first, data)
        for i in range(count):
            self._remember(first + i, data[i * self.page : (i + 1) * self.page])

    def answers(self) -> bool:
        """Whether the source still gives a block it gave before, asked of it itself (nothing kept is looked at), with
        the usual retries. (account.py: a source that is gone, or one bad place of it?)"""
        with FAILED_REQUESTS.apart(question=True):
            try:
                self._ask_again()
                return True
            except (OSError, requests.RequestException):
                return False

    def longest_question(self) -> float:
        """The longest `answers` can take, in seconds."""
        return _round()

    def _ask_again(self) -> None:
        first, last = self._answered
        self._request("GET", (first, min(last, first + 511)))

    def _ask(self, offset: int, n: int) -> bytes:
        """`n` bytes at `offset` straight from the source, kept nowhere: how a source that is not strongly versioned
        is read unless the examiner chose reuse. In requests of at most the largest run."""
        out, most = bytearray(), self.max_run * self.page
        while n > 0:
            length = min(n, most)
            data = self._request("GET", (offset, offset + length - 1)).content
            if len(data) != length:
                raise RemoteError(f"short read at {offset}: {len(data)} of {length} bytes")
            out += data
            offset += length
            n -= length
        return bytes(out)

    def _release(self, pages, mine: dict) -> None:
        """Wake the readers waiting on pages this call claimed (fetched, or given up on: they then try again). Only
        this call's own events: a page released early can be claimed again by another reader."""
        with self._inflight_lock:
            for page in pages:
                event = mine.pop(page, None)
                if event is not None:
                    if self._inflight.get(page) is event:
                        del self._inflight[page]
                    event.set()

    def _ensure(self, pages, parallel: bool = False, progress=None) -> int:
        """Make sure every page in `pages` is cached. Returns the number of pages downloaded."""
        if not self.reuse:
            return 0                    # nothing is kept, so nothing is fetched ahead: each read asks for its own
        claimed, waiting, mine = [], [], {}
        with self._inflight_lock:
            for page in sorted(set(pages)):
                if self.has_page(page):
                    continue
                event = self._inflight.get(page)
                if event is not None:
                    waiting.append(event)
                else:
                    self._inflight[page] = mine[page] = threading.Event()
                    claimed.append(page)
        runs = self._runs(claimed)

        vain, why = 0, ""           # the runs made ahead that failed since one was answered, and why the last did
        fetched, out, settled = 0, 0, threading.Condition()

        def ahead(first: int, count: int) -> None:
            """fetch, of many. One that fails is left to the read that needs it, and the others go on, until
            MAX_AHEAD_FAILED failed with none answered in between. After one that failed none begins while others are out: they
            show whether the source is there, and one begun for each that ran out of time would double that time."""
            nonlocal vain, why, fetched, out
            with settled:
                while 0 < vain < MAX_AHEAD_FAILED and out:
                    settled.wait(account.LOOK)
                    account.check_cancelled()
                if vain >= MAX_AHEAD_FAILED:
                    return
                out += 1
            error = None
            try:
                fetch(first, count)
            except (RemoteError, requests.RequestException) as exc:
                error = scrub(str(exc))
            finally:
                with settled:
                    out -= 1
                    settled.notify_all()
                    if error is not None:
                        vain, why = vain + 1, error
                    else:                       # (or cancelled: no more begin)
                        vain = 0
                        fetched += count

        def fetch(first: int, count: int) -> None:
            account.check_cancelled()
            # Each run's pages are released as soon as that run is in, not when the whole batch is: a read waiting on
            # one page of a large prefetch (an index build's, check-image's) waited for all of it (the cdexp MCP
            # server's round r1109: hive reads sent beside a running job all hit its 600 s limit)
            try:
                self._fetch_run(first, count)
            finally:
                self._release(range(first, first + count), mine)

        try:
            if parallel and len(runs) > 1:
                done = 0
                with ThreadPoolExecutor(self.workers) as pool:
                    # a cancel raised from progress leaves map's iterator, which cancels the runs not yet started
                    # each run in a copy of this thread's context, so a failure counts in the job that asked
                    contexts = [contextvars.copy_context() for _ in runs]
                    for _ in pool.map(lambda c, run: c.run(ahead, *run), contexts, runs):
                        done += 1
                        if progress:
                            progress(done, len(runs))     # where a GUI job's cancel can take effect
                        if vain >= MAX_AHEAD_FAILED:
                            break
                if vain >= MAX_AHEAD_FAILED or vain and not fetched:
                    raise RemoteError(why)
            else:
                for run in runs:
                    fetch(*run)
        finally:
            self._release(claimed, mine)
        for event in waiting:
            account.wait_for(event)
        return fetched if parallel and len(runs) > 1 else len(claimed)

    def get_page(self, page: int) -> bytes:
        """Return one page, from memory, the disk cache, the page map, or the network."""
        if not self.reuse:
            return self._ask(page * self.page, self._page_length(page))
        for _ in range(3):
            data = self._memory.get(page)
            if data is not None:
                with self.stats.lock:
                    self.stats.cache_hits += 1
                if self._tags is not None:
                    self._tags.given(page, self.version)
                return data
            length = self._page_length(page)
            if self.store is not None and self.store.has(page):
                data = self.store.get(page, length)
                if data is not None:
                    self._remember(page, data)
                    with self.stats.lock:
                        self.stats.cache_hits += 1
                    if self._tags is not None:
                        self._tags.given(page, self.version)
                    return data
                self.store.forget(page)         # not to be believed: read again below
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
            mine = _JOB_FAILURES.get()
            # (not with a budget, which one more request could pass; nor just after a request ahead that failed: with a source
            # that never answers each such favour is 30 seconds)
            if len(wanted) > 1 and not self._ahead_failed and not (mine and mine.get("budget") is not None):
                # What comes along is a favour: a place in it that the source does not give would take this page, which
                # may be good, with it. So it is asked for once, and if that fails this page alone, with every retry
                with FAILED_REQUESTS.apart(once=True), contextlib.suppress(RemoteError):
                    self._ensure(wanted)
                    continue
                wanted = [page]
            self._ensure(wanted)
        raise RemoteError(f"page {page} could not be read")

    def prefetch_ranges(self, ranges, progress=None) -> int:
        """Fetch every page overlapping the given (offset, length) ranges, using parallel requests.

        Pages go to the disk cache, so prefetching more than fits in memory is fine. Returns the
        number of pages downloaded.

        A request that fails here loses nothing, as what needs the pages asks for them again, with every try: so it is made
        once, not raised, nor counted, and the others go on (_ensure) unless the source gives none of them. (Of some 70
        callers most had no guard: one bad place among all the files to be read ended the analysis before it read any.)
        Inside FAILED_REQUESTS.apart that is raised, for the caller that has a word to say about it.
        """
        mine = _JOB_FAILURES.get()
        if mine is not None and mine.get("apart") or getattr(_PLANNING, "plan", None) is not None:
            return self._prefetch(ranges, progress)
        with FAILED_REQUESTS.apart(once=True):          # the retries are the read's own: here they only cost time
            try:
                return self._prefetch(ranges, progress)
            except (RemoteError, requests.RequestException):
                return 0

    def _prefetch(self, ranges, progress) -> int:
        # Ranges come from the evidence (data runs, extents): clip them to the disk and merge them, so a range
        # past the end or of absurd length costs at most the disk, never a set of every page it names.
        spans: list[list[int]] = []
        for start, end in sorted((max(0, o), min(o + n, self.size)) for o, n in ranges if n > 0):
            if end <= start:
                continue
            first, stop = start // self.page, (end - 1) // self.page + 1
            if spans and first <= spans[-1][1]:
                spans[-1][1] = max(spans[-1][1], stop)
            else:
                spans.append([first, stop])
        plan = getattr(_PLANNING, "plan", None)
        if plan is not None:
            plan.wanted(self, spans)
            return 0
        total = sum(stop - first for first, stop in spans)
        if total <= PREFETCH_BATCH:
            return self._ensure([p for first, stop in spans for p in range(first, stop)], parallel=True,
                                progress=progress)
        fetched = done = 0
        for first, stop in spans:
            for low in range(first, stop, PREFETCH_BATCH):
                batch = range(low, min(low + PREFETCH_BATCH, stop))
                fetched += self._ensure(batch, parallel=True,
                                        progress=progress and (lambda _d, _t, at=done: progress(at, total)))
                done += len(batch)
                if progress:
                    progress(done, total)
        return fetched

    # -- file object -------------------------------------------------------------------------

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=io.SEEK_SET):
        self._pos = seeking.position(self._pos, self.size, offset, whence)   # page -1 would be asked for otherwise
        return self._pos

    def pread(self, n: int, offset: int) -> bytes:
        """`n` bytes at `offset`, without the file's position, from any thread (as os.pread): get_page is
        thread-safe, so readers of different ranges never wait on each other's requests."""
        n = max(0, min(n, self.size - offset))
        if not self.reuse:
            return self._ask(offset, n)
        out = bytearray()
        while n:
            page, inside = divmod(offset, self.page)
            piece = self.get_page(page)[inside : inside + n]
            if not piece:
                break
            out += piece
            offset += len(piece)
            n -= len(piece)
        return bytes(out)

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self._pos
        data = self.pread(n, self._pos)
        self._pos += len(data)
        return data

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)

    def close(self):
        if self.store is not None and not self.closed:
            self.store.close()
        if self.audit is not None and not self.audit.closed:
            self.audit.close()
        if not self.closed and self._memory is not None:
            self._memory.clear()
        super().close()


def _told(read):
    """A RemoteDisk's own read, whose failure is told to whoever keeps account of what the source did not give."""
    @functools.wraps(read)
    def reading(self, *args, **kwargs):
        try:
            return read(self, *args, **kwargs)
        except RemoteError as exc:
            mine = _JOB_FAILURES.get()
            if mine is None or not mine.get("apart"):       # one made ahead: whoever needs it asks again
                unread.met(exc, self)
            raise
        except account.Cancelled as cut:        # the job ends here, and this read had failed: it is missing too
            mine = _JOB_FAILURES.get()
            if cut.unanswered is not None and (mine is None or not mine.get("apart")):
                account.lost(cut.unanswered)
            raise
    return reading


RemoteDisk._ask, RemoteDisk._ensure = _told(RemoteDisk._ask), _told(RemoteDisk._ensure)


def _with_windows_error(exc: OSError, code) -> OSError:
    """A read error through the C runtime (FileIO, os.read) with the Windows error number it was made from, as
    winerror: the C runtime gives only the errno it maps that to, EACCES for 19-36 (a CRC error and a sector not found
    among them) and EINVAL for most others, so a damaged sector read as access denied or as nothing in particular.
    With no number (0, or none to ask), the error as it was."""
    if not code or getattr(exc, "winerror", None):
        return exc
    new = OSError(exc.errno, exc.strerror, exc.filename, code)
    new.__traceback__ = exc.__traceback__
    return new


def _numbered(read, *args):
    """read(*args), its OSError given the Windows number the C runtime keeps for it (crterror)."""
    number = crterror.cleared()
    try:
        return read(*args)
    except OSError as exc:
        error = _with_windows_error(exc, number())
    raise error


class LocalDisk(io.FileIO):
    """A local image file with the same small interface as RemoteDisk."""

    # On Windows each read error carries its Windows number, taken from the C runtime at once (unread.damage tells a
    # damaged sector from a source gone by it). A share, server or drive that went away is told to the run's account
    def read(self, size=-1):
        return self._given(super().read, size)

    def readinto(self, buffer):
        return self._given(super().readinto, buffer)

    def readall(self):
        return self._given(super().readall)

    def _given(self, read, *args):
        try:
            return _numbered(read, *args) if winpath.on_windows() else read(*args)
        except OSError as exc:
            unread.met(exc, self)
            raise

    def answers(self) -> bool:
        """Whether the file can still be read where it is: opened again and its first block read, which the system is
        told not to keep (where it can be), so that a network share is asked."""
        try:
            with open(self.name, "rb", buffering=0) as fh:
                if hasattr(os, "posix_fadvise"):
                    os.posix_fadvise(fh.fileno(), 0, 4096, os.POSIX_FADV_DONTNEED)
                return bool(fh.read(512))
        except (OSError, ValueError):
            return False

    def __init__(self, path):
        try:
            super().__init__(path, "rb")
        except PermissionError as exc:
            raise macprivacy.explained(exc) from exc
        if winpath.on_windows():
            crterror.cleared()          # looked up now, not after a failure
        self.size = os.path.getsize(path)
        self.opened_version = local_version(path, os.fstat(self.fileno()))
        note_source(self.opened_version)
        self.cache_path = None
        self.allocated = None
        self.stats = Stats()

    def prefetch_ranges(self, ranges, progress=None) -> int:
        return 0

    def data_ranges(self, offset: int, length: int) -> list[tuple[int, int]]:
        """What of [offset, offset + length) the file holds data in: its holes read as zeros (sparse.py)."""
        from .sparse import file_data_ranges

        start, end = max(0, offset), offset + length
        found = file_data_ranges(self.name, start, min(end, self.size) - start)
        if end > self.size:                             # past the file's end: a read there comes up short, and says so
            found.append((max(start, self.size), end - max(start, self.size)))
        return found
