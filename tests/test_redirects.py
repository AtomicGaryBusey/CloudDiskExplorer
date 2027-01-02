"""Where a redirect may lead (blob.ask): no nearer to the examiner's computer than the server that gives it, never from https to
http, and with nobody's password. Local servers stand for the internet: paced.nearness is told so."""

import json
import socket

import pytest
import requests

from cdexp import blob, paced, tsp
from test_bounded_answers import DATA, good, serve  # noqa: F401 (fixture)

RANGE = {"Range": "bytes=0-9"}


def _to(url, **more):
    return lambda *asked: (302, {"Location": url, "Content-Length": 0, **more}, ())


def _ask(url, **options):
    return blob.ask(blob.http_session(), options.pop("method", "GET"), url, 10, (206,),
                    headers={**RANGE, **options.pop("headers", {})}, timeout=(5, 5), **options)


@pytest.fixture
def near(monkeypatch):
    """What each address counts as from here on; more than one: the first look, the second, and so on."""
    def tell(**said):
        table = {address.replace("_", "."): list(each) if isinstance(each, tuple) else [each]
                 for address, each in ((k.removeprefix("ip"), v) for k, v in said.items())}
        real = paced.nearness

        def nearness(address):
            each = table.get(address)
            return real(address) if each is None else each.pop(0) if len(each) > 1 else each[0]
        monkeypatch.setattr(paced, "nearness", nearness)
        # (both ends of a local server's connection have one address, which is this computer's own)
        monkeypatch.setattr(paced, "_peer", lambda sock: nearness(sock.getpeername()[0]))
    return tell


@pytest.mark.parametrize("address, near_", [
    ("127.0.0.1", paced.SELF), ("127.9.9.9", paced.SELF), ("0.0.0.0", paced.SELF), ("::1", paced.SELF), ("::", paced.SELF),
    ("::ffff:127.0.0.1", paced.SELF), ("169.254.169.254", paced.LINK), ("fe80::1%en0", paced.LINK), ("10.0.0.1", paced.PRIVATE),
    ("172.16.0.1", paced.PRIVATE), ("192.168.1.1", paced.PRIVATE), ("100.64.0.1", paced.PRIVATE), ("fd00::1", paced.PRIVATE),
    ("::ffff:10.0.0.1", paced.PRIVATE), ("64:ff9b::a9fe:a9fe", paced.LINK), ("64:ff9b::808:808", paced.PUBLIC),
    ("8.8.8.8", paced.PUBLIC), ("2606:4700::1111", paced.PUBLIC), ("web01", None), ("", None), ("2130706433", paced.SELF),
    ("127.1", paced.SELF), ("0x7f.1", paced.SELF), ("0251.0376.0251.0376", paced.LINK), ("168.63.129.16", paced.LINK),
    ("8.8.8.8 x", None), ("8.8.8.8%é.example", None), ("8.8.8.8%1", None), ("wéb", None)])
def test_how_near_an_address_is(address, near_):
    assert paced.nearness(address) == near_


def test_a_redirect_on_one_network_is_followed_and_logged(serve, tmp_path):  # noqa: F811
    """As it was: a server that the examiner names may be anywhere, and send on to its like."""
    target = serve(good)
    server = serve(_to(target.url + "?sig=SECRET"))
    disk = blob.RemoteDisk(server.url, cache_dir=tmp_path)
    disk.seek(100)
    assert disk.read(50) == DATA[100:150]
    disk.close()
    logged = [json.loads(line) for path in tmp_path.rglob("*.jsonl") for line in path.read_text(encoding="utf-8").splitlines()
              if '"method"' in line]
    assert logged and all(entry["redirected_to"] == [target.url] for entry in logged)
    assert "SECRET" not in json.dumps(logged)


@pytest.mark.parametrize("place", ["http://10.0.0.5/disk.img", "http://169.254.169.254/latest/meta-data", "http://[::1]:9/x",
                                   "http://localhost:9/x", "http://db.localhost/x", "http://inner.example/x", "http://127.1:9/x"])
def test_a_server_on_the_internet_leads_to_nothing_near(serve, near, monkeypatch, place):  # noqa: F811
    near(ip127_0_0_1=paced.PUBLIC)
    server = serve(_to(place))
    connected, real, found = [], socket.create_connection, socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, *a, **k: found("10.0.0.5", port, *a, **k)
                        if host == "inner.example" else found(host, port, *a, **k))
    from urllib3.util import connection
    monkeypatch.setattr(connection, "create_connection",
                        lambda address, *a, **k: connected.append(address) or real(address))
    with pytest.raises(blob.NotFollowed, match="nearer to this computer") as said:
        _ask(server.url)
    assert [host for host, _ in connected] == ["127.0.0.1"] and "meta-data?" not in str(said.value)


def test_a_name_that_changes_its_address_is_caught_when_connected(serve, near):  # noqa: F811
    target = serve(good)
    near(ip127_0_0_1=(paced.PUBLIC, paced.PUBLIC, paced.PRIVATE))      # the last look: at the target's own connection
    server = serve(_to(target.url))
    with pytest.raises(blob.NotFollowed, match="nearer"):
        _ask(server.url)
    assert not target.asked


def test_a_connection_kept_from_before_is_looked_at_too(serve, near):  # noqa: F811
    session, target = blob.http_session(), serve(good)
    assert blob.ask(session, "GET", target.url, 10, (206,), headers=RANGE).content == DATA[:10]
    near(ip127_0_0_1=(paced.PUBLIC, paced.PUBLIC, paced.PRIVATE))
    server = serve(_to(target.url))
    with pytest.raises(blob.NotFollowed, match="nearer"):
        blob.ask(session, "GET", server.url, 10, (206,), headers=RANGE)
    assert len(target.asked) == 1 and target.connections == 1


def test_a_way_out_is_not_a_way_back(serve, near):  # noqa: F811
    """From one's own network to the internet, and from there back."""
    back = serve(good)
    out = serve(_to(back.url))
    server = serve(_to(out.url))
    near(ip127_0_0_1=(paced.PRIVATE, paced.PUBLIC, paced.PUBLIC, paced.PRIVATE))
    with pytest.raises(blob.NotFollowed, match="nearer"):
        _ask(server.url)
    assert not back.asked


def test_nothing_that_says_who_asks_goes_to_another_server(serve, tmp_path, monkeypatch):  # noqa: F811
    (tmp_path / "netrc").write_text("default login me password hidden\n", encoding="utf-8")
    monkeypatch.setenv("NETRC", str(tmp_path / "netrc"))
    target = serve(good)
    server = serve(_to(target.url.replace("http://", "http://a:b@")))
    named = server.url.replace("http://", "http://who:secret@")
    assert _ask(named, headers={"If-Match": '"1"', "X-Token": "t", "Cookie": "c"}).content == DATA[:10]
    assert "authorization" in server.asked[0][3]
    sent = target.asked[0][3]
    assert not {"authorization", "x-token", "cookie"} & set(sent) and sent["if-match"] == '"1"'


def test_the_same_server_still_gets_its_password(serve):  # noqa: F811
    server = serve(lambda *asked: good(*asked) if len(server.asked) > 1 else _to("/other.img")(*asked))
    assert _ask(server.url.replace("http://", "http://who:secret@")).content == DATA[:10]
    assert server.asked[0][3]["authorization"] == server.asked[1][3]["authorization"]


@pytest.mark.parametrize("place, why", [("ftp://web01/x", "not a web address"), ("file:///etc/passwd", "not a web address"),
                                        ("http://[bad/x", "not a URL"), ("http://8.8.8.8%25x.example/x", "not a web address"), ("{own}", "more than 10 times")])
def test_a_redirect_to_nowhere_is_refused(serve, place, why):  # noqa: F811
    server = serve(lambda *asked: _to(place.replace("{own}", server.url))(*asked))
    with pytest.raises(blob.NotFollowed, match=why):
        _ask(server.url)
    assert len(server.asked) == (11 if "own" in place else 1)


def test_https_never_leads_to_http():
    response = requests.Response()
    response.url, response.status_code = "https://web01/disk.img", 302
    response.leads_to = "http://web01/disk.img?sig=SECRET"
    with pytest.raises(blob.NotFollowed, match="from https to http") as said:
        blob._next_place(response, paced.SELF, lambda url: False)
    assert "SECRET" not in str(said.value) + said.value.place and "web01" not in str(said.value)


def test_what_changes_something_is_not_sent_on(serve):  # noqa: F811
    target = serve(good)
    server = serve(_to(target.url))
    assert _ask(server.url, method="DELETE").status_code == 302 and not target.asked


def test_a_read_that_is_not_followed_is_not_asked_again(serve, near):  # noqa: F811
    near(ip127_0_0_1=paced.PUBLIC)
    server = serve(_to("http://10.0.0.5/disk.img"))
    with pytest.raises(blob.RemoteError, match="nearer to this computer") as said:
        blob.RemoteDisk(server.url)
    assert len(server.asked) == 1
    # the address is on the command line's own error line only: the text goes into reports
    assert "10.0.0.5" not in str(said.value) and said.value.source.endswith("which redirects to http://10.0.0.5/disk.img")


@pytest.mark.parametrize("there, here, near_", [
    ("203.0.114.9", "203.0.114.9", paced.SELF), ("203.0.114.9", "192.168.1.2", paced.PUBLIC), ("10.0.0.9", "10.0.0.2", paced.PRIVATE),
    ("2606:4700::9", "2606:4700::2", paced.PRIVATE), ("2606:4700::9", "2606:4700:0:1::2", paced.PUBLIC),
    ("2606:4700::9", "2606:4700::9", paced.SELF)])
def test_an_address_of_the_internet_can_be_ones_own(there, here, near_):
    class Connection:
        getpeername, getsockname = (lambda self: (there, 80)), (lambda self: (here, 9))
    assert paced._peer(Connection()) == near_


@pytest.mark.parametrize("place, why", [
    ("http://192.168.1.1/x", "nearer"), ("http://2130706433/x", "nearer"), ("http://inner.example/x", "nearer"),
    ("http://nowhere.example/x", "cannot look up"), ("https://nowhere.example/x", "cannot look up"), ("http://far.example/x", "over http"), ("http://web01/other", "over http"),
    ("https://inner.example/x", "nearer"), ("http://8.8.8.8/x", None)])
def test_a_proxy_is_not_sent_into_its_own_network(serve, monkeypatch, place, why):  # noqa: F811
    """It looks the names up itself, and the address reached is its own."""
    found, known = socket.getaddrinfo, {"inner.example": "10.0.0.5", "far.example": "8.8.8.8", "127.0.0.1": "127.0.0.1"}

    def look_up(host, port, *more, **options):
        if host not in known:
            raise socket.gaierror("no such name")
        return found(known[host], port, *more, **options)
    monkeypatch.setattr(socket, "getaddrinfo", look_up)
    proxy = serve(lambda method, first, last, headers: _to(place)(method) if len(proxy.asked) == 1 else
                  good(method, first, last, headers))
    for scheme in ("http", "https"):
        monkeypatch.setenv(f"{scheme}_proxy", proxy.url.removesuffix("/disk.img"))
    monkeypatch.setenv("no_proxy", "")
    if why is None:
        assert _ask("http://web01/disk.img").content == DATA[:10] and len(proxy.asked) == 2
        return
    with pytest.raises(blob.NotFollowed, match=why):
        _ask("http://web01/disk.img")
    assert len(proxy.asked) == 1
    if place.startswith("http:"):
        assert _ask(place).content == DATA[:10]     # named by the examiner


def test_with_https_the_proxy_is_asked_for_the_server_that_proves_its_name(serve, monkeypatch):  # noqa: F811
    asked, found = [], socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *more, **options:
                        found("8.8.8.8" if host == "far.example" else host, *more, **options))
    proxy = serve(lambda method, *more: asked.append(method) or (_to("https://far.example/x")(method) if len(asked) == 1 else
                                                                 (502, {"Content-Length": 0}, ())))
    monkeypatch.setenv("http_proxy", proxy.url.removesuffix("/disk.img"))
    monkeypatch.setenv("https_proxy", proxy.url.removesuffix("/disk.img"))
    monkeypatch.setenv("no_proxy", "")
    with pytest.raises(requests.exceptions.ProxyError):
        _ask("http://web01/disk.img")
    assert asked == ["GET", "CONNECT"]


def test_a_look_up_does_not_say_how_near_the_first_server_is(serve, monkeypatch):  # noqa: F811
    """Its name's owner could say 127.0.0.1 as well, and be let through to anywhere."""
    found = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, *a, **k: found("127.0.0.1", port, *a, **k))
    proxy = serve(_to("http://10.0.0.5/x"))
    monkeypatch.setenv("http_proxy", proxy.url.removesuffix("/disk.img"))
    monkeypatch.setenv("no_proxy", "")
    with pytest.raises(blob.NotFollowed, match="nearer"):
        _ask("http://web01/disk.img")


def test_a_timestamp_request_is_not_sent_on(serve):  # noqa: F811
    target = serve(good)
    server = serve(_to(target.url))
    with pytest.raises(tsp.TspError, match="not followed"):
        tsp.ask(server.url, bytes(48), timeout=5)
    assert not target.asked
