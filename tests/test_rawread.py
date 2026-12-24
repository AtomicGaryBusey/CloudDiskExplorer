"""Raw read-only reads at a byte offset (cdexp read; GET /bytes, POST /raw-ticket, GET /raw) and file systems opened
at an offset the partition table does not list (at:OFFSET[:SIZE] volume labels)."""

import base64
import json
import struct

import pytest

from cdexp import cli, rawread
from test_gui import LUKS_PASSPHRASE, env, luks_disk, luks_image, server, vol_url  # noqa: F401 (fixtures)


@pytest.fixture
def wiped(fat_image, tmp_path):
    """The FAT test disk with its partition entry wiped: (image path, where the file system still is)."""
    data = bytearray(fat_image.read_bytes())
    offset = struct.unpack_from("<I", data, 446 + 8)[0] * 512
    data[446:510] = bytes(64)
    path = tmp_path / "wiped.img"
    path.write_bytes(data)
    return path, offset


def _read(capsysbinary, *args):
    cli.main(["read", *args])
    return capsysbinary.readouterr()


def test_cli_reads_the_disk_and_a_volume(env, fat_image, capsysbinary):
    data = fat_image.read_bytes()
    out = _read(capsysbinary, str(fat_image), "0x1BE", "64").out
    assert out == data[0x1BE:0x1BE + 64]
    start = struct.unpack_from("<I", data, 446 + 8)[0] * 512
    assert _read(capsysbinary, "-v", "0", str(fat_image), "0", "4096").out == data[start:start + 4096]
    end = _read(capsysbinary, str(fat_image), str(len(data) - 10), "100")
    assert end.out == data[-10:] and b"10 of 100 bytes" in end.err
    for bad, message in (("-5", "cannot be negative"), (str(len(data)), "past its end"), ("12z", "a number of bytes")):
        with pytest.raises(SystemExit, match=message):
            cli.main(["read", str(fat_image), bad])


def test_hex_dump_lines_and_terminal_safety():
    data = bytes(range(0x18, 0x18 + 20)) + b"\x1b[2J\x07"
    lines = list(rawread.hex_lines(data, 0x7E00))
    assert lines[0] == ("000000007e00  18 19 1a 1b 1c 1d 1e 1f  20 21 22 23 24 25 26 27  |........ !\"#$%&'|")
    assert lines[1].startswith("000000007e10  28 29 2a 2b 1b 5b 32 4a  07") and lines[1].endswith("|()*+.[2J.|")
    assert "\x1b" not in "".join(lines) and "\x07" not in "".join(lines)
    pieces = [data[:5], data[5:21], data[21:]]       # lines stay whole across pieces
    assert list(rawread.stream_hex(iter(pieces), 0x7E00)) == lines


def test_a_file_system_at_an_offset(env, wiped, capsys):
    path, offset = wiped
    cli.main(["info", str(path)])
    assert "fat" not in capsys.readouterr().out.lower().split("volumes:")[1]   # the table no longer shows it
    cli.main(["ls", "-v", f"at:{offset}", str(path), "/Windows/System32"])
    assert "hello.txt" in capsys.readouterr().out.lower()
    cli.main(["cat", "-v", f"at:{offset}", str(path), "/Windows/System32/hello.txt"])
    assert capsys.readouterr().out == "hello from fat\n"
    size = path.stat().st_size - offset
    cli.main(["ls", "-v", f"at:{offset}:{size}", str(path), "/"])
    assert "big.bin" in capsys.readouterr().out.lower()
    for label, message in ((f"at:0{offset}", "without leading zeros"), (f"at:{offset}:0", "at:OFFSET:SIZE"),
                           ("at:0x200", "decimal"), (f"at:{offset}:{size + 1}", "does not fit"),
                           ("at:99999999999", "does not fit"), ("at:0", "no recognized filesystem")):
        with pytest.raises(SystemExit, match=message):
            cli.main(["ls", "-v", label, str(path), "/"])


def test_gui_bytes_and_tickets(server, wiped):
    path, offset = wiped
    data = path.read_bytes()
    server.json("POST", "/api/disks", {"name": "w", "url": str(path)}, expect=201)
    got = server.json("GET", f"/api/disks/w/bytes?offset={offset}&length=100")
    assert base64.b64decode(got["base64"]) == data[offset:offset + 100] and got["read"] == 100
    assert got["size"] == len(data) and got["volume"] is None and got["hex"][0].startswith(f"{offset:012x}  eb")
    at = server.json("GET", f"/api/disks/w/bytes?volume=at:{offset}&offset=0x0b&length=2")
    assert at["volume"] == f"at:{offset}" and base64.b64decode(at["base64"]) == data[offset + 11:offset + 13]
    tail = server.json("GET", f"/api/disks/w/bytes?offset={len(data) - 3}&length=16")
    assert tail["read"] == 3
    for query, code, status in ((f"offset={len(data)}", "past_end", 400), ("offset=-1", "bad_request", 400),
                                (f"offset=0&length={(64 << 10) + 1}", "bad_request", 400),
                                ("offset=0&volume=9", "no_volume", 404), ("offset=0&volume=at:00", "no_volume", 404)):
        response, raw = server.request("GET", f"/api/disks/w/bytes?{query}")
        assert response.status == status and code.encode() in raw, (query, raw)
    response, _ = server.request("GET", "/api/disks/nope/bytes?offset=0")
    assert response.status == 404

    # A download by ticket: no token, once, for this disk only.
    ticket = server.json("POST", "/api/disks/w/raw-ticket", {"offset": str(offset), "length": str(1 << 20)},
                         expect=201)["ticket"]
    response, _ = server.request("GET", f"/api/disks/other/raw?ticket={ticket}", token=False)
    assert response.status == 401
    response, _ = server.request("GET", f"/api/disks/w/raw?ticket={ticket}", token=False)
    assert response.status == 401                     # tried on another disk, the ticket is spent (as file tickets)
    ticket = server.json("POST", "/api/disks/w/raw-ticket", {"offset": str(offset), "length": str(1 << 20)},
                         expect=201)["ticket"]
    response, raw = server.request("GET", f"/api/disks/w/raw?ticket={ticket}", token=False)
    assert response.status == 200 and raw == data[offset:offset + (1 << 20)]
    assert response.getheader("Content-Disposition") == f'attachment; filename="w-disk-{offset}-1048576.bin"'
    # A download resumed exactly at the disk's end (asked by the MCP server, 2026-11-12): the ticket is given, and the
    # download is a 400 with its own code and the size, so "nothing more to read" needs no match on the text
    ticket = server.json("POST", "/api/disks/w/raw-ticket", {"offset": str(len(data)), "length": "1"},
                         expect=201)["ticket"]
    response, raw = server.request("GET", f"/api/disks/w/raw?ticket={ticket}", token=False)
    refused = json.loads(raw)
    assert response.status == 400 and refused["code"] == "past_end" and refused["size"] == len(data)
    assert f"offset {len(data)} is past its end" in refused["error"]
    response, _ = server.request("GET", f"/api/disks/w/raw?ticket={ticket}", token=False)
    assert response.status == 401
    response, _ = server.request("GET", "/api/disks/w/raw?offset=0", token=False)     # no ticket, no token
    assert response.status == 401
    response, raw = server.request("GET", "/api/disks/w/raw?offset=0&length=512")       # the token instead
    assert response.status == 200 and raw == data[:512]
    assert "raw-read" in server.json("GET", "/api/info")["features"]


def test_gui_indexes_and_lists_a_volume_at_an_offset(server, wiped):
    path, offset = wiped
    server.json("POST", "/api/disks", {"name": "w", "url": str(path)}, expect=201)
    label = f"at:{offset}"
    job = server.json("POST", vol_url("w", label, "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    names = {row["name"].lower() for row in server.json("GET", vol_url("w", label, "ls", path="/"))}
    assert {"windows", "big.bin"} <= names
    ticket = server.json("POST", vol_url("w", label, "download-ticket"), {"path": "/Windows/System32/hello.txt"},
                         expect=201)["ticket"]
    response, raw = server.request("GET", vol_url("w", label, "download", ticket=ticket), token=False)
    assert response.status == 200 and raw == b"hello from fat\n"
    response, _ = server.request("GET", f"/api/disks/w/raw?ticket={ticket}", token=False)   # not a raw ticket
    assert response.status == 401
    job = server.json("POST", vol_url("w", "at:0", "index"), {}, expect=202)["job"]
    failed = server.wait_job(job["id"])
    assert failed["status"] == "error" and "no recognized filesystem" in failed["message"]
    response, raw = server.request("POST", vol_url("w", "at:0x0", "index"), {})
    assert response.status == 404
    assert "volume-at" in server.json("GET", "/api/info")["features"]


def test_gui_raw_reads_of_a_locked_and_an_unlocked_volume(server, luks_disk, luks_image):
    data = luks_image.read_bytes()
    disk = server.json("GET", "/api/disks/enc/bytes?offset=0&length=6")      # the disk: ciphertext and header
    assert base64.b64decode(disk["base64"]) == data[:6] == b"LUKS\xba\xbe"
    response, raw = server.request("GET", "/api/disks/enc/bytes?offset=0&volume=0")
    assert response.status == 423 and b"locked" in raw
    for volume in ("0", 0):                                            # 0 as a JSON number is volume "0" too
        response, _ = server.request("POST", "/api/disks/enc/raw-ticket", {"offset": 0, "volume": volume})
        assert response.status == 423
    server.json("POST", vol_url("enc", "0", "unlock"), {"passphrase": LUKS_PASSPHRASE, "save": False})
    plain = server.json("GET", "/api/disks/enc/bytes?offset=1080&length=2&volume=0")     # ext superblock magic
    assert base64.b64decode(plain["base64"]) == b"\x53\xef"
    for body in server.bodies:
        assert b"SECRET" not in body and LUKS_PASSPHRASE.encode() not in body


def test_a_volumes_lock_is_held_for_a_piece_not_a_download_and_a_waiting_holder_is_said(server, wiped):  # noqa: F811
    """Asked by the MCP server (2026-11-12): a raw download of a volume held the volume's parser lock from its first
    byte to its last, so every other call on the volume waited behind it; and behind a read waiting out an outage
    (minutes) a small bytes read just hung. The lock is taken for each piece; and a call that finds it held by a
    read that is waiting out an outage answers 503 source_waiting at once."""
    import threading
    import time

    from cdexp.gui.state import waiting_on

    path, offset = wiped
    server.json("POST", "/api/disks", {"name": "k", "url": str(path)}, expect=201)
    label = f"at:{offset}"
    pieces, size = server.app.raw_chunks("k", label, 0, 4096)
    assert next(pieces)                                   # a download under way, between two pieces:
    state = server.app.volume("k", label)
    assert state.fs_lock.acquire(timeout=1)               # the lock is free
    state.fs_lock.release()
    pieces.close()
    # a read holding the lock while it waits out an outage
    release, holding = threading.Event(), threading.Event()

    def waiter():
        with state.fs_lock, waiting_on("k") as waiting:
            waiting.ends_in(60)
            waiting("the disk's source did not answer (HTTP 503); waiting 60 s before trying again (2 of 4)")
            holding.set()
            release.wait(20)

    thread = threading.Thread(target=waiter, daemon=True)
    thread.start()
    assert holding.wait(5)
    # a clock: a route queued behind the held lock would not answer at all until it is let go
    began = time.monotonic()
    response, raw = server.request("GET", f"/api/disks/k/bytes?volume={label}&offset=0&length=16")
    refused = json.loads(raw)
    # the volume's other routes answer the same way, and do not hang (its metadata reads the volume)
    other, body = server.request("GET", vol_url("k", label, "metadata"))
    release.set()
    thread.join(5)
    assert response.status == 503 and refused["code"] == "source_waiting" and refused["retry"] is True
    assert "waiting 60 s" in refused["source_waiting"] and time.monotonic() - began < 15
    assert other.status == 503 and json.loads(body)["code"] == "source_waiting"
    # and when to try again: the seconds until the waiting read tries its source again (asked by the MCP server)
    assert 40 <= refused["retry_after"] <= 60 and 40 <= json.loads(body)["retry_after"] <= 60
    got = server.json("GET", f"/api/disks/k/bytes?volume={label}&offset=0&length=16")        # and after: as before
    assert got["read"] == 16


def test_a_volume_route_does_not_queue_on_an_unread_layout_during_a_wait(server, wiped):  # noqa: F811
    """The same ask: every volume route first needs the disk's layout, behind the disk's lock. While a read of the
    disk waits out an outage, a route uses the layout if it is known, and answers 503 source_waiting if it is not."""
    from cdexp.gui.state import waiting_on

    path, offset = wiped
    server.json("POST", "/api/disks", {"name": "q", "url": str(path)}, expect=201)
    label = f"at:{offset}"
    assert server.json("GET", f"/api/disks/q/bytes?volume={label}&offset=0&length=4")["read"] == 4
    disk = server.app.library.disk("q")
    with waiting_on("q") as waiting:
        waiting("the disk's source did not answer (HTTP 503); waiting 30 s before trying again (1 of 4)")
        assert server.json("GET", f"/api/disks/q/bytes?volume={label}&offset=0&length=4")["read"] == 4   # known
        with disk.lock:
            disk._layout = None                             # as before its first read
        response, raw = server.request("GET", f"/api/disks/q/bytes?volume={label}&offset=0&length=4")
        assert response.status == 503 and json.loads(raw)["code"] == "source_waiting"
        assert "retry_after" not in json.loads(raw)         # a wait that gave no end: no time is made up
        waiting.ends_in(0.2)                                # nearly over: never 0, so a client does not spin
        response, raw = server.request("GET", f"/api/disks/q/bytes?volume={label}&offset=0&length=4")
        assert json.loads(raw)["retry_after"] == 1
    assert server.json("GET", f"/api/disks/q/bytes?volume={label}&offset=0&length=4")["read"] == 4       # after


def test_the_unread_route_gives_the_images_unread_sectors_for_a_range(server, wiped, monkeypatch):  # noqa: F811
    """Asked by the MCP server (2026-11-12): hash and export of any range could not say whether the range holds
    sectors the image's acquisition could not read. The record is the image's own; nothing of the evidence is read."""
    server.json("POST", "/api/disks", {"name": "u", "url": str(wiped[0])}, expect=201)
    plain = server.json("GET", "/api/disks/u/unread?offset=0&length=4096")
    assert plain["known"] is False and plain["unread_bytes"] is None and "keeps no record" in plain["note"]
    disk = server.app.library.disk("u").disk

    def unread_sectors(offset, length):         # sectors 8 to 11 and 100, of 512 bytes
        first, last = offset // 512, (offset + length - 1) // 512
        return [(s, c) for s, c in ((8, 4), (100, 1)) if s <= last and s + c > first]
    monkeypatch.setattr(disk, "unread_sectors", unread_sectors, raising=False)
    monkeypatch.setattr(disk, "sector_size", 512, raising=False)
    whole = server.json("GET", "/api/disks/u/unread")
    assert whole["known"] is True and whole["unread_bytes"] == 5 * 512 and whole["range_count"] == 2
    assert whole["ranges"] == [{"offset": 4096, "length": 2048}, {"offset": 51200, "length": 512}]
    part = server.json("GET", "/api/disks/u/unread?offset=5000&length=200")
    assert part["ranges"] == [{"offset": 5000, "length": 200}] and part["unread_bytes"] == 200
    assert server.json("GET", "/api/disks/u/unread?offset=0&length=4096")["unread_bytes"] == 0
    label = server.json("GET", "/api/disks/u")["volumes"][0]["label"]
    volume = server.json("GET", f"/api/disks/u/unread?volume={label}")
    assert volume["known"] is True and volume["volume"] == label
    server.json("GET", "/api/disks/u/unread?offset=x", expect=400)
    # several ranges in one request (asked by the MCP server, 2026-11-19): each as its own request answers
    many = server.json("GET", "/api/disks/u/unread?ranges=5000:200,0%2B4096,51200+512")
    assert many["known"] is True and many["unread_bytes"] == 200 + 0 + 512
    assert [r["unread_bytes"] for r in many["results"]] == [200, 0, 512] and many["results"][0] == part
    server.json("GET", "/api/disks/u/unread?ranges=5000", expect=400)
    server.json("GET", "/api/disks/u/unread?ranges=1:2&offset=0", expect=400)
    server.json("GET", "/api/disks/u/unread?ranges=" + ",".join(["0:1"] * 257), expect=400)
    assert "unread-many" in server.json("GET", "/api/info")["features"]
    features = server.json("GET", "/api/info")["features"]
    assert "unread-route" in features and "recovery-unread-bytes" in features
